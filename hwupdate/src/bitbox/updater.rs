//! The update of a BitBox02, from the firmware it runs to the latest release.
//!
//! ```text
//!               reboot, confirmed on the device
//!   firmware ------------------------------------> bootloader
//!      ^                                               |
//!      |  restart                                      |  install or start the next firmware
//!      +------------------- or the bootloader again <--+  until it is the latest release
//! ```
//!
//! What to do next only depends on what the bootloader reports, so an interrupted update
//! continues from where it stopped.

use crate::{
    bitbox::{
        bootloader::Bootloader,
        firmware::SignedFirmware,
        intermediate::Intermediate,
        pairing::Pairings,
        release::{Release, Server},
        usb::Usb,
        Bitbox,
    },
    error::Error,
    update::{finish, Event, Mode, Outcome, UpdateOptions},
    version::Version,
};
use bwk_backoff::Backoff;
use std::time::{Duration, Instant};

const MAX_SLEEP_MS: u64 = 100;

pub struct Timeouts {
    /// For the device to disappear once it restarts.
    pub disconnect: Duration,
    /// For the bootloader to start.
    pub bootloader: Duration,
    /// For an intermediate firmware to do its work, which takes several restarts.
    pub restart: Duration,
    /// How long the device has to stay connected to be considered started.
    pub settle: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            disconnect: Duration::from_secs(15),
            bootloader: Duration::from_secs(60),
            restart: Duration::from_secs(300),
            settle: Duration::from_secs(2),
        }
    }
}

pub struct Updater<'a, U, S, F> {
    pub bitbox: &'a Bitbox,
    pub options: &'a UpdateOptions,
    pub usb: U,
    pub server: S,
    pub on_event: F,
    pub timeouts: Timeouts,
}

/// The device, and what an error has to undo.
struct Progress {
    bitbox: Bitbox,
    /// It was running its firmware before the update.
    left_firmware: bool,
    /// Its firmware is erased, and the new one not complete.
    flashing: bool,
}

struct Target {
    version: Version,
    firmware: SignedFirmware,
}

impl<U: Usb, S: Server, F: FnMut(Event)> Updater<'_, U, S, F> {
    pub fn run(mut self) -> Result<Outcome, Error> {
        let result = self.update();
        finish(result, &mut self.on_event)
    }

    fn update(&mut self) -> Result<Outcome, Error> {
        let bitbox = self
            .find()?
            .filter(|found| found.path == self.bitbox.path)
            .ok_or(Error::DeviceNotFound)?;

        (self.on_event)(Event::FetchingReleases);
        let latest = Release::latest(self.server.releases()?, bitbox.product, bitbox.name())?;
        let installed = match bitbox.mode {
            Mode::Normal => Some(self.usb.firmware_info(&bitbox)?.version),
            Mode::Bootloader | Mode::Updater => None,
        };
        match installed {
            Some(installed) if installed >= latest.version && !self.options.force => {
                return Ok(Outcome::AlreadyUpToDate {
                    version: installed.to_string(),
                });
            }
            _ => {}
        }
        (self.on_event)(Event::Updating {
            model: bitbox.name().to_string(),
            installed: installed.map(|version| version.to_string()),
            latest: latest.version.to_string(),
        });

        // Everything that can fail without the device goes first.
        let pairings = Pairings::open(self.options.data_dir.as_deref())?;
        let target = self.download(&latest)?;

        let mut progress = Progress {
            bitbox,
            left_firmware: false,
            flashing: false,
        };
        let result = self.install(&mut progress, &target, &pairings);
        if result.is_err() && progress.left_firmware && !progress.flashing {
            self.restore();
        }
        result
    }

    fn download(&mut self, latest: &Release) -> Result<Target, Error> {
        for required in latest.required_firmwares()? {
            if !Intermediate::is_known(required) {
                return Err(Error::Unsupported(format!(
                    "v{} needs v{required} first, which is newer than this tool",
                    latest.version
                )));
            }
        }
        (self.on_event)(Event::Downloading {
            version: latest.version.to_string(),
            intermediate: false,
        });
        if latest.hash.is_none() {
            (self.on_event)(Event::Warning(format!(
                "the release notes of v{} give no hash to check the firmware against",
                latest.version
            )));
        }
        let firmware = latest.download(&self.server)?;
        if firmware.edition.product != self.bitbox.product {
            return Err(Error::InvalidFirmware(format!(
                "it is not for a {}",
                self.bitbox.name()
            )));
        }
        Ok(Target {
            version: latest.version,
            firmware,
        })
    }

    fn install(
        &mut self,
        progress: &mut Progress,
        target: &Target,
        pairings: &Pairings,
    ) -> Result<Outcome, Error> {
        let mut started = Vec::new();
        // Each intermediate is started once at most.
        loop {
            if progress.bitbox.mode == Mode::Normal {
                self.enter_bootloader(progress, pairings)?;
            }
            let bootloader = progress.bitbox.open_bootloader(&mut self.usb)?;
            let next = Intermediate::next(
                progress.bitbox.product,
                bootloader.version(),
                bootloader.versions()?.firmware,
                target.firmware.monotonic,
            );
            let Some(intermediate) = next else {
                return self.install_target(progress, bootloader, target);
            };
            if started.contains(&intermediate.version) {
                return Err(unfinished(intermediate));
            }
            started.push(intermediate.version);
            self.install_intermediate(progress, bootloader, intermediate)?;
        }
    }

    fn install_target(
        &mut self,
        progress: &mut Progress,
        bootloader: Bootloader,
        target: &Target,
    ) -> Result<Outcome, Error> {
        let version = target.version.to_string();
        let is_installed = bootloader.contains(&target.firmware)?;
        if is_installed && !self.options.force {
            bootloader.reboot()?;
            return Ok(Outcome::AlreadyUpToDate { version });
        }
        self.flash(
            progress,
            &bootloader,
            target.version,
            &target.firmware,
            false,
        )?;
        bootloader.reboot()?;
        Ok(Outcome::Updated { version })
    }

    fn install_intermediate(
        &mut self,
        progress: &mut Progress,
        bootloader: Bootloader,
        intermediate: &Intermediate,
    ) -> Result<(), Error> {
        (self.on_event)(Event::Downloading {
            version: intermediate.version.to_string(),
            intermediate: true,
        });
        let firmware = self.server.intermediate(intermediate)?;
        // It may be there already, but not started yet.
        if !bootloader.contains(&firmware)? {
            self.flash(progress, &bootloader, intermediate.version, &firmware, true)?;
        }
        bootloader.reboot()?;
        self.wait_for_disconnection()?;
        progress.bitbox = self.wait_for(
            self.timeouts.restart,
            "waiting for the BitBox02 to restart",
            |_| true,
        )?;
        Ok(())
    }

    fn flash(
        &mut self,
        progress: &mut Progress,
        bootloader: &Bootloader,
        version: Version,
        firmware: &SignedFirmware,
        intermediate: bool,
    ) -> Result<(), Error> {
        bootloader.check(firmware)?;
        (self.on_event)(Event::Installing {
            version: version.to_string(),
            intermediate,
            hash: Some(bootloader.hash_of(firmware).to_string()),
        });
        progress.flashing = true;
        bootloader.flash(firmware, &mut self.on_event)?;
        progress.flashing = false;
        Ok(())
    }

    fn enter_bootloader(
        &mut self,
        progress: &mut Progress,
        pairings: &Pairings,
    ) -> Result<(), Error> {
        self.usb
            .enter_bootloader(&progress.bitbox, pairings, &mut self.on_event)?;
        progress.left_firmware = true;
        (self.on_event)(Event::WaitingForReboot);
        // Being unplugged looks like a restart to the request above.
        progress.bitbox = self.wait_for(
            self.timeouts.bootloader,
            "waiting for the bootloader of the BitBox02",
            |bitbox| bitbox.mode == Mode::Bootloader,
        )?;
        Ok(())
    }

    /// Start the firmware again: nothing was changed.
    fn restore(&mut self) {
        let restored = self.find().and_then(|bitbox| match bitbox {
            Some(bitbox) if bitbox.mode == Mode::Bootloader => {
                bitbox.open_bootloader(&mut self.usb)?.reboot()
            }
            _ => Ok(()),
        });
        if let Err(e) = restored {
            (self.on_event)(Event::Warning(format!(
                "the BitBox02 is still in bootloader mode, plug it again to leave it: {e}"
            )));
        }
    }

    /// The device may restart too fast to be seen missing, what it reports next tells.
    fn wait_for_disconnection(&mut self) -> Result<(), Error> {
        (self.on_event)(Event::WaitingForReboot);
        let start = Instant::now();
        let mut backoff = Backoff::new_ms(MAX_SLEEP_MS);
        while self.find()?.is_some() && start.elapsed() < self.timeouts.disconnect {
            backoff.snooze();
        }
        Ok(())
    }

    fn wait_for(
        &mut self,
        timeout: Duration,
        reason: &'static str,
        is_expected: impl Fn(&Bitbox) -> bool,
    ) -> Result<Bitbox, Error> {
        let start = Instant::now();
        let mut backoff = Backoff::new_ms(MAX_SLEEP_MS);
        let mut last: Option<(Bitbox, Instant)> = None;
        loop {
            let found = self.find()?.filter(&is_expected);
            last = match (found, last) {
                (Some(found), Some((bitbox, since))) if found == bitbox => {
                    if since.elapsed() >= self.timeouts.settle {
                        return Ok(bitbox);
                    }
                    Some((bitbox, since))
                }
                (found, _) => found.map(|bitbox| (bitbox, Instant::now())),
            };
            if start.elapsed() >= timeout {
                return Err(Error::Timeout(reason));
            }
            backoff.snooze();
        }
    }

    /// The BitBox02 to update.
    ///
    /// Nothing identifies it across its restarts, so it has to be the only one connected.
    fn find(&mut self) -> Result<Option<Bitbox>, Error> {
        let mut devices = self.usb.list()?.into_iter();
        let bitbox = devices.next();
        if devices.next().is_some() {
            return Err(Error::SeveralDevices("BitBox02"));
        }
        match bitbox {
            Some(other) if other.product != self.bitbox.product => {
                Err(Error::Unsupported(format!(
                    "a {} replacing the {} being updated",
                    other.name(),
                    self.bitbox.name()
                )))
            }
            bitbox => Ok(bitbox),
        }
    }
}

fn unfinished(intermediate: &Intermediate) -> Error {
    let version = intermediate.version;
    let message = match intermediate.bootloader {
        Some(bootloader) => format!(
            "v{version} did not update the bootloader to v{bootloader}. Plug the BitBox02 again \
            and retry. It cannot work with a development bootloader"
        ),
        None => format!(
            "v{version} did not start. Plug the BitBox02 again, follow what it displays, then \
            retry"
        ),
    };
    Error::Device(message)
}

#[cfg(test)]
mod tests {
    use crate::{
        bitbox::{
            firmware::{tests::signed_file, Sighash, SignedFirmware},
            intermediate::Intermediate,
            release::{tests::releases, GithubRelease, Server},
            simulator::Simulator,
            updater::{Timeouts, Updater},
            Bitbox,
        },
        error::Error,
        update::{Confirmation, Event, Mode, Outcome, UpdateOptions},
        version::Version,
    };
    use bwk_hwi::bitbox::api::communication::Product;
    use std::{ffi::CString, time::Duration};
    use temp_dir::TempDir;

    const MULTI: Product = Product::BitBox02Multi;
    const V1_0_6: Version = Version::new(1, 0, 6);
    const V1_2_3: Version = Version::new(1, 2, 3);
    /// The one of v9.30.0.
    const TARGET: u32 = 59;

    /// The published releases, with firmwares of a few bytes.
    struct Files {
        releases: Vec<GithubRelease>,
        target: Vec<u8>,
    }

    fn content(monotonic: u32) -> Vec<u8> {
        vec![monotonic as u8; 5000]
    }

    impl Files {
        fn new() -> Self {
            Self::with_target(MULTI, TARGET)
        }

        fn with_target(product: Product, monotonic: u32) -> Self {
            let target = signed_file(product, monotonic, 3, &content(monotonic));
            let hash = SignedFirmware::parse(&target).unwrap().signed_hash();
            let mut releases = releases();
            releases[0].body = Some(format!(
                "install and run [firmware v9.17.1]\n- BitBox02 Multi: `{hash}`"
            ));
            Self { releases, target }
        }
    }

    impl Server for Files {
        fn releases(&self) -> Result<Vec<GithubRelease>, Error> {
            Ok(self.releases.clone())
        }

        fn firmware(&self, url: &str) -> Result<Vec<u8>, Error> {
            assert!(url.ends_with("/firmware-bitbox02-multi.v9.30.0.signed.bin"));
            Ok(self.target.clone())
        }

        fn intermediate(&self, intermediate: &Intermediate) -> Result<SignedFirmware, Error> {
            let monotonic = intermediate.monotonic;
            let file = signed_file(MULTI, monotonic, 3, &content(monotonic));
            SignedFirmware::parse(&file)
        }
    }

    struct Run {
        result: Result<Outcome, Error>,
        events: Vec<Event>,
    }

    impl Run {
        /// The versions installed, in order.
        fn installed(&self) -> Vec<&str> {
            self.events
                .iter()
                .filter_map(|event| match event {
                    Event::Installing { version, .. } => Some(version.as_str()),
                    _ => None,
                })
                .collect()
        }

        fn confirmations(&self, expected: Confirmation) -> usize {
            self.events
                .iter()
                .filter(
                    |event| matches!(event, Event::Confirm { reason, .. } if *reason == expected),
                )
                .count()
        }
    }

    fn run(simulator: &Simulator, server: Files, options: UpdateOptions) -> Run {
        run_on(&simulator.bitbox(), simulator, server, options)
    }

    fn run_on(
        bitbox: &Bitbox,
        simulator: &Simulator,
        server: Files,
        options: UpdateOptions,
    ) -> Run {
        let mut events = Vec::new();
        let result = Updater {
            bitbox,
            options: &options,
            usb: simulator.clone(),
            server,
            on_event: |event| events.push(event),
            timeouts: Timeouts {
                disconnect: Duration::from_millis(100),
                bootloader: Duration::from_millis(200),
                restart: Duration::from_millis(200),
                settle: Duration::from_millis(1),
            },
        }
        .run();
        Run { result, events }
    }

    fn force() -> UpdateOptions {
        UpdateOptions {
            force: true,
            data_dir: None,
        }
    }

    /// A device that runs a firmware.
    fn running(bootloader: Version, monotonic: u32, version: Version) -> Simulator {
        let simulator = Simulator::new(MULTI, bootloader, monotonic);
        simulator.state().install(monotonic, &content(monotonic));
        simulator.state().run_firmware(version);
        simulator
    }

    fn updated() -> Outcome {
        Outcome::Updated {
            version: "9.30.0".to_string(),
        }
    }

    fn assert_runs_target(simulator: &Simulator) {
        let state = simulator.state();
        assert_eq!(state.firmware, Some(Version::new(9, 30, 0)));
        assert_eq!(state.monotonic, TARGET);
        assert_eq!(state.bootloader, V1_2_3);
        assert_eq!(state.flash[..5000], content(TARGET));
    }

    #[test]
    fn test_update() {
        let simulator = running(V1_2_3, 57, Version::new(9, 28, 0));
        let run = run(&simulator, Files::new(), UpdateOptions::default());
        assert_eq!(run.result.as_ref().unwrap(), &updated());
        assert_runs_target(&simulator);

        let target = SignedFirmware::parse(&Files::new().target).unwrap();
        let steps: Vec<_> = run
            .events
            .iter()
            .filter(|event| !matches!(event, Event::Progress { .. }))
            .cloned()
            .collect();
        assert_eq!(
            steps,
            [
                Event::FetchingReleases,
                Event::Updating {
                    model: "BitBox02 Multi".to_string(),
                    installed: Some("9.28.0".to_string()),
                    latest: "9.30.0".to_string(),
                },
                Event::Downloading {
                    version: "9.30.0".to_string(),
                    intermediate: false
                },
                Event::Unlock,
                Event::Confirm {
                    reason: Confirmation::Pairing,
                    compare: Some("code".to_string())
                },
                Event::WaitingForReboot,
                Event::Installing {
                    version: "9.30.0".to_string(),
                    intermediate: false,
                    hash: Some(target.sighash(Sighash::Versioned).to_string())
                },
                Event::Done,
            ]
        );
    }

    #[test]
    fn test_update_through_the_intermediates() {
        let simulator = running(V1_0_6, 34, Version::new(9, 15, 0));
        let run = run(&simulator, Files::new(), UpdateOptions::default());
        assert_eq!(run.result.as_ref().unwrap(), &updated());
        assert_eq!(run.installed(), ["9.17.1", "9.26.2", "9.27.2", "9.30.0"]);
        assert_runs_target(&simulator);
        // It leaves v9.17.1 too, with the same pairing.
        assert_eq!(run.confirmations(Confirmation::Pairing), 1);
    }

    #[test]
    fn test_update_erased_device() {
        for (bootloader, monotonic, expected) in [
            (V1_0_6, 36, &["9.17.1", "9.26.2", "9.27.2", "9.30.0"][..]),
            (V1_0_6, 37, &["9.26.2", "9.27.2", "9.30.0"]),
            (Version::new(1, 2, 2), 55, &["9.27.2", "9.30.0"]),
            (V1_2_3, 56, &["9.30.0"]),
        ] {
            let simulator = Simulator::new(MULTI, bootloader, monotonic);
            let run = run(&simulator, Files::new(), UpdateOptions::default());
            assert_eq!(run.result.as_ref().unwrap(), &updated());
            assert_eq!(run.installed(), expected);
            assert_runs_target(&simulator);
        }
    }

    #[test]
    fn test_intermediate_already_installed() {
        // Interrupted before v9.26.2 started.
        let simulator = Simulator::new(MULTI, V1_0_6, 50);
        simulator.state().install(50, &content(50));
        let run = run(&simulator, Files::new(), UpdateOptions::default());
        assert_eq!(run.result.as_ref().unwrap(), &updated());
        assert_eq!(run.installed(), ["9.27.2", "9.30.0"]);
    }

    #[test]
    fn test_already_up_to_date() {
        for version in [Version::new(9, 30, 0), Version::new(9, 31, 0)] {
            let simulator = running(V1_2_3, TARGET, version);
            let run = run(&simulator, Files::new(), UpdateOptions::default());
            assert_eq!(
                run.result.unwrap(),
                Outcome::AlreadyUpToDate {
                    version: version.to_string()
                }
            );
            assert_eq!(run.events, [Event::FetchingReleases, Event::Done]);
            assert!(simulator.state().commands.is_empty());
        }

        // In bootloader mode, it starts the firmware.
        let simulator = Simulator::new(MULTI, V1_2_3, TARGET);
        simulator.state().install(TARGET, &content(TARGET));
        let run = run(&simulator, Files::new(), UpdateOptions::default());
        assert!(matches!(run.result, Ok(Outcome::AlreadyUpToDate { .. })));
        assert_eq!(run.events.last(), Some(&Event::Done));
        assert_runs_target(&simulator);
        assert!(!simulator.state().commands.contains(&b'e'));
    }

    #[test]
    fn test_force() {
        let simulator = running(V1_2_3, TARGET, Version::new(9, 30, 0));
        let run = run(&simulator, Files::new(), force());
        assert_eq!(run.result.as_ref().unwrap(), &updated());
        assert_eq!(run.installed(), ["9.30.0"]);
        assert_runs_target(&simulator);
    }

    #[test]
    fn test_downgrade_refused() {
        // Even forced, and it goes back to its firmware.
        let simulator = running(V1_2_3, TARGET + 1, Version::new(9, 31, 0));
        let run = run(&simulator, Files::new(), force());
        assert!(matches!(run.result, Err(Error::Unsupported(_))));
        let state = simulator.state();
        assert!(!state.commands.contains(&b'e'));
        assert_eq!(state.commands.last(), Some(&b'r'));
        assert!(state.firmware.is_some());
    }

    #[test]
    fn test_flash_failure_stays_in_bootloader_mode() {
        let simulator = running(V1_2_3, 57, Version::new(9, 28, 0));
        simulator.state().failure = Some((b's', b'Z'));
        let failed = run(&simulator, Files::new(), UpdateOptions::default());
        assert!(matches!(failed.result, Err(Error::Device(e)) if e == "invalid signature"));
        assert_eq!(simulator.state().firmware, None);
        assert!(!simulator.state().commands.contains(&b'r'));

        // Another update repairs it.
        simulator.state().failure = None;
        let repaired = run(&simulator, Files::new(), UpdateOptions::default());
        assert_eq!(repaired.result.unwrap(), updated());
        assert_runs_target(&simulator);
    }

    #[test]
    fn test_refused_on_device() {
        let simulator = running(V1_2_3, 57, Version::new(9, 28, 0));
        simulator.state().refuses_reboot = true;
        let run = run(&simulator, Files::new(), UpdateOptions::default());
        assert!(matches!(run.result, Err(Error::RefusedOnDevice)));
        assert!(simulator.state().commands.is_empty());
    }

    #[test]
    fn test_unplugged() {
        let simulator = running(V1_2_3, 57, Version::new(9, 28, 0));
        simulator.state().absence = usize::MAX;
        let run = run(&simulator, Files::new(), UpdateOptions::default());
        assert!(matches!(run.result, Err(Error::Timeout(_))));
        assert!(!run.events.contains(&Event::Done));
        assert!(simulator.state().commands.is_empty());
    }

    #[test]
    fn test_stuck_intermediate() {
        for (bootloader, monotonic, version) in [
            (V1_0_6, 34, "v9.17.1"),
            (V1_0_6, 37, "v9.26.2"),
            (Version::new(1, 2, 2), 55, "v9.27.2"),
        ] {
            let simulator = running(bootloader, monotonic, Version::new(9, 15, 0));
            simulator.state().is_stuck = true;
            let run = run(&simulator, Files::new(), UpdateOptions::default());
            assert!(matches!(run.result, Err(Error::Device(e)) if e.starts_with(version)));
            let state = simulator.state();
            assert_eq!(state.commands.iter().filter(|c| **c == b'e').count(), 1);
            assert!(state.firmware.is_some());
        }
    }

    fn other(product: Product) -> Bitbox {
        Bitbox {
            path: CString::new("other").unwrap(),
            product,
            mode: Mode::Bootloader,
            serial_number: Some("v1.2.3".to_string()),
        }
    }

    #[test]
    fn test_several_devices() {
        for product in [MULTI, Product::BitBox02NovaMulti] {
            let simulator = running(V1_2_3, 57, Version::new(9, 28, 0));
            simulator.state().plugged_on_restart = Some(other(product));
            let first = run(&simulator, Files::new(), UpdateOptions::default());
            assert!(matches!(
                first.result,
                Err(Error::SeveralDevices("BitBox02"))
            ));
            // The device could not be told from the other one to start its firmware again.
            assert!(matches!(first.events.last(), Some(Event::Warning(_))));

            // From the start.
            let again = run(&simulator, Files::new(), UpdateOptions::default());
            assert!(matches!(again.result, Err(Error::SeveralDevices(_))));
            assert!(again.events.is_empty());
            assert!(simulator.state().commands.is_empty());
        }
    }

    #[test]
    fn test_another_device() {
        let simulator = running(V1_2_3, 57, Version::new(9, 28, 0));
        let run_other =
            |bitbox| run_on(&bitbox, &simulator, Files::new(), UpdateOptions::default()).result;
        assert!(matches!(
            run_other(other(MULTI)),
            Err(Error::DeviceNotFound)
        ));
        assert!(matches!(
            run_other(other(Product::BitBox02BtcOnly)),
            Err(Error::Unsupported(_))
        ));
        assert!(simulator.state().commands.is_empty());
    }

    #[test]
    fn test_invalid_target() {
        let mut unknown_step = Files::new();
        unknown_step.releases[0].body = Some("install and run [firmware v9.40.0]".to_string());
        let mut wrong_hash = Files::new();
        wrong_hash.target[1000] ^= 1;
        let wrong_edition = Files::with_target(Product::BitBox02BtcOnly, TARGET);

        for (files, is_expected) in [
            (
                unknown_step,
                (|e| matches!(e, Error::Unsupported(_))) as fn(&Error) -> bool,
            ),
            (wrong_hash, |e| matches!(e, Error::WrongHash { .. })),
            (wrong_edition, |e| matches!(e, Error::InvalidFirmware(_))),
        ] {
            let simulator = running(V1_2_3, 57, Version::new(9, 28, 0));
            let error = run(&simulator, files, UpdateOptions::default())
                .result
                .unwrap_err();
            assert!(is_expected(&error), "{error}");
            // The device was left alone.
            assert!(simulator.state().firmware.is_some());
            assert!(simulator.state().commands.is_empty());
        }
    }

    #[test]
    fn test_no_published_hash() {
        let mut files = Files::new();
        files.releases[0].body = None;
        let simulator = running(V1_2_3, 57, Version::new(9, 28, 0));
        let run = run(&simulator, files, UpdateOptions::default());
        assert_eq!(run.result.unwrap(), updated());
        assert!(run
            .events
            .iter()
            .any(|event| matches!(event, Event::Warning(_))));
    }

    #[test]
    fn test_pairing_kept() {
        let data_dir = TempDir::new().unwrap();
        for pairings in [1, 0] {
            let simulator = running(V1_2_3, 57, Version::new(9, 28, 0));
            let options = UpdateOptions {
                force: false,
                data_dir: Some(data_dir.path().to_path_buf()),
            };
            let run = run(&simulator, Files::new(), options);
            assert_eq!(run.result.as_ref().unwrap(), &updated());
            assert_eq!(run.confirmations(Confirmation::Pairing), pairings);
        }
    }
}
