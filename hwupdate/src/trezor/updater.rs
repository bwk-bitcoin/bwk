//! The update of a Trezor, from the firmware it runs to the latest release.
//!
//! ```text
//!              RebootToBootloader                FirmwareErase, FirmwareUpload
//!   firmware --------------------> bootloader ----------------------------------> firmware
//!              with the headers                   by chunks, all at once on the
//!              of the new one                     Model One
//! ```
//!
//! # When the seed is erased
//!
//! A Trezor erases its seed while it installs a firmware if:
//!
//! - it has no valid firmware from SatoshiLabs,
//! - the vendor of the new one is not the same, as between the two editions on the Safe models,
//! - the new one is older than the `fix_version` of the installed one.
//!
//! None of these is attempted, whatever the options: see `detect_installation` in
//! `core/embed/projects/bootloader/workflow/wf_firmware_update.c`, and `should_keep_storage` in
//! `legacy/bootloader/usb.c`, of trezor-firmware at 2f59e35d677b2fac88b34712615aad6554a2e791.
//!
//! An interruption can erase it too, so the user is warned before: at any time on the Model One
//! and with the bootloaders before v2.1.4, else while the first 128 KiB are written.

use crate::{
    error::Error,
    trezor::{
        firmware::Firmware,
        model::Model,
        release::{Release, Server},
        session::{parse, Session, Usb},
        state::State,
        Trezor,
    },
    update::{finish, Confirmation, Event, Mode, Outcome, Stage, UpdateOptions},
    version::Version,
};
use blake2::{Blake2s256, Digest};
use bwk_backoff::Backoff;
use bwk_hwi::trezor::protos::{
    button_request::ButtonRequestType, reboot_to_bootloader::BootCommand, ButtonAck, ButtonRequest,
    FirmwareErase, FirmwareRequest, FirmwareUpload, MessageType, RebootToBootloader,
};
use std::time::{Duration, Instant};

const MAX_SLEEP_MS: u64 = 100;
/// To erase and write a part of the firmware.
const FLASH_TIMEOUT: Duration = Duration::from_secs(60);

/// The first firmware that takes `RebootToBootloader`. The Model One has it since v1.10.0.
const FIRST_REBOOT: Version = Version::new(2, 5, 3);
/// The first firmware that displays the new one before it restarts.
const FIRST_UPGRADE: Version = Version::new(2, 7, 0);

pub struct Timeouts {
    /// For the user to confirm on the device, or to put it in bootloader mode.
    pub user: Duration,
    /// For the bootloader to start by itself.
    pub bootloader: Duration,
    /// For the new firmware to start, once the user entered the PIN.
    pub restart: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            user: Duration::from_secs(600),
            bootloader: Duration::from_secs(60),
            restart: Duration::from_secs(300),
        }
    }
}

pub struct Updater<'a, U, S, F> {
    pub trezor: &'a Trezor,
    pub options: &'a UpdateOptions,
    pub usb: U,
    pub server: S,
    pub on_event: F,
    pub timeouts: Timeouts,
}

struct Target {
    release: Release,
    firmware: Firmware,
}

/// The device, and what an error has to tell.
struct Progress {
    trezor: Trezor,
    /// From before the update.
    state: State,
    left_firmware: bool,
    /// The user accepted this firmware already, so the bootloader does not ask.
    confirmed: bool,
    /// Its firmware is erased, and the new one not complete.
    flashing: bool,
}

impl<U: Usb, S: Server, F: FnMut(Event)> Updater<'_, U, S, F> {
    pub fn run(mut self) -> Result<Outcome, Error> {
        let result = self.update();
        finish(result, &mut self.on_event)
    }

    fn update(&mut self) -> Result<Outcome, Error> {
        let trezor = self
            .find()?
            .filter(|found| found == self.trezor)
            .ok_or(Error::DeviceNotFound)?;
        let state = trezor.state(&mut self.usb)?;
        let edition = state.installed_edition()?;

        (self.on_event)(Event::FetchingReleases);
        let release = Release::latest(self.server.releases(state.model)?, state.model, edition)?;
        if self.is_up_to_date(&state, &release)? {
            if state.mode == Mode::Bootloader {
                (self.on_event)(Event::Warning(
                    "plug the Trezor again to leave its bootloader".to_string(),
                ));
            }
            return Ok(Outcome::AlreadyUpToDate {
                version: release.version.to_string(),
            });
        }
        check_versions(&state, &release)?;

        (self.on_event)(Event::Updating {
            model: state.name(),
            installed: state.firmware.map(|version| version.to_string()),
            latest: release.version.to_string(),
        });
        (self.on_event)(Event::Downloading {
            version: release.version.to_string(),
            intermediate: false,
        });
        let firmware = release.download(&self.server)?;
        let target = Target { release, firmware };

        let mut progress = Progress {
            trezor,
            state,
            left_firmware: false,
            confirmed: false,
            flashing: false,
        };
        if let Err(e) = self.install(&mut progress, &target) {
            self.warn_after_error(&progress);
            return Err(e);
        }
        self.verify(&progress, &target)
    }

    /// Fail if the latest release is older than the installed firmware.
    fn is_up_to_date(&self, state: &State, latest: &Release) -> Result<bool, Error> {
        let Some(installed) = state.firmware else {
            return Ok(false);
        };
        if installed > latest.version {
            return Err(match self.options.force {
                false => Error::Downgrade {
                    installed: installed.to_string(),
                    latest: latest.version.to_string(),
                },
                true => Error::Unsupported(format!(
                    "installing v{} over v{installed}: an older firmware can erase the seed",
                    latest.version
                )),
            });
        }
        // The bootloader reports the version of a firmware even if it is not complete.
        let is_complete = state.mode == Mode::Normal || state.is_corrupted == Some(false);
        Ok(installed == latest.version && is_complete && !self.options.force)
    }

    fn install(&mut self, progress: &mut Progress, target: &Target) -> Result<(), Error> {
        if progress.state.mode == Mode::Normal {
            self.enter_bootloader(progress, target)?;
        }
        let mut session = Session::open(&mut self.usb, &progress.trezor)?;
        let bootloader = session.state()?;
        check_bootloader(&bootloader, &progress.state, target)?;
        if progress.state.initialized != Some(false) {
            (self.on_event)(Event::Warning(
                "keep the Trezor plugged until the end: an interruption can erase its seed, which \
                then has to be restored from its backup"
                    .to_string(),
            ));
        }
        (self.on_event)(Event::Installing {
            version: target.release.version.to_string(),
            intermediate: false,
            hash: Some(target.release.fingerprint.to_string()),
        });
        match bootloader.model {
            Model::One => self.flash_at_once(progress, &mut session, target),
            _ => self.flash_by_chunks(progress, &mut session, target),
        }
    }

    fn enter_bootloader(&mut self, progress: &mut Progress, target: &Target) -> Result<(), Error> {
        let state = &progress.state;
        let is_one = state.model == Model::One;
        let can_reboot = is_one || state.firmware >= Some(FIRST_REBOOT);
        // The Trezor refuses it itself if this is not an upgrade of the same edition.
        let can_upgrade = !is_one
            && state.firmware >= Some(FIRST_UPGRADE)
            && state.firmware < Some(target.release.version);
        if can_reboot {
            if state.locked == Some(true) && !is_one {
                (self.on_event)(Event::Unlock);
            }
            self.reboot(&progress.trezor, can_upgrade.then_some(target))?;
        }
        progress.left_firmware = can_reboot;
        progress.confirmed = can_upgrade;
        let timeout = match can_upgrade || is_one {
            true => self.timeouts.bootloader,
            false => {
                (self.on_event)(Event::Warning(
                    match can_reboot {
                        true => "if the Trezor displays a menu, choose to install a firmware",
                        false => {
                            "this firmware cannot start the bootloader: unplug the Trezor, then \
                            plug it again with a finger on its screen"
                        }
                    }
                    .to_string(),
                ));
                self.timeouts.user
            }
        };
        (self.on_event)(Event::WaitingForReboot);
        let (trezor, _) = self.wait_for(
            Mode::Bootloader,
            timeout,
            "waiting for the bootloader of the Trezor",
        )?;
        progress.trezor = trezor;
        Ok(())
    }

    /// Restart in bootloader mode, for this firmware only if there is one.
    fn reboot(&mut self, trezor: &Trezor, upgrade: Option<&Target>) -> Result<(), Error> {
        let mut request = RebootToBootloader::new();
        request.set_boot_command(BootCommand::STOP_AND_WAIT);
        if let Some(target) = upgrade {
            request.set_boot_command(BootCommand::INSTALL_UPGRADE);
            request.set_firmware_header(target.firmware.headers().to_vec());
        }
        let mut session = Session::open(&mut self.usb, trezor)?;
        let mut answer = session.call(&request, self.timeouts.user)?;
        let mut asked = false;
        while answer.message_type() == MessageType::MessageType_ButtonRequest {
            let request: ButtonRequest = parse(answer, MessageType::MessageType_ButtonRequest)?;
            if !asked && request.code() != ButtonRequestType::ButtonRequest_PinEntry {
                (self.on_event)(Event::Confirm {
                    reason: Confirmation::Update,
                    compare: upgrade.map(|target| target.release.fingerprint.to_string()),
                });
                asked = true;
            }
            answer = match session.call(&ButtonAck::new(), self.timeouts.user) {
                // It may restart before its answer is read. Being unplugged looks the same, the
                // wait for the bootloader tells.
                Err(Error::DeviceNotFound) => return Ok(()),
                answer => answer?,
            };
        }
        expect_success(answer.message_type())
    }

    /// The device asks for each chunk, and erases nothing before it checked and displayed the
    /// headers, in the first one.
    fn flash_by_chunks(
        &mut self,
        progress: &mut Progress,
        session: &mut Session,
        target: &Target,
    ) -> Result<(), Error> {
        let firmware = target.firmware.data();
        let total = firmware.len() as u64;
        let mut answer = session.call(&erase(firmware)?, FLASH_TIMEOUT)?;
        let mut is_first = true;
        while answer.message_type() == MessageType::MessageType_FirmwareRequest {
            let request: FirmwareRequest = parse(answer, MessageType::MessageType_FirmwareRequest)?;
            let start = u64::from(request.offset());
            let end = start + u64::from(request.length());
            let chunk = firmware
                .get(start as usize..end as usize)
                .filter(|chunk| !chunk.is_empty())
                .ok_or_else(|| {
                    Error::Communication(format!("unexpected request of {start}..{end}"))
                })?;
            let mut upload = FirmwareUpload::new();
            upload.set_payload(chunk.to_vec());
            upload.set_hash(Blake2s256::digest(chunk).to_vec());

            progress.flashing = !is_first;
            let timeout = match is_first && !progress.confirmed {
                true => {
                    self.confirm(target);
                    self.timeouts.user
                }
                false => FLASH_TIMEOUT,
            };
            is_first = false;
            answer = session.call(&upload, timeout)?;
            (self.on_event)(Event::Progress {
                stage: Stage::Firmware,
                done: end,
                total,
            });
        }
        expect_success(answer.message_type())?;
        progress.flashing = false;
        Ok(())
    }

    /// The Model One erases its firmware once confirmed, then takes the new one in one message.
    fn flash_at_once(
        &mut self,
        progress: &mut Progress,
        session: &mut Session,
        target: &Target,
    ) -> Result<(), Error> {
        let firmware = target.firmware.data();
        self.confirm(target);
        let erased = session.call(&erase(firmware)?, self.timeouts.user);
        progress.flashing = !matches!(erased, Err(Error::RefusedOnDevice));
        expect_success(erased?.message_type())?;

        let total = firmware.len() as u64;
        let mut upload = FirmwareUpload::new();
        upload.set_payload(firmware.to_vec());
        // It only asks for a confirmation if the signature is not valid.
        let answer = session.call(&upload, FLASH_TIMEOUT)?;
        expect_success(answer.message_type())?;
        (self.on_event)(Event::Progress {
            stage: Stage::Firmware,
            done: total,
            total,
        });
        progress.flashing = false;
        Ok(())
    }

    fn confirm(&mut self, target: &Target) {
        (self.on_event)(Event::Confirm {
            reason: Confirmation::Update,
            compare: Some(target.release.fingerprint.to_string()),
        });
    }

    /// The firmware is installed: what fails from there does not fail the update.
    fn verify(&mut self, progress: &Progress, target: &Target) -> Result<Outcome, Error> {
        let before = &progress.state;
        (self.on_event)(Event::WaitingForReboot);
        // All but the Model One only connect once unlocked.
        if before.model != Model::One && before.has_pin != Some(false) {
            (self.on_event)(Event::Unlock);
        }
        let version = target.release.version;
        let state = match self.wait_for(
            Mode::Normal,
            self.timeouts.restart,
            "waiting for the Trezor to restart",
        ) {
            Ok((_, state)) => state,
            Err(e) => {
                (self.on_event)(Event::Warning(format!(
                    "cannot check the version of the Trezor: {e}"
                )));
                return Ok(Outcome::Unverified {
                    version: version.to_string(),
                });
            }
        };
        if let Some(installed) = state.firmware.filter(|installed| *installed != version) {
            return Err(Error::NotUpdated(format!("v{installed}")));
        }
        if before.initialized == Some(true) && state.initialized == Some(false) {
            (self.on_event)(Event::Warning(
                "the Trezor does not have its seed anymore, restore it from its backup".to_string(),
            ));
        }
        Ok(Outcome::Updated {
            version: version.to_string(),
        })
    }

    fn warn_after_error(&mut self, progress: &Progress) {
        let warning = match (progress.flashing, progress.state.model) {
            (true, Model::One | Model::T) => {
                "the firmware of the Trezor is not complete: install it with Trezor Suite, which \
                asks for the edition. Have the backup of its seed ready"
            }
            (true, _) => {
                "the firmware of the Trezor is not complete: plug it again, then update it again \
                to finish"
            }
            (false, _) if progress.left_firmware => {
                "nothing was installed: if the Trezor is still in bootloader mode, plug it again \
                to leave it"
            }
            (false, _) => return,
        };
        (self.on_event)(Event::Warning(warning.to_string()));
    }

    /// Wait for the Trezor to restart in this mode, and to answer.
    fn wait_for(
        &mut self,
        mode: Mode,
        timeout: Duration,
        reason: &'static str,
    ) -> Result<(Trezor, State), Error> {
        let start = Instant::now();
        let mut backoff = Backoff::new_ms(MAX_SLEEP_MS);
        loop {
            let found = self.find()?.filter(|trezor| trezor.mode() == Some(mode));
            // It may not answer yet, or the system may not have given access to it.
            let error = match found.map(|trezor| (trezor.state(&mut self.usb), trezor)) {
                Some((Ok(state), trezor)) => return Ok((trezor, state)),
                Some((Err(e), _)) => e,
                None => Error::Timeout(reason),
            };
            if start.elapsed() >= timeout {
                return Err(error);
            }
            backoff.snooze();
        }
    }

    /// The Trezor to update.
    ///
    /// Nothing identifies it in bootloader mode, so it has to be the only one connected.
    fn find(&mut self) -> Result<Option<Trezor>, Error> {
        let mut devices = self.usb.list()?.into_iter();
        let trezor = devices.next();
        match devices.next() {
            Some(_) => Err(Error::SeveralDevices("Trezor")),
            None => Ok(trezor),
        }
    }
}

/// Fail if the release cannot replace the installed firmware directly.
fn check_versions(state: &State, release: &Release) -> Result<(), Error> {
    for (software, installed, minimum) in [
        ("firmware", state.firmware, release.min_firmware),
        ("bootloader", state.bootloader, release.min_bootloader),
    ] {
        match installed {
            Some(installed) if installed < minimum => {
                return Err(Error::Unsupported(format!(
                    "v{} needs the {software} v{minimum} first, the Trezor has v{installed}. \
                    Update it with Trezor Suite",
                    release.version
                )))
            }
            _ => {}
        }
    }
    Ok(())
}

/// The last checks before the firmware is erased.
fn check_bootloader(bootloader: &State, before: &State, target: &Target) -> Result<(), Error> {
    let replaced =
        || Error::Unsupported("another Trezor replacing the one being updated".to_string());
    if bootloader.model != before.model {
        return Err(replaced());
    }
    check_versions(bootloader, &target.release)?;
    if bootloader.firmware.is_none() || !bootloader.has_firmware {
        return Err(Error::Unsupported(
            "a bootloader that does not tell which firmware is installed".to_string(),
        ));
    }
    if bootloader.firmware != before.firmware {
        return Err(replaced());
    }
    // The one of the Model One does not tell, its firmware did.
    if bootloader.model != Model::One && bootloader.vendor != target.firmware.vendor {
        return Err(Error::Unsupported(format!(
            "replacing a firmware of '{}' with one of '{}', it erases the seed",
            bootloader.vendor.as_deref().unwrap_or_default(),
            target.firmware.vendor.as_deref().unwrap_or_default()
        )));
    }
    Ok(())
}

fn erase(firmware: &[u8]) -> Result<FirmwareErase, Error> {
    let length = u32::try_from(firmware.len())
        .map_err(|_| Error::InvalidFirmware("it is too big".to_string()))?;
    let mut erase = FirmwareErase::new();
    erase.set_length(length);
    Ok(erase)
}

fn expect_success(answer: MessageType) -> Result<(), Error> {
    match answer {
        MessageType::MessageType_Success => Ok(()),
        answer => Err(Error::Communication(format!(
            "unexpected answer {answer:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        trezor::{
            firmware::{tests::image, Firmware},
            model::{Edition, Model, UNOFFICIAL_VENDOR},
            release::{tests::safe_5_releases, PublishedRelease, Server},
            simulator::{Installed, Simulator},
            updater::{Timeouts, Updater},
            Trezor,
        },
        update::{Confirmation, Event, Outcome, Stage, UpdateOptions},
        version::Version,
    };
    use bwk_hwi::trezor::protos::MessageType;
    use std::time::Duration;

    const BOOTLOADER: Version = Version::new(2, 1, 16);
    const OLD: Version = Version::new(2, 13, 1);

    /// The published releases of the Safe 5, with other firmwares.
    struct Files {
        releases: Vec<PublishedRelease>,
        firmware: Vec<u8>,
    }

    fn latest(model: Model) -> Version {
        match model {
            Model::One => Version::new(1, 15, 0),
            _ => Version::new(2, 13, 2),
        }
    }

    impl Files {
        fn new(model: Model, edition: Edition) -> Self {
            let version = latest(model);
            let firmware = image(model, model.vendor(edition), version);
            let fingerprint = Firmware::parse(firmware.clone()).unwrap().fingerprint();
            let mut releases = safe_5_releases();
            let release = &mut releases[0];
            release.version = [version.major, version.minor, version.patch];
            release.min_firmware_version = match model {
                Model::One => [1, 12, 0],
                Model::T => [2, 0, 8],
                _ => [2, 7, 2],
            };
            release.min_bootloader_version = match model {
                Model::One => [1, 12, 0],
                Model::T => [2, 0, 0],
                _ => [2, 1, 6],
            };
            // The other edition has the fingerprint of another firmware.
            match edition {
                Edition::Universal => release.fingerprint = fingerprint.to_string(),
                Edition::BitcoinOnly => {
                    release.fingerprint_bitcoinonly = Some(fingerprint.to_string())
                }
            }
            releases.truncate(1);
            Self { releases, firmware }
        }
    }

    impl Server for Files {
        fn releases(&self, _model: Model) -> Result<Vec<PublishedRelease>, Error> {
            Ok(self.releases.clone())
        }

        fn firmware(&self, _url: &str) -> Result<Vec<u8>, Error> {
            Ok(self.firmware.clone())
        }
    }

    struct Run {
        result: Result<Outcome, Error>,
        events: Vec<Event>,
    }

    impl Run {
        fn has_warning(&self, text: &str) -> bool {
            self.events
                .iter()
                .any(|event| matches!(event, Event::Warning(warning) if warning.contains(text)))
        }

        fn assert_unsupported(&self, reason: &str) {
            assert!(
                matches!(&self.result, Err(Error::Unsupported(e)) if e.contains(reason)),
                "{:?}",
                self.result
            );
        }
    }

    fn run_on(trezor: &Trezor, simulator: &Simulator, server: Files, force: bool) -> Run {
        let mut events = Vec::new();
        let result = Updater {
            trezor,
            options: &UpdateOptions {
                force,
                data_dir: None,
            },
            usb: simulator.clone(),
            server,
            on_event: |event| events.push(event),
            timeouts: Timeouts {
                user: Duration::from_millis(200),
                bootloader: Duration::from_millis(200),
                restart: Duration::from_millis(200),
            },
        }
        .run();
        // The last event, whatever the outcome.
        let is_done = events.last() == Some(&Event::Done);
        assert_eq!(is_done, result.is_ok());
        Run { result, events }
    }

    fn run(simulator: &Simulator, force: bool) -> Run {
        let (model, edition) = {
            let state = simulator.state();
            (state.model, state.edition)
        };
        run_on(
            &simulator.trezor(),
            simulator,
            Files::new(model, edition),
            force,
        )
    }

    fn safe_5() -> Simulator {
        Simulator::new(Model::Safe5, Edition::BitcoinOnly, OLD, BOOTLOADER)
    }

    fn updated(model: Model) -> Outcome {
        Outcome::Updated {
            version: latest(model).to_string(),
        }
    }

    fn assert_updated(simulator: &Simulator, run: &Run) {
        let state = simulator.state();
        assert_eq!(run.result.as_ref().unwrap(), &updated(state.model));
        assert_eq!(
            state.installed,
            Some(Installed {
                version: latest(state.model),
                vendor: state.model.vendor(state.edition).to_string(),
                fix_version: latest(state.model),
                is_complete: true,
            })
        );
        assert!(!state.in_bootloader);
        assert!(state.has_seed);
    }

    /// Nothing was sent to the bootloader.
    fn assert_untouched(simulator: &Simulator) {
        let state = simulator.state();
        assert!(state.has_seed);
        assert!(!state
            .messages
            .contains(&MessageType::MessageType_FirmwareErase));
    }

    #[test]
    fn test_update() {
        let simulator = safe_5();
        let run = run(&simulator, false);
        assert_updated(&simulator, &run);
        let hash = Firmware::parse(Files::new(Model::Safe5, Edition::BitcoinOnly).firmware)
            .unwrap()
            .fingerprint()
            .to_string();
        let total = 512 + 1024 + 150 * 1024;
        let progress = |done| Event::Progress {
            stage: Stage::Firmware,
            done,
            total,
        };
        assert_eq!(
            run.events,
            [
                Event::FetchingReleases,
                Event::Updating {
                    model: "Trezor Safe 5 Bitcoin-only".to_string(),
                    installed: Some("2.13.1".to_string()),
                    latest: "2.13.2".to_string(),
                },
                Event::Downloading {
                    version: "2.13.2".to_string(),
                    intermediate: false
                },
                Event::Confirm {
                    reason: Confirmation::Update,
                    compare: Some(hash.clone())
                },
                Event::WaitingForReboot,
                Event::Warning(
                    "keep the Trezor plugged until the end: an interruption can erase its seed, \
                    which then has to be restored from its backup"
                        .to_string()
                ),
                Event::Installing {
                    version: "2.13.2".to_string(),
                    intermediate: false,
                    hash: Some(hash)
                },
                progress(8 * 1024),
                progress(128 * 1024),
                progress(total),
                Event::WaitingForReboot,
                Event::Done,
            ]
        );
        assert_eq!(simulator.state().confirmations, 1);
    }

    #[test]
    fn test_update_every_model_and_edition() {
        for model in Model::ALL {
            for edition in [Edition::Universal, Edition::BitcoinOnly] {
                let (version, bootloader) = match model {
                    Model::One => (Version::new(1, 12, 1), Version::new(1, 12, 1)),
                    _ => (OLD, BOOTLOADER),
                };
                let simulator = Simulator::new(model, edition, version, bootloader);
                let run = run(&simulator, false);
                assert_updated(&simulator, &run);
                assert!(run.has_warning("keep the Trezor plugged"));
            }
        }
    }

    #[test]
    fn test_locked() {
        let simulator = safe_5();
        simulator.state().locked = true;
        let run = run(&simulator, false);
        assert_updated(&simulator, &run);
        let steps: Vec<_> = run
            .events
            .iter()
            .filter(|event| matches!(event, Event::Unlock | Event::Confirm { .. }))
            .collect();
        assert!(matches!(
            steps[..],
            [Event::Unlock, Event::Confirm { .. }, Event::Unlock]
        ));
    }

    #[test]
    fn test_already_up_to_date() {
        let simulator = safe_5();
        simulator.state().installed.as_mut().unwrap().version = latest(Model::Safe5);
        let expected = Outcome::AlreadyUpToDate {
            version: "2.13.2".to_string(),
        };
        assert_eq!(run(&simulator, false).result.unwrap(), expected);
        simulator.state().in_bootloader = true;
        let run = run(&simulator, false);
        assert_eq!(run.result.as_ref().unwrap(), &expected);
        assert!(run.has_warning("leave its bootloader"));
        assert_untouched(&simulator);
    }

    #[test]
    fn test_force() {
        let simulator = safe_5();
        simulator.state().installed.as_mut().unwrap().version = latest(Model::Safe5);
        let run = run(&simulator, true);
        assert_updated(&simulator, &run);
        // The restart, then the installation.
        assert_eq!(simulator.state().confirmations, 2);
        assert!(run.has_warning("displays a menu"));
    }

    #[test]
    fn test_downgrade() {
        let simulator = safe_5();
        simulator.state().installed.as_mut().unwrap().version = Version::new(2, 13, 3);
        assert!(matches!(
            run(&simulator, false).result,
            Err(Error::Downgrade { installed, latest })
                if installed == "2.13.3" && latest == "2.13.2"
        ));
        run(&simulator, true).assert_unsupported("can erase the seed");
        assert_untouched(&simulator);
    }

    #[test]
    fn test_resume() {
        for tells_corrupted in [true, false] {
            let simulator = safe_5();
            simulator.state().unplugged_at = Some(128 * 1024);
            simulator.state().tells_corrupted = tells_corrupted;
            let interrupted = run(&simulator, false);
            assert!(matches!(interrupted.result, Err(Error::DeviceNotFound)));
            assert!(interrupted.has_warning("update it again"));
            {
                let state = simulator.state();
                assert!(state.in_bootloader && state.has_seed);
                let installed = state.installed.as_ref().unwrap();
                assert_eq!(installed.version, latest(Model::Safe5));
                assert!(!installed.is_complete);
            }
            // It does not remember the confirmation once unplugged.
            simulator.state().forget_confirmation();
            // Leave the time to plug it again.
            simulator.state().plug();
            let run = run(&simulator, false);
            assert_updated(&simulator, &run);
        }
    }

    #[test]
    fn test_start_in_bootloader_mode() {
        let simulator = safe_5();
        simulator.state().in_bootloader = true;
        let run = run(&simulator, false);
        assert_updated(&simulator, &run);
        assert_eq!(simulator.state().confirmations, 1);

        // Their edition is not known.
        for (model, version) in [(Model::One, Version::new(1, 12, 1)), (Model::T, OLD)] {
            let simulator = Simulator::new(model, Edition::BitcoinOnly, version, BOOTLOADER);
            simulator.state().in_bootloader = true;
            self::run(&simulator, true).assert_unsupported("does not tell");
            assert_untouched(&simulator);
        }
    }

    #[test]
    fn test_interrupted_model_one() {
        let version = Version::new(1, 12, 1);
        let simulator = Simulator::new(Model::One, Edition::Universal, version, version);
        simulator.state().unplugged_at = Some(1);
        let run = run(&simulator, false);
        assert!(matches!(run.result, Err(Error::DeviceNotFound)));
        assert!(run.has_warning("keep the Trezor plugged"));
        assert!(run.has_warning("Trezor Suite"));
        simulator.state().plug();
        self::run(&simulator, false).assert_unsupported("has no firmware");
    }

    #[test]
    fn test_refused() {
        for refused in [
            MessageType::MessageType_RebootToBootloader,
            MessageType::MessageType_FirmwareErase,
        ] {
            for (model, version) in [(Model::One, Version::new(1, 12, 1)), (Model::Safe5, OLD)] {
                let simulator = Simulator::new(model, Edition::Universal, version, BOOTLOADER);
                simulator.state().refused = Some(refused);
                if refused == MessageType::MessageType_FirmwareErase && model != Model::One {
                    simulator.state().in_bootloader = true;
                }
                let run = run(&simulator, false);
                assert!(matches!(run.result, Err(Error::RefusedOnDevice)));
                assert!(!run.has_warning("not complete"));
                let state = simulator.state();
                assert!(state.has_seed);
                assert_eq!(state.installed.as_ref().unwrap().version, version);
            }
        }
    }

    #[test]
    fn test_invalid_files() {
        let files = |change: &dyn Fn(&mut Files)| {
            let mut files = Files::new(Model::Safe5, Edition::BitcoinOnly);
            change(&mut files);
            files
        };
        let simulator = safe_5();
        for files in [
            files(&|files| {
                files.firmware = image(Model::Safe3RevB, "Trezor Bitcoin-only", latest(Model::T))
            }),
            // The other edition.
            files(&|files| files.firmware = image(Model::Safe5, "Trezor", latest(Model::Safe5))),
            files(&|files| *files.firmware.last_mut().unwrap() ^= 1),
        ] {
            let run = run_on(&simulator.trezor(), &simulator, files, true);
            assert!(matches!(run.result, Err(Error::InvalidFirmware(_))));
        }
        let wrong_fingerprint = files(&|files| {
            files.releases[0].fingerprint_bitcoinonly = Some("00".repeat(32));
        });
        let run = run_on(&simulator.trezor(), &simulator, wrong_fingerprint, true);
        assert!(matches!(run.result, Err(Error::WrongHash { .. })));
        assert_untouched(&simulator);
        assert!(!simulator.state().in_bootloader);
    }

    #[test]
    fn test_refuses_to_erase_the_seed() {
        for in_bootloader in [false, true] {
            let simulator = safe_5();
            simulator.state().in_bootloader = in_bootloader;
            simulator.state().installed.as_mut().unwrap().vendor = UNOFFICIAL_VENDOR.to_string();
            run(&simulator, true).assert_unsupported("unofficial firmware");
            assert_untouched(&simulator);
        }

        let simulator = safe_5();
        simulator.state().in_bootloader = true;
        simulator.state().installed = None;
        run(&simulator, true).assert_unsupported("has no firmware");
        assert_untouched(&simulator);
    }

    #[test]
    fn test_replaced_during_the_restart() {
        for (vendor, version) in [
            // The same firmware from the other edition.
            ("Trezor", OLD),
            ("Trezor Bitcoin-only", Version::new(2, 13, 3)),
        ] {
            let simulator = safe_5();
            simulator.state().replaced_on_restart = Some(Installed {
                version,
                vendor: vendor.to_string(),
                fix_version: version,
                is_complete: true,
            });
            let run = run(&simulator, true);
            run.assert_unsupported("replacing");
            assert!(run.has_warning("nothing was installed"));
            assert_untouched(&simulator);
        }
    }

    #[test]
    fn test_too_old() {
        let version = Version::new(2, 7, 1);
        let simulator = Simulator::new(Model::Safe5, Edition::Universal, version, BOOTLOADER);
        run(&simulator, true).assert_unsupported("needs the firmware v2.7.2 first");
        assert_untouched(&simulator);

        let simulator =
            Simulator::new(Model::Safe5, Edition::Universal, OLD, Version::new(2, 1, 5));
        run(&simulator, true).assert_unsupported("needs the bootloader v2.1.6 first");
        assert_untouched(&simulator);
    }

    #[test]
    fn test_old_firmwares_of_the_model_t() {
        let bootloader = Version::new(2, 0, 3);
        for version in [Version::new(2, 6, 4), Version::new(2, 5, 3)] {
            let simulator = Simulator::new(Model::T, Edition::BitcoinOnly, version, bootloader);
            let run = run(&simulator, false);
            assert_updated(&simulator, &run);
            assert_eq!(simulator.state().confirmations, 2);
            assert!(run.has_warning("keep the Trezor plugged"));
        }
        // It has to be plugged by hand, which nobody does here.
        let version = Version::new(2, 5, 2);
        let simulator = Simulator::new(Model::T, Edition::BitcoinOnly, version, bootloader);
        let run = run(&simulator, false);
        assert!(matches!(run.result, Err(Error::Timeout(_))));
        assert!(run.has_warning("with a finger on its screen"));
        assert_untouched(&simulator);
    }

    #[test]
    fn test_several_devices() {
        let simulator = safe_5();
        simulator.state().plugged_on_restart = Some(simulator.trezor());
        let run = run(&simulator, false);
        assert!(matches!(run.result, Err(Error::SeveralDevices("Trezor"))));
        assert_untouched(&simulator);
        simulator.state().plug();
        let run = self::run(&simulator, false);
        assert!(matches!(run.result, Err(Error::SeveralDevices("Trezor"))));
    }

    #[test]
    fn test_not_connected() {
        let simulator = safe_5();
        let trezor = simulator.trezor();
        simulator.state().restart();
        simulator.state().plug();
        let files = Files::new(Model::Safe5, Edition::BitcoinOnly);
        let run = run_on(&trezor, &simulator, files, false);
        assert!(matches!(run.result, Err(Error::DeviceNotFound)));
    }

    #[test]
    fn test_safe_7() {
        let simulator = safe_5();
        simulator.state().is_thp = true;
        run(&simulator, true).assert_unsupported("Safe 7 is not supported yet");
        assert_untouched(&simulator);
    }

    #[test]
    fn test_after_the_update() {
        let simulator = safe_5();
        simulator.state().is_lost_once_updated = true;
        let run = run(&simulator, false);
        assert_eq!(
            run.result.as_ref().unwrap(),
            &Outcome::Unverified {
                version: "2.13.2".to_string()
            }
        );
        assert!(run.has_warning("cannot check the version"));

        let simulator = safe_5();
        simulator.state().keeps_version = true;
        assert!(matches!(
            self::run(&simulator, false).result,
            Err(Error::NotUpdated(version)) if version == "v2.9.0"
        ));
    }
}
