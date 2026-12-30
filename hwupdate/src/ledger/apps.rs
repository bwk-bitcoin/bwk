//! The apps that can be installed and updated.

use crate::{
    error::Error,
    ledger::{
        apdu::{command, Exchange, ANSWER_TIMEOUT},
        api::AppInfo,
        error::LedgerError,
        firmware_info::FirmwareInfo,
        hsm::{Hsm, Session},
        reader::Reader,
    },
    update::{Confirmation, Event, Outcome, Stage},
};
use bitcoin::hex::DisplayHex;
use serde::{Deserialize, Serialize};
use std::{thread, time::Duration};

// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/hw/installApp.ts
const INSTALL_RETRIES: usize = 5;
const INSTALL_RETRY_DELAY: Duration = Duration::from_millis(500);
/// The old firmwares misbehave without a delay between two operations on the apps:
/// `MANAGER_INSTALL_DELAY` in Ledger Live.
pub const DELAY_BETWEEN_APPS: Duration = Duration::from_secs(1);

const HASH_SIZE: usize = 32;
const LIST_FORMAT: u8 = 1;

/// The apps to install and update. The backups on disk hold the names given to serde.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum App {
    #[serde(rename = "Mainnet")]
    Bitcoin,
    /// For all the test networks.
    #[serde(rename = "Testnet")]
    BitcoinTest,
    OpenPgp,
    /// Not the OpenPGP one: a PGP and SSH agent that a computer asks for signatures.
    SshAgent,
    /// FIDO2 and U2F, in place of the older `Fido U2F` app.
    SecurityKey,
}

impl App {
    /// A device may not have them all: it depends on its model and its firmware.
    pub const ALL: [App; 5] = [
        App::Bitcoin,
        App::BitcoinTest,
        App::OpenPgp,
        App::SshAgent,
        App::SecurityKey,
    ];

    /// Its name on the device and in Ledger's catalog.
    pub fn name(&self) -> &'static str {
        match self {
            App::Bitcoin => "Bitcoin",
            App::BitcoinTest => "Bitcoin Test",
            App::OpenPgp => "OpenPGP",
            App::SshAgent => "SSH/PGP Agent",
            App::SecurityKey => "Security Key",
        }
    }

    pub fn named(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|app| app.name().eq_ignore_ascii_case(name))
    }

    /// Ledger's server changes the app each time it installs it, to set its counter: its hash
    /// never tells the version. See `appsWithDynamicHashes` in Ledger Live:
    /// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/apps/listApps.ts
    fn has_dynamic_hash(&self) -> bool {
        *self == App::SecurityKey
    }

    /// What the app keeps on the device, and that is erased with it: when it is updated or
    /// removed, and when the firmware is updated. `None` if it only keeps settings.
    pub fn lost_data(&self) -> Option<&'static str> {
        match self {
            // Only settings: the Bitcoin app is stateless, and the agent derives its keys from the
            // seed for each request.
            // https://github.com/LedgerHQ/app-bitcoin-new/blob/develop/doc/wallet.md
            // https://github.com/LedgerHQ/app-ssh-agent/blob/59c1e6d/src/business.c
            App::Bitcoin | App::BitcoinTest | App::SshAgent => None,
            // https://github.com/LedgerHQ/app-openpgp/blob/daa3427/README.md#known-limitations
            App::OpenPgp => Some(
                "its keys, its PINs and its data: only the keys generated in its seed mode can be \
                 generated again, with the same recovery phrase",
            ),
            // The accounts use keys derived from the seed, but for the passkeys. These are
            // disabled since v1.6.4:
            // https://github.com/LedgerHQ/app-security-key/blob/f4b448f/README.md#known-limitations
            App::SecurityKey => {
                Some("its FIDO PIN, and the passkeys that a version before 1.6.4 saved")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedApp {
    pub name: String,
    pub hash: String,
    /// Language packs are listed too, and look like sideloaded apps.
    pub is_official: bool,
}

/// The user may have to let Ledger manage the device.
pub fn list(
    device: &impl Exchange,
    info: &FirmwareInfo,
    on_event: &mut dyn FnMut(Event),
) -> Result<Vec<ListedApp>, Error> {
    if !info.manager_allowed {
        on_event(Event::Confirm {
            reason: Confirmation::VendorAccess,
            compare: None,
        });
    }
    let mut page = device
        .exchange(&command(0xe0, 0xde, 0x00, &[]), None)?
        .success()?;
    let mut apps = Vec::new();
    while !page.is_empty() {
        apps.extend(parse_list(&page)?);
        page = device
            .exchange(&command(0xe0, 0xdf, 0x00, &[]), Some(ANSWER_TIMEOUT))?
            .success()?;
    }
    Ok(apps)
}

/// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/hw/listApps.ts
fn parse_list(page: &[u8]) -> Result<Vec<ListedApp>, Error> {
    let mut reader = Reader::new(page);
    let format = reader.byte("list of apps")?;
    if format != LIST_FORMAT {
        return Err(
            LedgerError::InvalidAnswer(format!("unknown format {format} of the apps")).into(),
        );
    }
    let mut apps = Vec::new();
    while !reader.is_empty() {
        // It counts itself.
        let len = usize::from(reader.byte("app")?).saturating_sub(1);
        let mut entry = Reader::new(reader.bytes(len, "app")?);
        // The size in blocks, then the flags.
        entry.bytes(4, "app size and flags")?;
        let code_hash = entry.bytes(HASH_SIZE, "app code hash")?;
        let hash = entry.bytes(HASH_SIZE, "app hash")?;
        let name = entry.string("app name")?;
        if !entry.is_empty() {
            return Err(
                LedgerError::InvalidAnswer(format!("too much data for the app {name}")).into(),
            );
        }
        apps.push(ListedApp {
            name,
            hash: hash.to_lower_hex_string(),
            is_official: code_hash.iter().any(|byte| *byte != 0),
        });
    }
    Ok(apps)
}

pub fn find(apps: &[ListedApp], app: App) -> Option<&ListedApp> {
    apps.iter()
        .find(|listed| App::named(&listed.name) == Some(app))
}

/// Update the app if it is not the latest one. Its latest version has to be removed then
/// installed: everything is checked before.
///
/// `accept_data_loss` is needed for an app that has some [`App::lost_data`].
pub fn update(
    device: &impl Exchange,
    hsm: &impl Hsm,
    target_id: u32,
    installed: &InstalledVersion,
    latest: &AppInfo,
    accept_data_loss: bool,
    on_event: &mut dyn FnMut(Event),
) -> Result<Outcome, Error> {
    match installed.is_older_than(latest) {
        Some(true) => {}
        Some(false) => {
            return Ok(Outcome::AlreadyUpToDate {
                version: installed
                    .version
                    .clone()
                    .unwrap_or_else(|| latest.version.clone()),
            });
        }
        None => return Err(LedgerError::UnknownAppVersion(installed.app.name()).into()),
    }
    if let Some(lost) = installed.app.lost_data().filter(|_| !accept_data_loss) {
        let app = installed.app.name();
        return Err(LedgerError::DataLoss { app, lost }.into());
    }
    remove(device, hsm, target_id, latest, on_event)?;
    thread::sleep(DELAY_BETWEEN_APPS);
    install(device, hsm, target_id, latest, on_event)?;
    Ok(Outcome::Updated {
        version: latest.version.clone(),
    })
}

/// `latest` removes any version of the app.
pub fn remove(
    device: &impl Exchange,
    hsm: &impl Hsm,
    target_id: u32,
    latest: &AppInfo,
    on_event: &mut dyn FnMut(Event),
) -> Result<(), Error> {
    let delete = latest.removal().ok_or_else(|| {
        Error::Unsupported(format!("the {} app cannot be removed", latest.version_name))
    })?;
    let session = Session::RemoveApp {
        target_id,
        app: latest,
        delete,
    };
    run(device, hsm, session, Stage::RemovingApp, on_event)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledVersion {
    pub app: App,
    pub version: Option<String>,
    pub hash: String,
}

impl InstalledVersion {
    /// If a version is not a valid one, any other app is taken for a newer one. `None` if the hash
    /// does not tell either.
    ///
    /// Same as `isUpdateAvailable` in Ledger Live:
    /// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/apps/listApps.ts
    pub fn is_older_than(&self, latest: &AppInfo) -> Option<bool> {
        match (
            self.version.as_deref().and_then(parse_version),
            parse_version(&latest.version),
        ) {
            (Some(installed), Some(latest)) => Some(installed.cmp_precedence(&latest).is_lt()),
            _ if self.hash.eq_ignore_ascii_case(&latest.hash) => Some(false),
            _ => (!self.app.has_dynamic_hash()).then_some(true),
        }
    }
}

fn parse_version(version: &str) -> Option<semver::Version> {
    semver::Version::parse(version.trim().trim_start_matches(['v', '='])).ok()
}

/// Retries, as Ledger Live does.
pub fn install(
    device: &impl Exchange,
    hsm: &impl Hsm,
    target_id: u32,
    app: &AppInfo,
    on_event: &mut dyn FnMut(Event),
) -> Result<(), Error> {
    on_event(Event::Installing {
        version: app.version.clone(),
        intermediate: false,
        hash: None,
    });
    let session = Session::InstallApp { target_id, app };
    for _ in 0..INSTALL_RETRIES {
        match run(device, hsm, session, Stage::InstallingApp, on_event) {
            Err(error) if can_retry(&error) => {
                on_event(Event::Warning(format!(
                    "cannot install the {} app, trying again: {error}",
                    app.version_name
                )));
                thread::sleep(INSTALL_RETRY_DELAY);
            }
            result => return result,
        }
    }
    run(device, hsm, session, Stage::InstallingApp, on_event)
}

/// The same error would come again, unless the user does something.
fn can_retry(error: &Error) -> bool {
    !matches!(
        error,
        Error::RefusedOnDevice
            | Error::Ledger(
                LedgerError::Locked
                    | LedgerError::NotEnoughSpace
                    | LedgerError::AppAlreadyInstalled
                    | LedgerError::MissingDependency
                    | LedgerError::NotOnDashboard
            )
    )
}

fn run(
    device: &impl Exchange,
    hsm: &impl Hsm,
    session: Session,
    stage: Stage,
    on_event: &mut dyn FnMut(Event),
) -> Result<(), Error> {
    hsm.run(device, session, &mut |event| {
        on_event(event.for_stage(stage))
    })?;
    Ok(())
}

/// https://github.com/LedgerHQ/ledger-live/blob/5a0a1aa5dc183116839851b79bceb6704f1de4b9/libs/ledger-live-common/src/hw/openApp.ts
pub fn open(
    device: &impl Exchange,
    app: App,
    on_event: &mut dyn FnMut(Event),
) -> Result<(), Error> {
    on_event(Event::Confirm {
        reason: Confirmation::OpenApp,
        compare: None,
    });
    device
        .exchange(&command(0xe0, 0xd8, 0x00, app.name().as_bytes()), None)?
        .success()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        ledger::{
            apps::{find, install, list, open, remove, update, App, InstalledVersion, ListedApp},
            error::LedgerError,
            firmware_info::FirmwareInfo,
            hsm::{HsmEvent, Session},
            test_utils::{app_entry, app_info, get_version, MockDevice, MockHsm},
        },
        update::{Confirmation, Event, Outcome, Stage},
    };
    use bitcoin::hex::FromHex;
    use std::{cell::RefCell, rc::Rc};

    fn info() -> FirmwareInfo {
        FirmwareInfo::parse(&get_version(0x3300_0004, "2.2.3", "2.30")).unwrap()
    }

    #[test]
    fn test_list() {
        let first = [vec![0x01], app_entry("Bitcoin", 0xaa, 0xab)].concat();
        let second = [vec![0x01], app_entry("Bitcoin Test", 0x00, 0x01)].concat();
        let mut pages = vec![vec![], second, first];
        let device = MockDevice::new(move |_| (pages.pop().unwrap(), 0x9000));
        let mut events = Vec::new();
        let apps = list(&device, &info(), &mut |e| events.push(e)).unwrap();
        assert_eq!(
            apps,
            vec![
                ListedApp {
                    name: "Bitcoin".to_string(),
                    hash: "ab".repeat(32),
                    is_official: true,
                },
                ListedApp {
                    name: "Bitcoin Test".to_string(),
                    hash: "01".repeat(32),
                    is_official: false,
                },
            ]
        );
        assert_eq!(find(&apps, App::BitcoinTest), Some(&apps[1]));
        assert_eq!(find(&apps[1..], App::Bitcoin), None);
        assert_eq!(
            device.sent().iter().map(|apdu| apdu[1]).collect::<Vec<_>>(),
            vec![0xde, 0xdf, 0xdf]
        );
        assert_eq!(
            events,
            vec![Event::Confirm {
                reason: Confirmation::VendorAccess,
                compare: None
            }]
        );
    }

    /// Recorded from a device by Ledger Live:
    /// https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledger-live-common/src/hw/listApps.test.ts
    #[test]
    fn test_list_of_a_real_device() {
        const PAGES: [&str; 2] = [
            "014a00a9c800ca7997e619639b55841fc17802ff0e88073206953ccedac2860a024079e6894236a6b759\
             373ec2a02c27883887170dfe4a2cf13f96ded7d661ef0fb708f435c0044c69646f",
            "014a0da7ca009f838b6d044cb86ecd6d4934db1d4cdf2e51df62f4d2e60dafd1f7597355d33e5c9b102e\
             e3a64ff75bef54902b38951c87fff03ceb79bddb17da3cb4c7f3b2d3044e4541524d0dfdca505a838980\
             6255e4025206a00d1a60d816973c3eca7fcee0d4a412b200b7e70f75cf33fb31b401fda1ad440f0a2bab\
             b1ac5a833a3ddd06a5a09481300316f6b07b07426974636f696e",
        ];
        let mut pages = vec![vec![]];
        pages.extend(PAGES.iter().rev().map(|page| Vec::from_hex(page).unwrap()));
        let device = MockDevice::new(move |_| (pages.pop().unwrap(), 0x9000));
        let apps = list(&device, &info(), &mut |_| {}).unwrap();
        let names: Vec<_> = apps.iter().map(|app| app.name.as_str()).collect();
        assert_eq!(names, vec!["Lido", "NEAR", "Bitcoin"]);
        assert_eq!(
            apps[2].hash,
            "cf33fb31b401fda1ad440f0a2babb1ac5a833a3ddd06a5a09481300316f6b07b"
        );
        assert!(apps.iter().all(|app| app.is_official));
    }

    #[test]
    fn test_invalid_list() {
        let valid = [vec![0x01], app_entry("Bitcoin", 0xaa, 0xab)].concat();
        let mut too_long = valid.clone();
        too_long[1] += 1;
        too_long.push(0);
        for page in [
            vec![0x02],
            valid[..valid.len() - 1].to_vec(),
            too_long,
            vec![0x01, 0x00],
            vec![0x01, 0x01, 0x00],
        ] {
            let device = MockDevice::new(move |_| (page.clone(), 0x9000));
            assert!(matches!(
                list(&device, &info(), &mut |_| {}),
                Err(Error::Ledger(LedgerError::InvalidAnswer(_)))
            ));
        }
    }

    #[test]
    fn test_list_refused() {
        let device = MockDevice::new(|_| (vec![], 0x5501));
        assert!(matches!(
            list(&device, &info(), &mut |_| {}),
            Err(Error::RefusedOnDevice)
        ));
    }

    #[test]
    fn test_is_older_than() {
        for (installed, latest, same_hash, expected) in [
            (Some("2.1.2"), "2.1.3", false, true),
            (Some("2.1.3"), "2.1.3", false, false),
            (Some("2.2.0"), "2.1.3", false, false),
            (Some("2.1.3-rc1"), "2.1.3", true, true),
            (Some("2.1.3"), "2.1.3-rc1", false, false),
            (Some("2.1.3-rc.2"), "2.1.3-rc.10", true, true),
            (Some("v2.1.3+build"), "=2.1.3", false, false),
            // Compares the hashes.
            (None, "2.1.3", false, true),
            (None, "2.1.3", true, false),
            (Some("weird"), "2.1.3", false, true),
            (Some("1.2"), "1.2.3", false, true),
        ] {
            let installed = InstalledVersion {
                app: App::Bitcoin,
                version: installed.map(str::to_string),
                hash: if same_hash { "00FF" } else { "aa" }.to_string(),
            };
            assert_eq!(
                installed.is_older_than(&app_info("Bitcoin", latest)),
                Some(expected),
                "{installed:?} {latest}"
            );
        }
    }

    fn old() -> InstalledVersion {
        InstalledVersion {
            app: App::Bitcoin,
            version: Some("2.1.2".to_string()),
            hash: "aa".to_string(),
        }
    }

    #[test]
    fn test_update() {
        let device = MockDevice::new(|_| (vec![], 0x9000));
        let hsm = MockHsm::new(|_, _, on_event| {
            on_event(HsmEvent::Progress { done: 1, total: 1 });
            Ok(None)
        });
        let app = app_info("Bitcoin", "2.1.3");
        let mut events = Vec::new();
        let outcome = update(&device, &hsm, 1, &old(), &app, false, &mut |e| {
            events.push(e)
        })
        .unwrap();
        assert_eq!(
            outcome,
            Outcome::Updated {
                version: "2.1.3".to_string()
            }
        );
        let progress = |stage| Event::Progress {
            stage,
            done: 1,
            total: 1,
        };
        assert_eq!(
            events,
            vec![
                progress(Stage::RemovingApp),
                Event::Installing {
                    version: "2.1.3".to_string(),
                    intermediate: false,
                    hash: None
                },
                progress(Stage::InstallingApp),
            ]
        );
    }

    #[test]
    fn test_no_update() {
        let device = MockDevice::new(|_| (vec![], 0x9000));
        let hsm = MockHsm::new(|_, _, _| panic!("nothing to do"));
        let app = app_info("Bitcoin", "2.1.2");
        assert_eq!(
            update(&device, &hsm, 1, &old(), &app, false, &mut |_| {}).unwrap(),
            Outcome::AlreadyUpToDate {
                version: "2.1.2".to_string()
            }
        );

        for delete in [None, Some(String::new())] {
            let mut app = app_info("Bitcoin", "2.1.3");
            app.delete = delete;
            assert!(matches!(
                update(&device, &hsm, 1, &old(), &app, false, &mut |_| {}),
                Err(Error::Unsupported(_))
            ));
        }
    }

    #[test]
    fn test_data_loss() {
        let device = MockDevice::new(|_| (vec![], 0x9000));
        for app in [App::OpenPgp, App::SecurityKey] {
            let installed = InstalledVersion { app, ..old() };
            let latest = app_info(app.name(), "2.1.3");
            let hsm = MockHsm::new(|_, _, _| panic!("not accepted"));
            assert!(matches!(
                update(&device, &hsm, 1, &installed, &latest, false, &mut |_| {}),
                Err(Error::Ledger(LedgerError::DataLoss { .. }))
            ));
            let same = app_info(app.name(), "2.1.2");
            assert!(matches!(
                update(&device, &hsm, 1, &installed, &same, true, &mut |_| {}),
                Ok(Outcome::AlreadyUpToDate { .. })
            ));
            assert!(matches!(
                update(&device, &hsm, 1, &installed, &same, false, &mut |_| {}),
                Ok(Outcome::AlreadyUpToDate { .. })
            ));

            let hsm = MockHsm::new(|_, _, _| Ok(None));
            assert!(matches!(
                update(&device, &hsm, 1, &installed, &latest, true, &mut |_| {}),
                Ok(Outcome::Updated { .. })
            ));
        }
    }

    #[test]
    fn test_remove() {
        let device = MockDevice::new(|_| (vec![], 0x9000));
        let hsm = MockHsm::new(|_, session, on_event| {
            assert!(matches!(session, Session::RemoveApp { delete: "del", .. }));
            on_event(HsmEvent::Progress { done: 1, total: 1 });
            Ok(None)
        });
        let mut app = app_info("Ethereum", "1.22.0");
        let mut events = Vec::new();
        remove(&device, &hsm, 1, &app, &mut |e| events.push(e)).unwrap();
        assert_eq!(
            events,
            vec![Event::Progress {
                stage: Stage::RemovingApp,
                done: 1,
                total: 1
            }]
        );

        let refused = MockHsm::new(|_, _, _| Err(Error::RefusedOnDevice));
        assert!(matches!(
            remove(&device, &refused, 1, &app, &mut |_| {}),
            Err(Error::RefusedOnDevice)
        ));

        app.delete = None;
        let unused = MockHsm::new(|_, _, _| panic!("nothing removes it"));
        assert!(matches!(
            remove(&device, &unused, 1, &app, &mut |_| {}),
            Err(Error::Unsupported(_))
        ));
    }

    /// It could be the latest one: it is not removed.
    #[test]
    fn test_unknown_version() {
        let device = MockDevice::new(|_| (vec![], 0x9000));
        let hsm = MockHsm::new(|_, _, _| panic!("the version is unknown"));
        let installed = InstalledVersion {
            app: App::SecurityKey,
            version: None,
            hash: "aa".to_string(),
        };
        let latest = app_info("Security Key", "1.7.4");
        assert!(matches!(
            update(&device, &hsm, 1, &installed, &latest, true, &mut |_| {}),
            Err(Error::Ledger(LedgerError::UnknownAppVersion(_)))
        ));
    }

    /// Fails with each error in turn, from the last one, then succeeds.
    fn failing_hsm(errors: Vec<LedgerError>) -> (MockHsm, Rc<RefCell<usize>>) {
        let errors = RefCell::new(errors);
        let sessions = Rc::new(RefCell::new(0));
        let sessions_cloned = sessions.clone();
        let hsm = MockHsm::new(move |_, session, _| {
            assert!(matches!(session, Session::InstallApp { .. }));
            *sessions_cloned.borrow_mut() += 1;
            errors
                .borrow_mut()
                .pop()
                .map_or(Ok(None), |error| Err(error.into()))
        });
        (hsm, sessions)
    }

    #[test]
    fn test_install_retries() {
        let device = MockDevice::new(|_| (vec![], 0x9000));
        let app = app_info("Bitcoin", "2.1.3");
        let (hsm, sessions) = failing_hsm(vec![LedgerError::ConnectionClosed]);
        let mut warnings = 0;
        install(&device, &hsm, 1, &app, &mut |event| {
            warnings += usize::from(matches!(event, Event::Warning(_)));
        })
        .unwrap();
        assert_eq!((*sessions.borrow(), warnings), (2, 1));

        let errors = (0..10).map(|_| LedgerError::ConnectionClosed).collect();
        let (hsm, sessions) = failing_hsm(errors);
        assert!(matches!(
            install(&device, &hsm, 1, &app, &mut |_| {}),
            Err(Error::Ledger(LedgerError::ConnectionClosed))
        ));
        assert_eq!(*sessions.borrow(), 6);

        let (hsm, sessions) = failing_hsm(vec![LedgerError::NotEnoughSpace]);
        assert!(matches!(
            install(&device, &hsm, 1, &app, &mut |_| {}),
            Err(Error::Ledger(LedgerError::NotEnoughSpace))
        ));
        assert_eq!(*sessions.borrow(), 1);
    }

    #[test]
    fn test_open() {
        let device = MockDevice::new(|_| (vec![], 0x9000));
        let mut events = Vec::new();
        open(&device, App::BitcoinTest, &mut |e| events.push(e)).unwrap();
        assert_eq!(
            device.sent(),
            vec![b"\xe0\xd8\x00\x00\x0cBitcoin Test".to_vec()]
        );
        assert_eq!(
            events,
            vec![Event::Confirm {
                reason: Confirmation::OpenApp,
                compare: None
            }]
        );

        let device = MockDevice::new(|_| (vec![], 0x5501));
        assert!(matches!(
            open(&device, App::Bitcoin, &mut |_| {}),
            Err(Error::RefusedOnDevice)
        ));
    }
}
