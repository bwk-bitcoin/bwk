//! What is installed on the device, and what can be.

use crate::{
    error::Error,
    ledger::{
        apdu::Exchange,
        api::{Api, AppInfo, KnownApp, LatestApps},
        apps::{self, App, InstalledVersion, ListedApp},
        error::LedgerError,
        firmware_info::FirmwareInfo,
        storage::{self, Memory, Storage},
    },
    update::Event,
};

/// The type of the apps that are for a coin, in the catalog.
const CURRENCY: &str = "currency";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Apps {
    /// Without the language packs and the sideloaded apps.
    pub installed: Vec<InstalledApp>,
    /// Those of [`App::ALL`] that are not installed, and that Ledger publishes for this device and
    /// its firmware.
    pub available: Vec<AvailableApp>,
    /// `None` if something is missing to compute it.
    pub storage: Option<Storage>,
}

/// An app of the device, whatever it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledApp {
    pub name: String,
    /// `None` if Ledger does not know the app, or cannot tell its version.
    pub version: Option<String>,
    /// `None` if nothing tells, and for the apps that are not in [`App`].
    pub update_available: Option<bool>,
    /// What it takes on the device, in bytes. `None` if Ledger does not tell.
    pub size: Option<u64>,
    /// Removing it does not affect the coins: their keys come from the seed.
    /// https://support.ledger.com/article/4404382258961-zd
    pub is_coin: bool,
    /// The app that cannot be removed before this one.
    pub needs: Option<String>,
    /// Whether Ledger's server can remove it.
    pub can_remove: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvailableApp {
    pub app: App,
    pub version: String,
    /// What it takes on the device, in bytes. `None` if Ledger does not tell.
    pub size: Option<u64>,
}

/// The apps of the device with what Ledger tells about them.
pub struct Inventory {
    entries: Vec<Entry>,
    pub latest: LatestApps,
    /// `None` for an unknown model.
    memory: Option<Memory>,
}

struct Entry {
    listed: ListedApp,
    /// `None` for the apps that are not official too: Ledger is not asked about them.
    known: Option<KnownApp>,
}

impl Inventory {
    /// The user may have to let Ledger manage the device.
    pub fn read(
        device: &impl Exchange,
        info: &FirmwareInfo,
        api: &Api,
        on_event: &mut dyn FnMut(Event),
    ) -> Result<Self, Error> {
        let listed = apps::list(device, info, on_event)?;
        on_event(Event::FetchingReleases);
        let hashes: Vec<_> = official(&listed).map(|app| app.hash.clone()).collect();
        let known = api.known_apps(&hashes)?;
        let latest = api.latest_apps(info.target_id, &info.version, info.provider)?;
        Ok(Self::new(listed, known, latest, Memory::of(info)))
    }

    /// `known` is about the official apps, in the same order.
    fn new(
        listed: Vec<ListedApp>,
        known: Vec<Option<KnownApp>>,
        latest: LatestApps,
        memory: Option<Memory>,
    ) -> Self {
        let mut known = known.into_iter();
        let entries = listed
            .into_iter()
            .map(|listed| Entry {
                known: listed.is_official.then(|| known.next().flatten()).flatten(),
                listed,
            })
            .collect();
        Self {
            entries,
            latest,
            memory,
        }
    }

    pub fn apps(&self, storage: Option<Storage>) -> Apps {
        Apps {
            installed: self.official().map(|entry| self.describe(entry)).collect(),
            available: App::ALL
                .into_iter()
                .filter(|app| self.installed_version(*app).is_none())
                .filter_map(|app| {
                    let latest = self.latest.get(app).ok()?;
                    Some(AvailableApp {
                        app,
                        version: latest.version.clone(),
                        size: self.size_of(latest.bytes),
                    })
                })
                .collect(),
            storage,
        }
    }

    fn official(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|entry| entry.listed.is_official)
    }

    fn size_of(&self, bytes: Option<u64>) -> Option<u64> {
        self.memory?.size_of(bytes)
    }

    /// The size of the latest version if the one of the installed version is unknown, as Ledger
    /// Live does.
    fn installed_size(&self, entry: &Entry) -> Option<u64> {
        let installed = entry.known.as_ref().and_then(|known| known.bytes);
        let latest = || self.latest.find(&entry.listed.name)?.bytes;
        self.size_of(installed.or_else(latest))
    }

    pub fn storage(
        &self,
        device: &impl Exchange,
        info: &FirmwareInfo,
        api: &Api,
    ) -> Option<Storage> {
        let sizes: Vec<_> = self
            .official()
            .map(|entry| self.installed_size(entry))
            .collect();
        storage::read(device, info, api, &sizes)
    }

    /// Before `app` is installed, in place of its installed version if it has one.
    pub fn check_room(&self, app: App, storage: Option<Storage>) -> Result<(), Error> {
        let (Some(storage), Some(memory)) = (storage, self.memory) else {
            return Ok(());
        };
        let replaced = self
            .official()
            .find(|entry| App::named(&entry.listed.name) == Some(app))
            .and_then(|entry| self.installed_size(entry));
        storage.check_room(self.latest.get(app)?, memory, replaced.unwrap_or(0))
    }

    fn describe(&self, entry: &Entry) -> InstalledApp {
        let app = App::named(&entry.listed.name);
        let update_available = app.and_then(|app| {
            let latest = self.latest.get(app).ok()?;
            entry.version_of(app).is_older_than(latest)
        });
        let (application_type, needs) = self.kind(entry);
        InstalledApp {
            is_coin: application_type == Some(CURRENCY),
            needs: needs.map(str::to_string),
            can_remove: self.removable(&entry.listed.name).is_ok(),
            name: entry.listed.name.clone(),
            version: entry.known.as_ref().map(|known| known.version.clone()),
            update_available,
            size: self.installed_size(entry),
        }
    }

    /// The type of the app and the one it needs. Of its latest version if nothing tells for the
    /// installed one.
    fn kind<'a>(&'a self, entry: &'a Entry) -> (Option<&'a str>, Option<&'a str>) {
        let (application_type, needs) = match (&entry.known, self.latest.find(&entry.listed.name)) {
            (Some(known), _) => (&known.application_type, &known.parent_name),
            (None, Some(latest)) => (&latest.application_type, &latest.parent_name),
            (None, None) => (&None, &None),
        };
        (
            application_type.as_deref(),
            needs.as_deref().filter(|name| !name.is_empty()),
        )
    }

    /// What removes the app `name`. Fails if it is not installed, if other apps need it, or if
    /// Ledger does not publish it for this device.
    pub fn removable(&self, name: &str) -> Result<&AppInfo, Error> {
        let is_named = |entry: &Entry| entry.listed.name.eq_ignore_ascii_case(name);
        let entry = self
            .entries
            .iter()
            .find(|entry| is_named(entry))
            .ok_or(LedgerError::AppNotInstalled)?;
        let needed_by: Vec<_> = self
            .official()
            .filter(|other| {
                self.kind(other)
                    .1
                    .is_some_and(|needs| needs.eq_ignore_ascii_case(name))
            })
            .map(|other| other.listed.name.as_str())
            .collect();
        if !needed_by.is_empty() {
            return Err(LedgerError::NeededBy(needed_by.join(", ")).into());
        }
        self.latest
            .find(name)
            .filter(|latest| entry.listed.is_official && latest.removal().is_some())
            .ok_or_else(|| LedgerError::NotRemovable(entry.listed.name.clone()).into())
    }

    /// `None` if it is not installed. It may be sideloaded.
    pub fn installed_version(&self, app: App) -> Option<InstalledVersion> {
        self.entries
            .iter()
            .find(|entry| App::named(&entry.listed.name) == Some(app))
            .map(|entry| entry.version_of(app))
    }
}

impl Entry {
    fn version_of(&self, app: App) -> InstalledVersion {
        InstalledVersion {
            app,
            version: self.known.as_ref().map(|known| known.version.clone()),
            hash: self.listed.hash.clone(),
        }
    }
}

fn official(listed: &[ListedApp]) -> impl Iterator<Item = &ListedApp> {
    listed.iter().filter(|app| app.is_official)
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        ledger::{
            api::{KnownApp, LatestApps},
            apps::{App, ListedApp},
            error::LedgerError,
            firmware_info::FirmwareInfo,
            inventory::Inventory,
            storage::{Memory, Storage},
            test_utils::get_version,
        },
    };

    const CATALOG: &str = include_str!("../../tests/data/ledger_apps_stax.json");

    fn latest() -> LatestApps {
        LatestApps::parse(serde_json::from_str(CATALOG).unwrap()).unwrap()
    }

    fn listed(name: &str, is_official: bool) -> ListedApp {
        ListedApp {
            name: name.to_string(),
            hash: "aa".to_string(),
            is_official,
        }
    }

    fn known(version: &str) -> Option<KnownApp> {
        Some(KnownApp {
            version: version.to_string(),
            bytes: Some(1000),
            application_type: Some("tool".to_string()),
            parent_name: None,
        })
    }

    fn inventory(
        listed: Vec<ListedApp>,
        known: Vec<Option<KnownApp>>,
        latest: LatestApps,
    ) -> Inventory {
        let info = FirmwareInfo::parse(&get_version(0x3320_0004, "1.10.0", "5.31.1")).unwrap();
        Inventory::new(listed, known, latest, Memory::of(&info))
    }

    #[test]
    fn test_apps() {
        let inventory = inventory(
            vec![
                listed("Bitcoin", true),
                listed("bolos_pack_fr", false),
                listed("OpenPGP", true),
                listed("Ethereum", true),
                listed("Security Key", true),
            ],
            vec![known("2.4.5"), known("2.7.0"), known("1.12.0"), None],
            latest(),
        );
        let apps = inventory.apps(None);
        let installed: Vec<_> = apps
            .installed
            .iter()
            .map(|app| {
                (
                    app.name.as_str(),
                    app.version.as_deref(),
                    app.update_available,
                )
            })
            .collect();
        assert_eq!(
            installed,
            vec![
                ("Bitcoin", Some("2.4.5"), Some(true)),
                ("OpenPGP", Some("2.7.0"), Some(false)),
                ("Ethereum", Some("1.12.0"), None),
                ("Security Key", None, None),
            ]
        );
        let available: Vec<_> = apps
            .available
            .iter()
            .map(|app| (app.app, app.version.as_str()))
            .collect();
        assert_eq!(
            available,
            vec![(App::BitcoinTest, "2.4.6"), (App::SshAgent, "0.0.11")]
        );
    }

    #[test]
    fn test_sizes() {
        let inventory = inventory(
            vec![
                listed("Bitcoin", true),
                listed("Security Key", true),
                listed("Unknown", true),
            ],
            vec![known("2.4.5"), None, None],
            latest(),
        );
        let apps = inventory.apps(None);
        let sizes: Vec<_> = apps.installed.iter().map(|app| app.size).collect();
        // The second one is the size of the latest version.
        assert_eq!(sizes, vec![Some(1024), Some(75_776), None]);
        assert_eq!(apps.available[0].app, App::BitcoinTest);
        assert_eq!(apps.available[0].size, Some(96_256));
    }

    #[test]
    fn test_check_room() {
        let inventory = inventory(
            vec![listed("Bitcoin", true)],
            vec![known("2.4.5")],
            latest(),
        );
        let storage = |free| {
            Some(Storage {
                total: 1_000_000,
                free,
            })
        };
        let test_size = 96_256;
        inventory.check_room(App::BitcoinTest, None).unwrap();
        inventory
            .check_room(App::BitcoinTest, storage(test_size))
            .unwrap();
        assert!(matches!(
            inventory.check_room(App::BitcoinTest, storage(test_size - 512)),
            Err(Error::Ledger(LedgerError::NoRoom { .. }))
        ));
        // It takes the place of the installed version.
        let latest = inventory.latest.get(App::Bitcoin).unwrap().bytes;
        let missing = latest.unwrap().next_multiple_of(512) - 1024;
        inventory
            .check_room(App::Bitcoin, storage(missing))
            .unwrap();
        assert!(inventory
            .check_room(App::Bitcoin, storage(missing - 512))
            .is_err());
    }

    #[test]
    fn test_removable() {
        let needs = |parent: &str| {
            known("1.0.0").map(|known| KnownApp {
                parent_name: Some(parent.to_string()),
                ..known
            })
        };
        let inventory = inventory(
            vec![
                listed("Litecoin", true),
                listed("Ethereum", true),
                listed("Paraswap", true),
                listed("Lido", true),
                listed("Solana", false),
            ],
            vec![None, known("1.12.0"), needs("Ethereum"), needs("")],
            latest(),
        );
        assert_eq!(
            inventory.removable("litecoin").unwrap().version_name,
            "Litecoin"
        );
        inventory.removable("Paraswap").unwrap();
        for (name, error) in [
            ("Ethereum", "other apps need it, remove them first: Paraswap"),
            // It is not in the catalog.
            ("Lido", "Ledger does not publish the Lido app for this device: its server cannot remove it"),
            // Sideloaded.
            ("Solana", "Ledger does not publish the Solana app for this device: its server cannot remove it"),
            ("Bitcoin", "the app is not installed"),
        ] {
            assert_eq!(inventory.removable(name).unwrap_err().to_string(), error);
        }

        let installed = inventory.apps(None).installed;
        let described: Vec<_> = installed
            .iter()
            .map(|app| {
                (
                    app.name.as_str(),
                    app.is_coin,
                    app.needs.as_deref(),
                    app.can_remove,
                )
            })
            .collect();
        assert_eq!(
            described,
            vec![
                ("Litecoin", true, None, true),
                ("Ethereum", false, None, false),
                ("Paraswap", false, Some("Ethereum"), true),
                ("Lido", false, None, false),
            ]
        );
    }

    #[test]
    fn test_not_in_the_catalog() {
        let latest = LatestApps::parse(vec![]).unwrap();
        let inventory = inventory(
            vec![listed("SSH/PGP Agent", true)],
            vec![known("0.0.7")],
            latest,
        );
        let apps = inventory.apps(None);
        assert_eq!(apps.installed[0].update_available, None);
        assert!(apps.available.is_empty());
    }

    /// Its name is taken: it cannot be installed.
    #[test]
    fn test_sideloaded() {
        let inventory = inventory(vec![listed("Bitcoin", false)], vec![], latest());
        let apps = inventory.apps(None);
        assert!(apps.installed.is_empty());
        assert!(apps.available.iter().all(|app| app.app != App::Bitcoin));
        assert!(inventory.installed_version(App::Bitcoin).is_some());
    }
}
