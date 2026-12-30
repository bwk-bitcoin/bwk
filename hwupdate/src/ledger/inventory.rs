//! What is installed on the device, and what can be.

use crate::{
    error::Error,
    ledger::{
        apdu::Exchange,
        api::{Api, KnownApp, LatestApps},
        apps::{self, App, InstalledVersion, ListedApp},
        firmware_info::FirmwareInfo,
    },
    update::Event,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Apps {
    /// Without the language packs and the sideloaded apps.
    pub installed: Vec<InstalledApp>,
    /// Those of [`App::ALL`] that are not installed, and that Ledger publishes for this device and
    /// its firmware.
    pub available: Vec<AvailableApp>,
}

/// An app of the device, whatever it is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledApp {
    pub name: String,
    /// `None` if Ledger does not know the app, or cannot tell its version.
    pub version: Option<String>,
    /// `None` if nothing tells, and for the apps that are not in [`App`].
    pub update_available: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvailableApp {
    pub app: App,
    pub version: String,
}

/// The apps of the device with what Ledger tells about them.
pub struct Inventory {
    entries: Vec<Entry>,
    pub latest: LatestApps,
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
        Ok(Self::new(listed, known, latest))
    }

    /// `known` is about the official apps, in the same order.
    fn new(listed: Vec<ListedApp>, known: Vec<Option<KnownApp>>, latest: LatestApps) -> Self {
        let mut known = known.into_iter();
        let entries = listed
            .into_iter()
            .map(|listed| Entry {
                known: listed.is_official.then(|| known.next().flatten()).flatten(),
                listed,
            })
            .collect();
        Self { entries, latest }
    }

    pub fn apps(&self) -> Apps {
        Apps {
            installed: self
                .entries
                .iter()
                .filter(|entry| entry.listed.is_official)
                .map(|entry| self.describe(entry))
                .collect(),
            available: App::ALL
                .into_iter()
                .filter(|app| self.installed_version(*app).is_none())
                .filter_map(|app| {
                    let latest = self.latest.get(app).ok()?;
                    Some(AvailableApp {
                        app,
                        version: latest.version.clone(),
                    })
                })
                .collect(),
        }
    }

    fn describe(&self, entry: &Entry) -> InstalledApp {
        let app = App::named(&entry.listed.name);
        let update_available = app.and_then(|app| {
            let latest = self.latest.get(app).ok()?;
            entry.version_of(app).is_older_than(latest)
        });
        InstalledApp {
            name: entry.listed.name.clone(),
            version: entry.known.as_ref().map(|known| known.version.clone()),
            update_available,
        }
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
    use crate::ledger::{
        api::{KnownApp, LatestApps},
        apps::{App, ListedApp},
        inventory::Inventory,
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
        })
    }

    #[test]
    fn test_apps() {
        let inventory = Inventory::new(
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
        let apps = inventory.apps();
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
    fn test_not_in_the_catalog() {
        let latest = LatestApps::parse(vec![]).unwrap();
        let inventory = Inventory::new(
            vec![listed("SSH/PGP Agent", true)],
            vec![known("0.0.7")],
            latest,
        );
        let apps = inventory.apps();
        assert_eq!(apps.installed[0].update_available, None);
        assert!(apps.available.is_empty());
    }

    /// Its name is taken: it cannot be installed.
    #[test]
    fn test_sideloaded() {
        let inventory = Inventory::new(vec![listed("Bitcoin", false)], vec![], latest());
        let apps = inventory.apps();
        assert!(apps.installed.is_empty());
        assert!(apps.available.iter().all(|app| app.app != App::Bitcoin));
        assert!(inventory.installed_version(App::Bitcoin).is_some());
    }
}
