//! Against Ledger's API and server: `cargo test -p bwk-hwupdate live -- --ignored`.
//!
//! The devices are simulated, with old firmwares that Ledger published.

use crate::{
    error::Error,
    http::Client,
    ledger::{
        api::Api,
        apps::App,
        firmware,
        firmware_info::FirmwareInfo,
        genuine,
        hsm::LedgerHsm,
        storage,
        test_utils::{get_version, MockDevice},
        Model,
    },
};
use serde_json::Value;

struct Released {
    model: Model,
    target_id: u32,
    version: &'static str,
    mcu_version: &'static str,
}

const RELEASED: &[Released] = &[
    Released {
        model: Model::NanoS,
        target_id: 0x3110_0004,
        version: "2.0.0",
        mcu_version: "1.12",
    },
    Released {
        model: Model::NanoX,
        target_id: 0x3300_0004,
        version: "2.6.1",
        mcu_version: "2.39.2",
    },
    Released {
        model: Model::NanoSPlus,
        target_id: 0x3310_0004,
        version: "1.5.0",
        mcu_version: "4.7.0",
    },
    Released {
        model: Model::Stax,
        target_id: 0x3320_0004,
        version: "1.9.0",
        mcu_version: "5.31.1",
    },
    Released {
        model: Model::Flex,
        target_id: 0x3330_0004,
        version: "1.5.0",
        mcu_version: "6.8.1",
    },
    Released {
        model: Model::NanoGen5,
        target_id: 0x3340_0004,
        version: "1.0.4",
        mcu_version: "8.0.9",
    },
];

fn devices() -> impl Iterator<Item = FirmwareInfo> {
    RELEASED.iter().map(|released| {
        let answer = get_version(released.target_id, released.version, released.mcu_version);
        let info = FirmwareInfo::parse(&answer).unwrap();
        assert_eq!(info.model, Some(released.model));
        info
    })
}

#[test]
#[ignore = "needs Ledger's API"]
fn live_firmware_updates() {
    let api = Api::new();
    for info in devices() {
        let current = api.current_firmware(&info).unwrap();
        assert_eq!(current.name, info.version);
        let update = api.latest_firmware(&info).unwrap().unwrap();
        assert_ne!(update.final_firmware.name, info.version);
        firmware::check_installable(&update).unwrap();
    }
}

#[test]
#[ignore = "needs Ledger's API"]
fn live_mcus() {
    // There are 169 when this is written.
    assert!(Api::new().mcus().unwrap().len() > 100);
}

#[test]
#[ignore = "needs Ledger's API"]
fn live_latest_apps() {
    let api = Api::new();
    let mut missing = Vec::new();
    for info in devices() {
        let apps = api
            .latest_apps(info.target_id, &info.version, info.provider)
            .unwrap();
        for app in App::ALL {
            let Ok(latest) = apps.get(app) else {
                missing.push((info.model.unwrap(), app));
                continue;
            };
            // Not zeros: an old app has this hash.
            let unknown = "a7".repeat(32);
            let known = api.known_apps(&[latest.hash.clone(), unknown]).unwrap();
            assert_eq!(known.len(), 2);
            assert_eq!(known[0].as_ref().unwrap().version, latest.version);
            assert!(known[1].is_none());
        }
    }
    assert_eq!(
        missing,
        vec![
            (Model::NanoS, App::SecurityKey),
            (Model::Flex, App::SshAgent),
            (Model::NanoGen5, App::SshAgent),
        ]
    );
}

#[test]
#[ignore = "needs Ledger's API"]
fn live_language_packs() {
    let api = Api::new();
    let mut found = 0;
    for info in devices().filter(|info| info.model != Some(Model::NanoS)) {
        match api.download_language_pack(&info, "spanish") {
            Ok(_) => found += 1,
            // Not all the firmwares have all the languages.
            Err(Error::NoRelease(_)) => {}
            Err(error) => panic!("{:?}: {error}", info.model),
        }
    }
    assert!(found > 2, "{found} language packs");
}

/// With an app and a language pack, on the devices that have it.
#[test]
#[ignore = "needs Ledger's API"]
fn live_storage() {
    let api = Api::new();
    // The size of the picture of the lock screen.
    let device = MockDevice::new(|_| (30_000u32.to_be_bytes().to_vec(), 0x9000));
    for mut info in devices() {
        let app = Some(100_000);
        let english = storage::read(&device, &info, &api, &[app]).unwrap();
        assert!(english.total < 2048 * 1024, "{english:?}");
        let used = english.total - english.free;
        assert!((100_000..=100_000 + 4096).contains(&used), "{used}");
        assert_eq!(storage::read(&device, &info, &api, &[app, None]), None);

        if info.model != Some(Model::NanoS) {
            // Spanish.
            info.language = Some(2);
            let spanish = storage::read(&device, &info, &api, &[app]).unwrap();
            assert!(spanish.total < english.total, "{spanish:?} {english:?}");
            assert_eq!(spanish.total - spanish.free, used);
        }
    }
}

/// They are installed again after an update without looking for the apps they need.
#[test]
#[ignore = "needs Ledger's API"]
fn live_apps_need_no_other_app() {
    for info in devices() {
        let url = format!(
            "https://manager.api.live.ledger.com/api/v2/apps/by-target?livecommonversion=38.0.0\
             &provider=1&target_id={}&firmware_version_name={}",
            info.target_id, info.version
        );
        let catalog: Vec<Value> = Client::new().get_json(&url, 16 * 1024 * 1024).unwrap();
        let apps: Vec<_> = catalog
            .iter()
            .filter(|app| {
                App::ALL
                    .iter()
                    .any(|managed| app["versionName"] == managed.name())
            })
            .collect();
        assert!(apps.len() >= App::ALL.len() - 1, "{:?}", info.model);
        for app in apps {
            assert_eq!(app["parentName"].as_str().unwrap_or_default(), "");
        }
    }
}

#[test]
#[ignore = "needs Ledger's server"]
fn live_genuine_check_of_a_fake_device() {
    let device = MockDevice::new(|_| (vec![], 0x6d00));
    let info = devices().next().unwrap();
    let perso = Api::new().current_firmware(&info).unwrap().perso;
    let error =
        genuine::check(&device, &LedgerHsm, info.target_id, &perso, &mut |_| {}).unwrap_err();
    // The server talked to the device, and did not take it for a genuine one.
    assert!(!device.sent().is_empty(), "{error}");
}
