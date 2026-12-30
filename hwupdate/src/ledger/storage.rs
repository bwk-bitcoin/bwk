//! The space the apps take, computed as Ledger Live does: the device does not tell it.
//!
//! Ported from `distribute` in
//! https://github.com/LedgerHQ/ledger-live/blob/bd87240e8acd508ed75000bf4f79c6161122cfa9/libs/ledger-live-common/src/apps/logic.ts

use crate::{
    error::Error,
    ledger::{
        apdu::Exchange,
        api::{Api, AppInfo},
        error::LedgerError,
        firmware_info::FirmwareInfo,
        language::{language_name, ENGLISH},
        lock_screen::{self, has_custom_lock_screen},
        Model,
    },
};

const KIB: u64 = 1024;

/// In bytes. A sideloaded app is not counted, as in Ledger Live: nothing tells its size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Storage {
    /// For all the apps: without the firmware, the language and the picture of the lock screen.
    pub total: u64,
    pub free: u64,
}

impl Storage {
    /// `system` is what is stored beside the apps. `None` if the size of an app is unknown, or if
    /// the sizes do not fit.
    fn compute(memory: Memory, system: &[u64], apps: &[Option<u64>]) -> Option<Self> {
        let blocks = |size: u64| size.div_ceil(memory.block);
        let system: u64 = system.iter().copied().map(blocks).sum();
        let apps: u64 = apps
            .iter()
            .map(|size| size.map(blocks))
            .sum::<Option<_>>()?;
        let total = (memory.size / memory.block).checked_sub(system)?;
        Some(Self {
            total: total * memory.block,
            free: total.checked_sub(apps)? * memory.block,
        })
    }

    /// `freed` is what is removed before the app is installed. The device refuses it anyway if its
    /// size is unknown and it does not fit.
    pub fn check_room(&self, app: &AppInfo, memory: Memory, freed: u64) -> Result<(), Error> {
        let free = self.free + freed;
        match memory.size_of(app.bytes) {
            Some(needed) if needed > free => Err(LedgerError::NoRoom {
                app: app.version_name.clone(),
                needed_kb: needed.div_ceil(KIB),
                free_kb: free / KIB,
            }
            .into()),
            _ => Ok(()),
        }
    }
}

/// The memory of a model, which is allocated by blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Memory {
    size: u64,
    block: u64,
}

impl Memory {
    /// `None` if nothing tells the size of the blocks.
    ///
    /// Same as `memorySize` and `getBlockSize` in the `@ledgerhq/devices` package, version 8.19.1:
    /// https://unpkg.com/@ledgerhq/devices@8.19.1/src/index.ts
    pub fn of(info: &FirmwareInfo) -> Option<Self> {
        let (size, block) = match info.model? {
            Model::NanoS => {
                let major: u32 = info.version.split('.').next()?.parse().ok()?;
                (320 * KIB, if major < 2 { 4 * KIB } else { 2 * KIB })
            }
            Model::NanoX => (2048 * KIB, 4 * KIB),
            Model::NanoSPlus | Model::Stax | Model::Flex | Model::NanoGen5 => (1533 * KIB, 512),
        };
        Some(Self { size, block })
    }

    /// What an app of this size takes. `None` if Ledger does not tell its size.
    pub fn size_of(&self, bytes: Option<u64>) -> Option<u64> {
        bytes
            .filter(|bytes| *bytes > 0)
            .map(|bytes| bytes.next_multiple_of(self.block))
    }
}

/// `apps` are the sizes of the installed apps. `None` if something is missing to compute it.
pub fn read(
    device: &impl Exchange,
    info: &FirmwareInfo,
    api: &Api,
    apps: &[Option<u64>],
) -> Option<Storage> {
    let system = system_sizes(device, info, api).unwrap_or_else(|error| {
        log::warn!("the storage of the device is unknown: {error}");
        None
    })?;
    Storage::compute(Memory::of(info)?, &system, apps)
}

fn system_sizes(
    device: &impl Exchange,
    info: &FirmwareInfo,
    api: &Api,
) -> Result<Option<[u64; 3]>, Error> {
    let Some(firmware) = api.current_firmware(info)?.bytes.filter(|bytes| *bytes > 0) else {
        return Ok(None);
    };
    let picture = if info.model.is_some_and(has_custom_lock_screen) {
        lock_screen::fetch_size(device)?.into()
    } else {
        0
    };
    let language = match info.language {
        None | Some(ENGLISH) => 0,
        Some(id) => {
            let Some(name) = language_name(id) else {
                return Ok(None);
            };
            match api.language_package(info, name)?.bytes {
                Some(bytes) => bytes,
                None => return Ok(None),
            }
        }
    };
    Ok(Some([firmware, picture, language]))
}

#[cfg(test)]
mod tests {
    use crate::{
        error::Error,
        ledger::{
            error::LedgerError,
            firmware_info::FirmwareInfo,
            storage::{Memory, Storage},
            test_utils::{app_info, get_version},
        },
    };

    fn memory(target_id: u32, version: &str) -> Option<Memory> {
        Memory::of(&FirmwareInfo::parse(&get_version(target_id, version, "1.0")).unwrap())
    }

    #[test]
    fn test_block_size() {
        for (target_id, version, block) in [
            (0x3110_0004, "1.6.1", 4096),
            (0x3110_0004, "2.1.0", 2048),
            (0x3300_0004, "2.6.1", 4096),
            (0x3310_0004, "1.5.0", 512),
            (0x3320_0004, "1.9.0", 512),
            (0x3330_0004, "1.5.0", 512),
            (0x3340_0004, "1.0.4", 512),
        ] {
            let memory = memory(target_id, version).unwrap();
            assert_eq!(memory.block, block, "{target_id:x} {version}");
            for (bytes, size) in [
                (None, None),
                (Some(0), None),
                (Some(1), Some(block)),
                (Some(block), Some(block)),
                (Some(block + 1), Some(2 * block)),
            ] {
                assert_eq!(memory.size_of(bytes), size);
            }
        }
        assert_eq!(memory(0x9990_0004, "1.0.0"), None);
    }

    const MEMORY: Memory = Memory {
        size: 1050,
        block: 100,
    };

    #[test]
    fn test_compute() {
        // 10 blocks, with 3 for the system.
        let system = [101, 100, 0];
        let compute = |apps: &[Option<u64>]| Storage::compute(MEMORY, &system, apps);
        for (apps, free) in [
            (&[][..], Some(700)),
            (&[Some(100), Some(200)], Some(400)),
            (&[Some(700)], Some(0)),
            (&[Some(800)], None),
            (&[Some(100), None], None),
        ] {
            let storage = free.map(|free| Storage { total: 700, free });
            assert_eq!(compute(apps), storage, "{apps:?}");
        }
        assert_eq!(Storage::compute(MEMORY, &[1100], &[]), None);
    }

    #[test]
    fn test_check_room() {
        let storage = Storage {
            total: 700,
            free: 200,
        };
        let mut app = app_info("Bitcoin", "2.4.6");
        for (bytes, freed, fits) in [
            (None, 0, true),
            (Some(200), 0, true),
            (Some(201), 0, false),
            (Some(201), 100, true),
        ] {
            app.bytes = bytes;
            let result = storage.check_room(&app, MEMORY, freed);
            if fits {
                result.unwrap();
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Ledger(LedgerError::NoRoom {
                        needed_kb: 1,
                        free_kb: 0,
                        ..
                    }))
                ));
            }
        }
    }
}
