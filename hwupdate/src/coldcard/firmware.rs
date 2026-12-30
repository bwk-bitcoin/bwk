use crate::{
    coldcard::{
        releases::Release,
        version::{FirmwareVersion, Model},
    },
    error::Error,
};
use bwk_hwi::coldcard::api::firmware::{Firmware, FW_HEADER_SIZE};
use std::io::Cursor;

/// The fields of the header of a firmware, from `shared/sigheader.py` of Coldcard/firmware at
/// 8ba875bd8c253572133be3b560c5309b1b1dcafc.
const VERSION_OFFSET: usize = 12;
const VERSION_SIZE: usize = 8;
const HW_COMPAT_OFFSET: usize = 32;

struct Header {
    version: String,
    /// The models it runs on, one bit each. 0 in the firmwares older than this field.
    hw_compat: u32,
}

impl Header {
    fn parse(header: &[u8; FW_HEADER_SIZE as usize]) -> Self {
        let version = &header[VERSION_OFFSET..VERSION_OFFSET + VERSION_SIZE];
        let mut hw_compat = [0; 4];
        hw_compat.copy_from_slice(&header[HW_COMPAT_OFFSET..HW_COMPAT_OFFSET + 4]);
        Self {
            version: String::from_utf8_lossy(version)
                .trim_end_matches('\0')
                .to_string(),
            hw_compat: u32::from_le_bytes(hw_compat),
        }
    }

    fn check(&self, version: &FirmwareVersion, model: Model) -> Result<(), Error> {
        if self.version != version.to_string() {
            return Err(Error::InvalidFirmware(format!(
                "it is the version {}, not {version}",
                self.version
            )));
        }
        if self.hw_compat != 0 && self.hw_compat & hw_bit(model) == 0 {
            return Err(Error::InvalidFirmware(format!(
                "it does not run on a {}",
                model.name()
            )));
        }
        Ok(())
    }
}

fn hw_bit(model: Model) -> u32 {
    match model {
        Model::Mk2 => 0x02,
        Model::Mk3 => 0x04,
        Model::Mk4 => 0x08,
        Model::Q => 0x10,
        Model::Mk5 => 0x20,
    }
}

/// Read a downloaded `.dfu` file, and check that it is this release and runs on this model.
pub fn parse(dfu: &[u8], release: &Release, model: Model) -> Result<Firmware, Error> {
    let firmware = Firmware::parse_dfu(&mut Cursor::new(dfu))
        .map_err(|e| Error::InvalidFirmware(format!("{e:?}")))?;
    let header = firmware
        .bytes()
        .last_chunk()
        .ok_or_else(|| Error::InvalidFirmware("no header".to_string()))?;
    Header::parse(header).check(&release.version, model)?;
    Ok(firmware)
}

#[cfg(test)]
mod tests {
    use crate::{
        coldcard::{
            firmware::parse,
            releases::{Platform, Release},
            version::Model,
        },
        error::Error,
    };
    use bitcoin::hashes::{sha256, Hash};
    use bwk_hwi::coldcard::api::firmware::{FW_HEADER_MAGIC, FW_HEADER_OFFSET};

    const IMAGE_SIZE: usize = 0x5000;

    fn release() -> Release {
        Release {
            file_name: "2026-09-30T2026-v5.6.3-mk-coldcard.dfu".to_string(),
            sha256: sha256::Hash::all_zeros(),
            date: "2026-09-30T2026".to_string(),
            version: "5.6.3".parse().unwrap(),
            platform: Platform::Mk,
            is_factory: false,
        }
    }

    fn dfu(magic: u32, version: &str, hw_compat: u32) -> Vec<u8> {
        let mut image = vec![0xAA; IMAGE_SIZE];
        let header = &mut image[FW_HEADER_OFFSET as usize..];
        header[..4].copy_from_slice(&magic.to_le_bytes());
        header[12..20].fill(0);
        header[12..12 + version.len()].copy_from_slice(version.as_bytes());
        header[32..36].copy_from_slice(&hw_compat.to_le_bytes());

        let mut target = [0; 274];
        target[..6].copy_from_slice(b"Target");
        target[270..].copy_from_slice(&1u32.to_le_bytes());

        let mut dfu = b"DfuSe\x01\0\0\0\0\x01".to_vec();
        dfu.extend(target);
        dfu.extend(0x0802_0000u32.to_le_bytes());
        dfu.extend((IMAGE_SIZE as u32).to_le_bytes());
        dfu.extend(image);
        dfu
    }

    fn error(dfu: &[u8], model: Model) -> String {
        match parse(dfu, &release(), model) {
            Err(Error::InvalidFirmware(reason)) => reason,
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn test_parse() {
        for hw_compat in [0x28, 0] {
            for model in [Model::Mk4, Model::Mk5] {
                let firmware =
                    parse(&dfu(FW_HEADER_MAGIC, "5.6.3", hw_compat), &release(), model).unwrap();
                assert_eq!(firmware.bytes().len(), IMAGE_SIZE + 128);
            }
        }
    }

    #[test]
    fn test_wrong_model() {
        let dfu = dfu(FW_HEADER_MAGIC, "5.6.3", 0x28);
        assert_eq!(error(&dfu, Model::Q), "it does not run on a Coldcard Q");
        assert_eq!(error(&dfu, Model::Mk3), "it does not run on a Coldcard Mk3");
    }

    #[test]
    fn test_wrong_version() {
        assert_eq!(
            error(&dfu(FW_HEADER_MAGIC, "5.6.2", 0x28), Model::Mk4),
            "it is the version 5.6.2, not 5.6.3"
        );
        assert_eq!(
            error(&dfu(FW_HEADER_MAGIC, "5.6.3X", 0x28), Model::Mk4),
            "it is the version 5.6.3X, not 5.6.3"
        );
    }

    #[test]
    fn test_not_a_firmware() {
        assert_eq!(error(&dfu(0, "5.6.3", 0x28), Model::Mk4), "BadHeaderMagic");
        assert_eq!(error(&[0; 1024], Model::Mk4), "NotDFU");
        let truncated = &dfu(FW_HEADER_MAGIC, "5.6.3", 0x28)[..IMAGE_SIZE];
        assert!(error(truncated, Model::Mk4).starts_with("IO("));
    }
}
