use crate::error::Error;
use bitcoin::hashes::{sha256, Hash};
use blake2::{Blake2s256, Digest};

/// How a Trezor names the firmwares that SatoshiLabs did not sign.
#[cfg(test)]
pub const UNOFFICIAL_VENDOR: &str = "UNSAFE, DO NOT USE!";

const SATOSHILABS: &str = "SatoshiLabs";
const TREZOR: &str = "Trezor";
const TREZOR_BITCOIN_ONLY: &str = "Trezor Bitcoin-only";

/// The Trezors that can be updated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Model {
    One,
    T,
    Safe3,
    /// The Safe 3 with a newer chip, which takes other firmwares.
    Safe3RevB,
    Safe5,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edition {
    Universal,
    BitcoinOnly,
}

impl Edition {
    pub fn name(self) -> &'static str {
        match self {
            Edition::Universal => "Universal",
            Edition::BitcoinOnly => "Bitcoin-only",
        }
    }
}

impl Model {
    pub const ALL: [Self; 5] = [
        Model::One,
        Model::T,
        Model::Safe3,
        Model::Safe3RevB,
        Model::Safe5,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Model::One => "Trezor Model One",
            Model::T => "Trezor Model T",
            Model::Safe3 | Model::Safe3RevB => "Trezor Safe 3",
            Model::Safe5 => "Trezor Safe 5",
        }
    }

    /// The one in the headers of the firmwares.
    pub fn internal_name(self) -> &'static str {
        match self {
            Model::One => "T1B1",
            Model::T => "T2T1",
            Model::Safe3 => "T2B1",
            Model::Safe3RevB => "T3B1",
            Model::Safe5 => "T3T1",
        }
    }

    pub fn from_internal_name(name: &str) -> Result<Self, Error> {
        if name == "T3W1" {
            return Err(safe_7());
        }
        Self::ALL
            .into_iter()
            .find(|model| model.internal_name() == name)
            .ok_or_else(|| Error::Unsupported(format!("the Trezor model '{name}'")))
    }

    /// The vendor in the headers of the firmwares. The Model One and the Model T have the same for
    /// both editions, so it does not tell which one is installed.
    pub fn vendor(self, edition: Edition) -> &'static str {
        match (self, edition) {
            (Model::One | Model::T, _) => SATOSHILABS,
            (_, Edition::Universal) => TREZOR,
            (_, Edition::BitcoinOnly) => TREZOR_BITCOIN_ONLY,
        }
    }

    pub fn has_single_vendor(self) -> bool {
        self.vendor(Edition::Universal) == self.vendor(Edition::BitcoinOnly)
    }

    /// The hash used in the headers of the firmwares.
    pub fn hash(self, data: &[u8]) -> [u8; 32] {
        match self {
            Model::T | Model::Safe3 => Blake2s256::digest(data).into(),
            Model::One | Model::Safe3RevB | Model::Safe5 => {
                sha256::Hash::hash(data).to_byte_array()
            }
        }
    }
}

pub fn safe_7() -> Error {
    Error::Unsupported("the Trezor Safe 7 is not supported yet".to_string())
}

#[cfg(test)]
mod tests {
    use crate::{error::Error, trezor::model::Model};

    #[test]
    fn test_from_internal_name() {
        for model in Model::ALL {
            assert_eq!(
                Model::from_internal_name(model.internal_name()).unwrap(),
                model
            );
        }
        assert!(matches!(
            Model::from_internal_name("T3W1"),
            Err(Error::Unsupported(e)) if e == "the Trezor Safe 7 is not supported yet"
        ));
        assert!(matches!(
            Model::from_internal_name("T9X9"),
            Err(Error::Unsupported(e)) if e.contains("T9X9")
        ));
    }
}
