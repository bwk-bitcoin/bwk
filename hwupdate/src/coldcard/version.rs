use crate::{error::Error, version::Version};
use std::{fmt, str::FromStr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Model {
    Mk2,
    Mk3,
    Mk4,
    Mk5,
    Q,
}

impl Model {
    /// From the label in the reply of the device to a version request.
    ///
    /// A Mk1 is refused: the current firmwares brick it.
    pub fn from_label(label: &str) -> Result<Self, Error> {
        match label {
            "mk2" => Ok(Model::Mk2),
            "mk3" => Ok(Model::Mk3),
            "mk4" => Ok(Model::Mk4),
            "mk5" => Ok(Model::Mk5),
            "q1" => Ok(Model::Q),
            _ => Err(Error::Unsupported(format!("Coldcard model '{label}'"))),
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Model::Mk2 => "Coldcard Mk2",
            Model::Mk3 => "Coldcard Mk3",
            Model::Mk4 => "Coldcard Mk4",
            Model::Mk5 => "Coldcard Mk5",
            Model::Q => "Coldcard Q",
        }
    }
}

/// The version of a Coldcard firmware: `5.6.3`, or `6.6.2X` for an Edge release. A Q has its own
/// numbers, `1.5.3Q` and `6.6.2QX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwareVersion {
    pub version: Version,
    pub is_q: bool,
    /// Edge releases are experimental: Coinkite publishes them apart from the stable ones.
    pub is_edge: bool,
}

impl FromStr for FirmwareVersion {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (rest, is_edge) = strip_flag(s, 'X');
        let (rest, is_q) = strip_flag(rest, 'Q');
        Ok(Self {
            version: rest
                .parse()
                .map_err(|_| Error::InvalidVersion(s.to_string()))?,
            is_q,
            is_edge,
        })
    }
}

fn strip_flag(s: &str, flag: char) -> (&str, bool) {
    match s.strip_suffix(flag) {
        Some(rest) => (rest, true),
        None => (s, false),
    }
}

impl fmt::Display for FirmwareVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.version)?;
        if self.is_q {
            write!(f, "Q")?;
        }
        if self.is_edge {
            write!(f, "X")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        coldcard::version::{FirmwareVersion, Model},
        error::Error,
        version::Version,
    };

    #[test]
    fn test_firmware_version() {
        for (s, version, is_q, is_edge) in [
            ("5.6.3", Version::new(5, 6, 3), false, false),
            ("6.6.2X", Version::new(6, 6, 2), false, true),
            ("1.5.3Q", Version::new(1, 5, 3), true, false),
            ("6.6.2QX", Version::new(6, 6, 2), true, true),
        ] {
            let parsed: FirmwareVersion = s.parse().unwrap();
            assert_eq!(
                parsed,
                FirmwareVersion {
                    version,
                    is_q,
                    is_edge
                }
            );
            assert_eq!(parsed.to_string(), s);
        }
        for s in ["", "?.??", "4.0.0b2", "6.6.2XQ", "6.6.2XX", "5.6", "X"] {
            assert!(matches!(
                s.parse::<FirmwareVersion>(),
                Err(Error::InvalidVersion(invalid)) if invalid == s
            ));
        }
    }

    #[test]
    fn test_model_from_label() {
        for (label, model) in [
            ("mk2", Model::Mk2),
            ("mk3", Model::Mk3),
            ("mk4", Model::Mk4),
            ("mk5", Model::Mk5),
            ("q1", Model::Q),
        ] {
            assert_eq!(Model::from_label(label).unwrap(), model);
        }
        for label in ["mk1", "mk6", "q2", ""] {
            assert!(matches!(
                Model::from_label(label),
                Err(Error::Unsupported(_))
            ));
        }
    }
}
