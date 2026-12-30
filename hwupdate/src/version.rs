use crate::error::Error;
use std::{fmt, str::FromStr};

/// A release, ordered.
///
/// `bwk_hwi::Version` has no total order, and puts `1.0.0-rc1` after `1.0.0`: an update from a
/// release candidate to its release would look like a downgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl Version {
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }
}

impl FromStr for Version {
    type Err = Error;

    /// Accepts `1.2.3` and `v1.2.3` only: what a suffix means depends on the vendor.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let invalid = || Error::InvalidVersion(s.to_string());
        let mut numbers = s.strip_prefix('v').unwrap_or(s).split('.').map(|number| {
            if !number.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            number.parse().map_err(|_| invalid())
        });
        let mut next = || numbers.next().ok_or_else(invalid)?;
        let version = Self::new(next()?, next()?, next()?);
        match numbers.next() {
            None => Ok(version),
            Some(_) => Err(invalid()),
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

#[cfg(test)]
mod tests {
    use crate::{error::Error, version::Version};

    #[test]
    fn test_parse_version() {
        for s in ["9.26.2", "v9.26.2"] {
            assert_eq!(s.parse::<Version>().unwrap(), Version::new(9, 26, 2));
        }
        assert_eq!(Version::new(9, 26, 2).to_string(), "9.26.2");
    }

    #[test]
    fn test_parse_invalid_version() {
        for s in [
            "",
            "v",
            "1.2",
            "1.2.3.4",
            "1..3",
            "1.2.+3",
            "vv1.2.3",
            "6.6.2X",
            "1.0.0-rc1",
            "1.2.4294967296",
        ] {
            assert!(matches!(
                s.parse::<Version>(),
                Err(Error::InvalidVersion(invalid)) if invalid == s
            ));
        }
    }

    #[test]
    fn test_version_order() {
        let ordered = [
            Version::new(1, 0, 9),
            Version::new(1, 0, 10),
            Version::new(1, 2, 0),
            Version::new(2, 0, 0),
        ];
        assert!(ordered.is_sorted_by(|a, b| a < b));
    }
}
