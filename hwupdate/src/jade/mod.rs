pub mod releases;

use crate::error::Error;
use bwk_hwi::jade::SerialTransport;

/// A serial port that may be a Jade, see [`Device::is_candidate`](crate::device::Device::is_candidate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jade {
    pub port: String,
}

impl Jade {
    pub fn list() -> Result<Vec<Self>, Error> {
        let ports = SerialTransport::enumerate_potential_ports()
            .map_err(|e| Error::Serial(e.to_string()))?;
        Ok(ports
            .into_iter()
            .filter(|port| !is_dial_in(port))
            .map(|port| Self { port })
            .collect())
    }
}

/// macOS lists each port twice, and opening the `tty` one blocks until a carrier is detected.
fn is_dial_in(port: &str) -> bool {
    port.starts_with("/dev/tty.")
}

#[cfg(test)]
mod tests {
    use crate::jade::is_dial_in;

    #[test]
    fn test_is_dial_in() {
        assert!(is_dial_in("/dev/tty.usbmodem1101"));
        for port in ["/dev/cu.usbmodem1101", "/dev/ttyACM0", "COM3"] {
            assert!(!is_dial_in(port));
        }
    }
}
