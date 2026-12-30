/*******************************************************************************
*   (c) 2022 Zondax AG
*
*  Licensed under the Apache License, Version 2.0 (the "License");
*  you may not use this file except in compliance with the License.
*  You may obtain a copy of the License at
*
*      http://www.apache.org/licenses/LICENSE-2.0
*
*  Unless required by applicable law or agreed to in writing, software
*  distributed under the License is distributed on an "AS IS" BASIS,
*  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*  See the License for the specific language governing permissions and
*  limitations under the License.
********************************************************************************/
//! Fork of ledger-transport-hid (https://github.com/Zondax/ledger-rs, Apache-2.0) with async
//! removed.

pub mod errors;

use byteorder::{BigEndian, ReadBytesExt};
use errors::LedgerHIDError;
use hidapi::{DeviceInfo, HidApi, HidDevice};
use log::info;

use std::{
    io::Cursor,
    ops::Deref,
    sync::Mutex,
    time::{Duration, Instant},
};

pub use hidapi;
use ledger_apdu::{APDUAnswer, APDUCommand};

use crate::utils::hid_timeout_ms;

const LEDGER_VID: u16 = 0x2c97;
const LEDGER_USAGE_PAGE: u16 = 0xFFA0;
const LEDGER_CHANNEL: u16 = 0x0101;
// for Windows compatability, we prepend the buffer with a 0x00
// so the actual buffer is 64 bytes
const LEDGER_PACKET_WRITE_SIZE: u8 = 65;
const LEDGER_PACKET_READ_SIZE: u8 = 64;
const LEDGER_TIMEOUT: Duration = Duration::from_secs(10_000);

pub struct TransportNativeHID {
    device: Mutex<HidDevice>,
}

impl TransportNativeHID {
    fn is_ledger(dev: &DeviceInfo) -> bool {
        dev.vendor_id() == LEDGER_VID && dev.usage_page() == LEDGER_USAGE_PAGE
    }

    /// Get a list of ledger devices available
    pub fn list_ledgers(api: &HidApi) -> impl Iterator<Item = &DeviceInfo> {
        api.device_list().filter(|dev| Self::is_ledger(dev))
    }

    /// Create a new HID transport, connecting to the first ledger found
    /// # Warning
    /// Opening the same device concurrently will lead to device lock after the first handle is closed
    /// see [issue](https://github.com/ruabmbua/hidapi-rs/issues/81)
    pub fn new(api: &HidApi) -> Result<Self, LedgerHIDError> {
        let first_ledger = Self::list_ledgers(api)
            .next()
            .ok_or(LedgerHIDError::DeviceNotFound)?;

        Self::open_device(api, first_ledger)
    }

    /// Open a specific ledger device
    ///
    /// # Note
    /// No checks are made to ensure the device is a ledger device
    ///
    /// # Warning
    /// Opening the same device concurrently will lead to device lock after the first handle is closed
    /// see [issue](https://github.com/ruabmbua/hidapi-rs/issues/81)
    pub fn open_device(api: &HidApi, device: &DeviceInfo) -> Result<Self, LedgerHIDError> {
        let device = device.open_device(api)?;
        let _ = device.set_blocking_mode(true);

        let ledger = TransportNativeHID {
            device: Mutex::new(device),
        };

        Ok(ledger)
    }

    fn frame_apdu(
        channel: u16,
        apdu_command: &[u8],
    ) -> Result<Vec<[u8; LEDGER_PACKET_WRITE_SIZE as usize]>, LedgerHIDError> {
        let command_length = apdu_command.len();
        if command_length > u16::MAX as usize {
            return Err(LedgerHIDError::Comm("APDU too long"));
        }
        let mut in_data = Vec::with_capacity(command_length + 2);
        in_data.push(((command_length >> 8) & 0xFF) as u8);
        in_data.push((command_length & 0xFF) as u8);
        in_data.extend_from_slice(apdu_command);

        let mut packets = Vec::new();
        let mut buffer = [0u8; LEDGER_PACKET_WRITE_SIZE as usize];
        // Windows platform requires 0x00 prefix and Linux/Mac tolerate this as well
        buffer[0] = 0x00;
        buffer[1] = ((channel >> 8) & 0xFF) as u8; // channel big endian
        buffer[2] = (channel & 0xFF) as u8; // channel big endian
        buffer[3] = 0x05u8;

        for (sequence_idx, chunk) in in_data
            .chunks((LEDGER_PACKET_WRITE_SIZE - 6) as usize)
            .enumerate()
        {
            buffer[4] = ((sequence_idx >> 8) & 0xFF) as u8; // sequence_idx big endian
            buffer[5] = (sequence_idx & 0xFF) as u8; // sequence_idx big endian
            buffer[6..6 + chunk.len()].copy_from_slice(chunk);
            packets.push(buffer);
        }
        Ok(packets)
    }

    fn write_apdu(
        device: &HidDevice,
        channel: u16,
        apdu_command: &[u8],
    ) -> Result<i32, LedgerHIDError> {
        for buffer in Self::frame_apdu(channel, apdu_command)? {
            info!("[{:3}] << {:}", buffer.len(), hex::encode(buffer));

            let result = device.write(&buffer);

            match result {
                Ok(size) => {
                    if size < buffer.len() {
                        return Err(LedgerHIDError::Comm(
                            "USB write error. Could not send whole message",
                        ));
                    }
                }
                Err(x) => return Err(LedgerHIDError::Hid(x)),
            }
        }
        Ok(1)
    }

    fn read_packet(
        device: &HidDevice,
        buffer: &mut [u8],
        deadline: Option<Instant>,
    ) -> Result<usize, LedgerHIDError> {
        loop {
            let timeout_ms = deadline.map_or(-1, |deadline| {
                hid_timeout_ms(deadline.saturating_duration_since(Instant::now()))
            });
            let read = device.read_timeout(buffer, timeout_ms)?;
            if read > 0 {
                return Ok(read);
            }
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return Err(LedgerHIDError::Timeout);
            }
        }
    }

    fn read_apdu(
        mut read_packet: impl FnMut(&mut [u8]) -> Result<usize, LedgerHIDError>,
        channel: u16,
        apdu_answer: &mut Vec<u8>,
    ) -> Result<usize, LedgerHIDError> {
        let mut buffer = vec![0u8; LEDGER_PACKET_READ_SIZE as usize];
        let mut sequence_idx = 0u16;
        let mut expected_apdu_len = 0usize;

        loop {
            let res = read_packet(&mut buffer)?;

            if (sequence_idx == 0 && res < 7) || res < 5 {
                return Err(LedgerHIDError::Comm("Read error. Incomplete header"));
            }

            let mut rdr = Cursor::new(&buffer);

            let rcv_channel = rdr.read_u16::<BigEndian>()?;
            let rcv_tag = rdr.read_u8()?;
            let rcv_seq_idx = rdr.read_u16::<BigEndian>()?;

            if rcv_channel != channel {
                return Err(LedgerHIDError::Comm("Invalid channel"));
            }
            if rcv_tag != 0x05u8 {
                return Err(LedgerHIDError::Comm("Invalid tag"));
            }

            if rcv_seq_idx != sequence_idx {
                return Err(LedgerHIDError::Comm("Invalid sequence idx"));
            }

            if rcv_seq_idx == 0 {
                expected_apdu_len = rdr.read_u16::<BigEndian>()? as usize;
            }

            let available: usize = buffer.len() - rdr.position() as usize;
            let missing: usize = expected_apdu_len - apdu_answer.len();
            let end_p = rdr.position() as usize + std::cmp::min(available, missing);

            let new_chunk = &buffer[rdr.position() as usize..end_p];

            info!("[{:3}] << {:}", new_chunk.len(), hex::encode(new_chunk));

            apdu_answer.extend_from_slice(new_chunk);

            if apdu_answer.len() >= expected_apdu_len {
                return Ok(apdu_answer.len());
            }

            sequence_idx += 1;
        }
    }

    pub fn exchange<I: Deref<Target = [u8]>>(
        &self,
        command: &APDUCommand<I>,
    ) -> Result<APDUAnswer<Vec<u8>>, LedgerHIDError> {
        self.exchange_raw(&command.serialize(), Some(LEDGER_TIMEOUT))
    }

    /// Send the bytes of an APDU unchanged and wait for its answer, for at most `timeout`.
    ///
    /// `None` waits forever, for the APDUs the user has to approve on the device.
    pub fn exchange_raw(
        &self,
        apdu: &[u8],
        timeout: Option<Duration>,
    ) -> Result<APDUAnswer<Vec<u8>>, LedgerHIDError> {
        let device = self.device.lock().expect("HID device poisoned");

        Self::write_apdu(&device, LEDGER_CHANNEL, apdu)?;

        let deadline = timeout.map(|timeout| Instant::now() + timeout);
        let mut answer: Vec<u8> = Vec::with_capacity(256);
        Self::read_apdu(
            |buffer| Self::read_packet(&device, buffer, deadline),
            LEDGER_CHANNEL,
            &mut answer,
        )?;

        APDUAnswer::from_answer(answer).map_err(|_| LedgerHIDError::Comm("response was too short"))
    }
}

#[cfg(test)]
mod tests {
    use crate::ledger::transport_hidapi::{
        errors::LedgerHIDError, TransportNativeHID, LEDGER_CHANNEL,
    };

    #[test]
    fn test_frame_raw_apdu() {
        // Without a data length byte, which APDUCommand would add.
        let packets =
            TransportNativeHID::frame_apdu(LEDGER_CHANNEL, &[0xe0, 0x51, 0x00, 0x00]).unwrap();
        let mut expected = [0u8; 65];
        expected[..12].copy_from_slice(&[
            0x00, 0x01, 0x01, 0x05, 0x00, 0x00, 0x00, 0x04, 0xe0, 0x51, 0x00, 0x00,
        ]);
        assert_eq!(packets, vec![expected]);
    }

    #[test]
    fn test_frame_long_apdu() {
        let apdu: Vec<u8> = (0..200).collect();
        let packets = TransportNativeHID::frame_apdu(LEDGER_CHANNEL, &apdu).unwrap();
        assert_eq!(packets.len(), 4);
        let mut sent = Vec::new();
        for (i, packet) in packets.iter().enumerate() {
            assert_eq!(packet[..6], [0x00, 0x01, 0x01, 0x05, 0x00, i as u8]);
            sent.extend_from_slice(&packet[6..]);
        }
        assert_eq!(sent[..2], [0x00, 200]);
        assert_eq!(sent[2..202], apdu);

        assert!(TransportNativeHID::frame_apdu(LEDGER_CHANNEL, &[0; 0x10000]).is_err());
    }

    fn packet(header: [u8; 5], payload: &[u8]) -> Vec<u8> {
        let mut packet = header.to_vec();
        packet.extend_from_slice(payload);
        packet.resize(64, 0);
        packet
    }

    fn read(packets: &[Vec<u8>]) -> Result<Vec<u8>, LedgerHIDError> {
        let mut packets = packets.iter();
        let mut answer = Vec::new();
        TransportNativeHID::read_apdu(
            |buffer| {
                let packet = packets.next().ok_or(LedgerHIDError::Timeout)?;
                buffer[..packet.len()].copy_from_slice(packet);
                Ok(packet.len())
            },
            LEDGER_CHANNEL,
            &mut answer,
        )?;
        Ok(answer)
    }

    #[test]
    fn test_read_answer() {
        let short = packet([0x01, 0x01, 0x05, 0x00, 0x00], &[0x00, 0x02, 0x90, 0x00]);
        assert_eq!(read(&[short]).unwrap(), vec![0x90, 0x00]);

        let answer: Vec<u8> = (0..100).collect();
        let mut payload = vec![0x00, 100];
        payload.extend_from_slice(&answer[..57]);
        let first = packet([0x01, 0x01, 0x05, 0x00, 0x00], &payload);
        let second = packet([0x01, 0x01, 0x05, 0x00, 0x01], &answer[57..]);
        assert_eq!(read(&[first.clone(), second]).unwrap(), answer);

        assert!(matches!(read(&[first]), Err(LedgerHIDError::Timeout)));
    }

    #[test]
    fn test_read_invalid_answer() {
        let payload = [0x00, 0x02, 0x90, 0x00];
        for (header, error) in [
            ([0x00, 0x01, 0x05, 0x00, 0x00], "Invalid channel"),
            ([0x01, 0x01, 0x02, 0x00, 0x00], "Invalid tag"),
            ([0x01, 0x01, 0x05, 0x00, 0x01], "Invalid sequence idx"),
        ] {
            assert!(
                matches!(read(&[packet(header, &payload)]), Err(LedgerHIDError::Comm(e)) if e == error)
            );
        }
        assert!(matches!(
            read(&[vec![0x01, 0x01, 0x05, 0x00, 0x00, 0x00]]),
            Err(LedgerHIDError::Comm("Read error. Incomplete header"))
        ));
    }
}
