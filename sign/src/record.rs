//! Binary codec helpers for the records the signer stores keep: lengths and integers are
//! little endian u32.

use bwk_persist::PersistError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    #[error("truncated record")]
    Truncated,
    #[error("record field too large")]
    TooLarge,
}

impl From<RecordError> for PersistError {
    fn from(error: RecordError) -> Self {
        PersistError::Serde(error.to_string())
    }
}

pub fn put_len(bytes: &mut Vec<u8>, len: usize) -> Result<(), RecordError> {
    let len = u32::try_from(len).map_err(|_| RecordError::TooLarge)?;
    bytes.extend_from_slice(&len.to_le_bytes());
    Ok(())
}

pub fn put_bytes(bytes: &mut Vec<u8>, data: &[u8]) -> Result<(), RecordError> {
    put_len(bytes, data.len())?;
    bytes.extend_from_slice(data);
    Ok(())
}

pub struct RecordReader<'a>(&'a [u8]);

impl<'a> RecordReader<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self(bytes)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn take(&mut self, count: usize) -> Result<&'a [u8], RecordError> {
        if count > self.0.len() {
            return Err(RecordError::Truncated);
        }
        let (bytes, rest) = self.0.split_at(count);
        self.0 = rest;
        Ok(bytes)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], RecordError> {
        Ok(self.take(N)?.try_into().expect("N bytes taken"))
    }

    pub fn u32(&mut self) -> Result<u32, RecordError> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    pub fn read_len(&mut self) -> Result<usize, RecordError> {
        Ok(self.u32()? as usize)
    }

    /// A length-prefixed field.
    pub fn bytes(&mut self) -> Result<&'a [u8], RecordError> {
        let len = self.read_len()?;
        self.take(len)
    }
}

#[cfg(test)]
mod tests {
    use crate::record::{put_bytes, put_len, RecordError, RecordReader};

    #[test]
    fn fields_round_trip() {
        let mut bytes = Vec::new();
        put_len(&mut bytes, 7).unwrap();
        put_bytes(&mut bytes, b"abc").unwrap();
        bytes.extend_from_slice(&[1, 2]);
        assert_eq!(bytes, [7, 0, 0, 0, 3, 0, 0, 0, b'a', b'b', b'c', 1, 2]);

        let mut reader = RecordReader::new(&bytes);
        assert_eq!(reader.read_len().unwrap(), 7);
        assert_eq!(reader.bytes().unwrap(), b"abc");
        assert_eq!(reader.array::<1>().unwrap(), [1]);
        assert!(!reader.is_empty());
        assert_eq!(reader.take(1).unwrap(), [2]);
        assert!(reader.is_empty());
    }

    #[test]
    fn reader_refuses_truncated_fields() {
        assert_eq!(
            RecordReader::new(&[1, 0, 0]).u32(),
            Err(RecordError::Truncated)
        );
        assert_eq!(
            RecordReader::new(&[4, 0, 0, 0, 1]).bytes(),
            Err(RecordError::Truncated)
        );
        let mut reader = RecordReader::new(&[1]);
        assert_eq!(reader.array::<2>(), Err(RecordError::Truncated));
        assert_eq!(reader.take(1).unwrap(), [1]);
    }
}
