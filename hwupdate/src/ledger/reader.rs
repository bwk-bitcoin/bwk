use crate::{error::Error, ledger::error::LedgerError};

/// Reads the fields of an answer, most of them prefixed with their length.
pub struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn bytes(&mut self, len: usize, what: &str) -> Result<&'a [u8], Error> {
        let (bytes, rest) = self
            .data
            .split_at_checked(len)
            .ok_or_else(|| LedgerError::InvalidAnswer(format!("truncated {what}")))?;
        self.data = rest;
        Ok(bytes)
    }

    pub fn byte(&mut self, what: &str) -> Result<u8, Error> {
        Ok(self.bytes(1, what)?[0])
    }

    pub fn field(&mut self, what: &str) -> Result<&'a [u8], Error> {
        let len = self.byte(what)?;
        self.bytes(len.into(), what)
    }

    pub fn string(&mut self, what: &str) -> Result<String, Error> {
        utf8(self.field(what)?, what)
    }
}

pub fn utf8(bytes: &[u8], what: &str) -> Result<String, Error> {
    String::from_utf8(bytes.to_vec())
        .map_err(|_| LedgerError::InvalidAnswer(format!("{what} is not UTF-8")).into())
}
