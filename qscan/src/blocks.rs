use std::{
    fs::{self, File},
    io::{self, BufReader, ErrorKind, Read},
    path::{Path, PathBuf},
};

use bitcoin::Network;

// Each block is stored as network magic, size and the block itself
// (`BlockManager::WriteBlock` in src/node/blockstorage.cpp).
const RECORD_HEADER_SIZE: usize = 8;
// MAX_BLOCK_SERIALIZED_SIZE in src/consensus/consensus.h.
const MAX_BLOCK_SIZE: usize = 4_000_000;
const XOR_KEY_SIZE: usize = 8;
const READ_BUFFER: usize = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("{0:?}: xor.dat is not {XOR_KEY_SIZE} bytes")]
    XorKey(PathBuf),
    #[error("{0:?}: no block at offset {1}")]
    Magic(PathBuf, u64),
    #[error("{0:?}: block of {2} bytes at offset {1}")]
    Size(PathBuf, u64, usize),
}

/// The `blk*.dat` files of a bitcoind blocks directory and the key they are
/// obfuscated with.
#[derive(Debug, Clone)]
pub struct BlockFiles {
    pub files: Vec<PathBuf>,
    key: [u8; XOR_KEY_SIZE],
    magic: [u8; 4],
}

impl BlockFiles {
    pub fn open(dir: &Path, network: Network) -> Result<Self, Error> {
        let key_path = dir.join("xor.dat");
        // Nodes before v28 do not obfuscate and have no key file.
        let key = match fs::read(&key_path) {
            Ok(bytes) => bytes
                .try_into()
                .map_err(|_| Error::XorKey(key_path.clone()))?,
            Err(e) if e.kind() == ErrorKind::NotFound => [0; XOR_KEY_SIZE],
            Err(e) => return Err(e.into()),
        };
        let mut files = Vec::new();
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            let name = path.file_name().and_then(|name| name.to_str());
            if name.is_some_and(|name| name.starts_with("blk") && name.ends_with(".dat")) {
                files.push(path);
            }
        }
        files.sort();
        Ok(Self {
            files,
            key,
            magic: network.magic().to_bytes(),
        })
    }

    pub fn reader(&self, path: &Path) -> Result<BlockReader, Error> {
        Ok(BlockReader {
            path: path.to_path_buf(),
            reader: BufReader::with_capacity(READ_BUFFER, File::open(path)?),
            key: self.key,
            magic: self.magic,
            offset: 0,
        })
    }
}

/// Reads the blocks of one file in the order they were stored.
pub struct BlockReader {
    path: PathBuf,
    reader: BufReader<File>,
    key: [u8; XOR_KEY_SIZE],
    magic: [u8; 4],
    offset: u64,
}

impl BlockReader {
    /// Reads the next block into `block` and returns false past the last
    /// one. A record cut short ends the file: bitcoind may be writing it.
    pub fn next_block(&mut self, block: &mut Vec<u8>) -> Result<bool, Error> {
        let mut header = [0; RECORD_HEADER_SIZE];
        if !self.read(&mut header)? {
            return Ok(false);
        }
        // bitcoind preallocates files with zeros, never obfuscated.
        if header == [0; RECORD_HEADER_SIZE] {
            return Ok(false);
        }
        let start = self.offset - RECORD_HEADER_SIZE as u64;
        self.unmask(&mut header, start);
        let (magic, size) = header.split_at(4);
        if magic != self.magic {
            return Err(Error::Magic(self.path.clone(), start));
        }
        let size = u32::from_le_bytes(size.try_into().expect("4 bytes")) as usize;
        if size > MAX_BLOCK_SIZE {
            return Err(Error::Size(self.path.clone(), start, size));
        }
        block.resize(size, 0);
        let body = self.offset;
        if !self.read(block)? {
            return Ok(false);
        }
        self.unmask(block, body);
        Ok(true)
    }

    /// The bytes read from the file so far.
    pub fn offset(&self) -> u64 {
        self.offset
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<bool, Error> {
        match self.reader.read_exact(buf) {
            Ok(()) => {
                self.offset += buf.len() as u64;
                Ok(true)
            }
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    // The byte at file offset `n` is masked with key byte `n % 8`.
    fn unmask(&self, bytes: &mut [u8], offset: u64) {
        for (n, byte) in (offset..).zip(bytes.iter_mut()) {
            *byte ^= self.key[(n % XOR_KEY_SIZE as u64) as usize];
        }
    }
}
