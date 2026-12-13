use std::{
    fs::File,
    io::{self, BufReader, Read},
    path::Path,
};

use bitcoin::{
    hashes::Hash,
    opcodes::all::{OP_CHECKSIG, OP_RETURN},
    secp256k1, Amount, BlockHash, Network, OutPoint, PubkeyHash, ScriptBuf, ScriptHash, TxOut,
    Txid,
};

use crate::script::MAX_SCRIPT_SIZE;

// Format of Bitcoin Core v28 and later, from `SnapshotMetadata` in
// src/node/utxo_snapshot.h.
const MAGIC: [u8; 5] = *b"utxo\xff";
const VERSION: u16 = 2;
// Scripts below this size code are stored compressed (src/compressor.h).
const SPECIAL_SCRIPTS: u64 = 6;
const READ_BUFFER: usize = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("not a utxo snapshot")]
    Magic,
    #[error("unsupported snapshot version {0}")]
    Version(u16),
    #[error("snapshot is for another network")]
    Network,
    #[error("varint does not fit 64 bits")]
    VarInt,
    #[error("output index {0} does not fit 32 bits")]
    Vout(u64),
    #[error("invalid compressed public key in coin {0}")]
    PublicKey(OutPoint),
    #[error("coin {0} does not fit the snapshot")]
    Coin(OutPoint),
}

/// One unspent output of a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotCoin {
    pub outpoint: OutPoint,
    pub height: u32,
    pub txout: TxOut,
}

/// Reads a `dumptxoutset` file: the block it was taken at, then its coins
/// grouped by txid.
pub struct Snapshot<R> {
    reader: R,
    pub base: BlockHash,
    pub coins: u64,
    read: u64,
    txid: Txid,
    left_in_tx: u64,
}

impl Snapshot<BufReader<File>> {
    pub fn open(path: &Path, network: Network) -> Result<Self, Error> {
        let file = File::open(path)?;
        Self::new(BufReader::with_capacity(READ_BUFFER, file), network)
    }
}

impl<R: Read> Snapshot<R> {
    pub fn new(mut reader: R, network: Network) -> Result<Self, Error> {
        let mut magic = [0; MAGIC.len()];
        reader.read_exact(&mut magic)?;
        if magic != MAGIC {
            return Err(Error::Magic);
        }
        let version = u16::from_le_bytes(read_array(&mut reader)?);
        if version != VERSION {
            return Err(Error::Version(version));
        }
        let mut network_magic = [0; 4];
        reader.read_exact(&mut network_magic)?;
        if network_magic != network.magic().to_bytes() {
            return Err(Error::Network);
        }
        Ok(Self {
            base: BlockHash::from_byte_array(read_array(&mut reader)?),
            coins: u64::from_le_bytes(read_array(&mut reader)?),
            reader,
            read: 0,
            txid: Txid::all_zeros(),
            left_in_tx: 0,
        })
    }

    fn next_coin(&mut self) -> Result<SnapshotCoin, Error> {
        if self.left_in_tx == 0 {
            self.txid = Txid::from_byte_array(read_array(&mut self.reader)?);
            self.left_in_tx = read_compact_size(&mut self.reader)?;
        }
        let vout = read_compact_size(&mut self.reader)?;
        let outpoint = OutPoint::new(
            self.txid,
            u32::try_from(vout).map_err(|_| Error::Vout(vout))?,
        );
        // The low bit flags a coinbase output.
        let code = read_varint(&mut self.reader)?;
        let height = u32::try_from(code >> 1).map_err(|_| Error::Coin(outpoint))?;
        let value = Amount::from_sat(decompress_amount(read_varint(&mut self.reader)?));
        let script_pubkey = self.read_script(outpoint)?;
        self.left_in_tx -= 1;
        self.read += 1;
        Ok(SnapshotCoin {
            outpoint,
            height,
            txout: TxOut {
                value,
                script_pubkey,
            },
        })
    }

    /// `ScriptCompression` in src/compressor.h.
    fn read_script(&mut self, outpoint: OutPoint) -> Result<ScriptBuf, Error> {
        let size = read_varint(&mut self.reader)?;
        match size {
            0 => Ok(ScriptBuf::new_p2pkh(&PubkeyHash::from_byte_array(
                read_array(&mut self.reader)?,
            ))),
            1 => Ok(ScriptBuf::new_p2sh(&ScriptHash::from_byte_array(
                read_array(&mut self.reader)?,
            ))),
            2 | 3 => {
                let x: [u8; 32] = read_array(&mut self.reader)?;
                let mut key = [0; 33];
                key[0] = size as u8;
                key[1..].copy_from_slice(&x);
                Ok(p2pk(&key))
            }
            4 | 5 => {
                let x: [u8; 32] = read_array(&mut self.reader)?;
                let mut compressed = [0; 33];
                // The low bit of the size is the parity of y.
                compressed[0] = size as u8 - 2;
                compressed[1..].copy_from_slice(&x);
                let key = secp256k1::PublicKey::from_slice(&compressed)
                    .map_err(|_| Error::PublicKey(outpoint))?;
                Ok(p2pk(&key.serialize_uncompressed()))
            }
            _ => {
                let len = size - SPECIAL_SCRIPTS;
                // Bitcoin Core reads an oversized script as OP_RETURN.
                if len > MAX_SCRIPT_SIZE as u64 {
                    io::copy(&mut (&mut self.reader).take(len), &mut io::sink())?;
                    return Ok(ScriptBuf::from_bytes(vec![OP_RETURN.to_u8()]));
                }
                let mut script = vec![0; len as usize];
                self.reader.read_exact(&mut script)?;
                Ok(ScriptBuf::from_bytes(script))
            }
        }
    }
}

impl<R: Read> Iterator for Snapshot<R> {
    type Item = Result<SnapshotCoin, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        (self.read < self.coins).then(|| self.next_coin())
    }
}

fn p2pk(key: &[u8]) -> ScriptBuf {
    let mut script = Vec::with_capacity(key.len() + 2);
    script.push(key.len() as u8);
    script.extend_from_slice(key);
    script.push(OP_CHECKSIG.to_u8());
    ScriptBuf::from_bytes(script)
}

fn read_array<const N: usize>(reader: &mut impl Read) -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    reader.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// `ReadCompactSize` in src/serialize.h.
fn read_compact_size(reader: &mut impl Read) -> Result<u64, Error> {
    let [first] = read_array(reader)?;
    Ok(match first {
        0xfd => u16::from_le_bytes(read_array(reader)?).into(),
        0xfe => u32::from_le_bytes(read_array(reader)?).into(),
        0xff => u64::from_le_bytes(read_array(reader)?),
        size => size.into(),
    })
}

/// `ReadVarInt` in src/serialize.h: base 128, most significant group first,
/// each continuation adding one.
pub fn read_varint(reader: &mut impl Read) -> Result<u64, Error> {
    let mut n: u64 = 0;
    loop {
        let [byte] = read_array(reader)?;
        if n > u64::MAX >> 7 {
            return Err(Error::VarInt);
        }
        n = (n << 7) | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            return Ok(n);
        }
        n = n.checked_add(1).ok_or(Error::VarInt)?;
    }
}

/// `DecompressAmount` in src/compressor.cpp.
pub fn decompress_amount(x: u64) -> u64 {
    if x == 0 {
        return 0;
    }
    let x = x - 1;
    let exponent = x % 10;
    let x = x / 10;
    let mantissa = if exponent < 9 {
        let digit = x % 9 + 1;
        (x / 9) * 10 + digit
    } else {
        x + 1
    };
    mantissa * 10u64.pow(exponent as u32)
}
