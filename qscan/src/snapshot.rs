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

#[cfg(test)]
mod tests {
    use bitcoin::{
        hashes::Hash, opcodes::all::OP_RETURN, Amount, BlockHash, Network, OutPoint, PublicKey,
        ScriptBuf, TxOut, Txid,
    };

    use crate::{
        script::MAX_SCRIPT_SIZE,
        snapshot::{decompress_amount, read_varint, Error, Snapshot, SnapshotCoin, MAGIC},
        test_utils::{key, p2pkh, p2wpkh},
    };

    /// `CompressAmount` in src/compressor.cpp.
    fn compress_amount(mut n: u64) -> u64 {
        if n == 0 {
            return 0;
        }
        let mut exponent = 0;
        while n % 10 == 0 && exponent < 9 {
            n /= 10;
            exponent += 1;
        }
        if exponent < 9 {
            let digit = n % 10;
            n /= 10;
            1 + (n * 9 + digit - 1) * 10 + exponent
        } else {
            1 + (n - 1) * 10 + 9
        }
    }

    /// `WriteVarInt` in src/serialize.h.
    fn varint(mut n: u64) -> Vec<u8> {
        let mut bytes = vec![(n & 0x7f) as u8];
        while n > 0x7f {
            n = (n >> 7) - 1;
            bytes.push((n & 0x7f) as u8 | 0x80);
        }
        bytes.reverse();
        bytes
    }

    /// `WriteCompactSize` in src/serialize.h, up to 32 bits.
    fn compact_size(n: u32) -> Vec<u8> {
        match n {
            0..0xfd => vec![n as u8],
            0xfd..=0xffff => [vec![0xfd], (n as u16).to_le_bytes().to_vec()].concat(),
            _ => [vec![0xfe], n.to_le_bytes().to_vec()].concat(),
        }
    }

    #[test]
    fn amounts_match_bitcoin_core() {
        // From src/test/compress_tests.cpp.
        let coin = 100_000_000;
        for (amount, compressed) in [
            (0, 0x0),
            (1, 0x1),
            (coin / 100, 0x7),
            (coin, 0x9),
            (50 * coin, 0x32),
            (21_000_000 * coin, 0x1406f40),
        ] {
            assert_eq!(decompress_amount(compressed), amount);
        }
        for amount in (0..100_000).chain((0..=21_000_000).map(|n| n * coin / 1_000)) {
            assert_eq!(decompress_amount(compress_amount(amount)), amount);
        }
    }

    #[test]
    fn varints_match_bitcoin_core() {
        for (bytes, value) in [
            (vec![0x00], 0),
            (vec![0x7f], 127),
            (vec![0x80, 0x00], 128),
            (vec![0x80, 0x7f], 255),
            (vec![0xff, 0x7f], 16_511),
            (vec![0x82, 0xfe, 0x7f], 65_535),
        ] {
            assert_eq!(read_varint(&mut bytes.as_slice()).unwrap(), value);
            assert_eq!(varint(value), bytes);
        }
        for value in (0..100_000).chain([u64::from(u32::MAX), u64::MAX]) {
            assert_eq!(read_varint(&mut varint(value).as_slice()).unwrap(), value);
        }
        let too_long = [0xff; 11];
        assert!(matches!(
            read_varint(&mut too_long.as_slice()),
            Err(Error::VarInt)
        ));
    }

    const BASE: [u8; 32] = [7; 32];

    fn header(network: Network, coins: u64) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&2u16.to_le_bytes());
        bytes.extend_from_slice(&network.magic().to_bytes());
        bytes.extend_from_slice(&BASE);
        bytes.extend_from_slice(&coins.to_le_bytes());
        bytes
    }

    fn txid(seed: u8) -> Txid {
        Txid::from_byte_array([seed; 32])
    }

    /// Writes the coins of one txid as Bitcoin Core does, each given with its
    /// compressed script, and returns them as they should read back.
    fn tx(
        bytes: &mut Vec<u8>,
        seed: u8,
        coins: &[(u32, u32, u64, Vec<u8>, ScriptBuf)],
    ) -> Vec<SnapshotCoin> {
        bytes.extend_from_slice(txid(seed).as_byte_array());
        bytes.extend(compact_size(coins.len() as u32));
        coins
            .iter()
            .map(|(vout, height, amount, compressed, script)| {
                bytes.extend(compact_size(*vout));
                // The low bit flags a coinbase output, which is not kept.
                bytes.extend(varint(u64::from(*height) * 2 + 1));
                bytes.extend(varint(compress_amount(*amount)));
                bytes.extend_from_slice(compressed);
                SnapshotCoin {
                    outpoint: OutPoint::new(txid(seed), *vout),
                    height: *height,
                    txout: TxOut {
                        value: Amount::from_sat(*amount),
                        script_pubkey: script.clone(),
                    },
                }
            })
            .collect()
    }

    fn special(code: u8, payload: &[u8]) -> Vec<u8> {
        [vec![code], payload.to_vec()].concat()
    }

    /// Bitcoin Core's form of an uncompressed P2PK key: the x coordinate,
    /// with the parity of y in the size code.
    fn uncompressed_p2pk(key: &PublicKey) -> (Vec<u8>, ScriptBuf) {
        let full = key.inner.serialize_uncompressed();
        let compressed = special(4 | (full[64] & 1), &full[1..33]);
        (
            compressed,
            ScriptBuf::new_p2pk(&PublicKey::new_uncompressed(key.inner)),
        )
    }

    fn raw(script: &ScriptBuf) -> Vec<u8> {
        [varint(script.len() as u64 + 6), script.to_bytes()].concat()
    }

    #[test]
    fn decodes_every_script_compression() {
        let even = (1..).map(key).find(|key| key.inner.serialize()[0] == 0x02);
        let odd = (1..).map(key).find(|key| key.inner.serialize()[0] == 0x03);
        let (even, odd) = (even.unwrap(), odd.unwrap());
        let pubkey_hash = key(1).pubkey_hash();
        let redeem = p2wpkh(&key(2));
        let (even_full, even_script) = uncompressed_p2pk(&even);
        let (odd_full, odd_script) = uncompressed_p2pk(&odd);
        let oversized = ScriptBuf::from_bytes(vec![0x51; MAX_SCRIPT_SIZE + 1]);

        let mut bytes = header(Network::Regtest, 8);
        let mut expected = tx(
            &mut bytes,
            1,
            &[
                (
                    0,
                    1,
                    5_000_000_000,
                    special(0, pubkey_hash.as_byte_array()),
                    p2pkh(&key(1)),
                ),
                (
                    1,
                    2,
                    1,
                    special(1, redeem.script_hash().as_byte_array()),
                    redeem.to_p2sh(),
                ),
                (
                    2,
                    3,
                    2_100_000_000_000_000,
                    special(2, &even.inner.serialize()[1..]),
                    ScriptBuf::new_p2pk(&even),
                ),
                (
                    3,
                    4,
                    0,
                    special(3, &odd.inner.serialize()[1..]),
                    ScriptBuf::new_p2pk(&odd),
                ),
            ],
        );
        expected.extend(tx(
            &mut bytes,
            2,
            &[
                (0, 5, 546, even_full, even_script),
                (1, 6, 547, odd_full, odd_script),
                (2, 7, 330, raw(&p2wpkh(&key(3))), p2wpkh(&key(3))),
                (
                    70_000,
                    8,
                    1_000,
                    raw(&oversized),
                    ScriptBuf::from_bytes(vec![OP_RETURN.to_u8()]),
                ),
            ],
        ));

        let snapshot = Snapshot::new(bytes.as_slice(), Network::Regtest).unwrap();
        assert_eq!(snapshot.base, BlockHash::from_byte_array(BASE));
        assert_eq!(snapshot.coins, 8);
        let coins: Vec<SnapshotCoin> = snapshot.map(Result::unwrap).collect();
        assert_eq!(coins, expected);
    }

    #[test]
    fn rejects_other_files() {
        let mut bytes = header(Network::Regtest, 0);
        bytes[0] = b'x';
        assert!(matches!(
            Snapshot::new(bytes.as_slice(), Network::Regtest),
            Err(Error::Magic)
        ));
        let mut bytes = header(Network::Regtest, 0);
        bytes[MAGIC.len()] = 3;
        assert!(matches!(
            Snapshot::new(bytes.as_slice(), Network::Regtest),
            Err(Error::Version(3))
        ));
        let bytes = header(Network::Regtest, 0);
        assert!(matches!(
            Snapshot::new(bytes.as_slice(), Network::Bitcoin),
            Err(Error::Network)
        ));
    }

    #[test]
    fn rejects_x_off_the_curve() {
        // x = 5 is not the x of any secp256k1 point.
        let mut x = [0; 32];
        x[31] = 5;
        let mut bytes = header(Network::Regtest, 1);
        tx(
            &mut bytes,
            1,
            &[(0, 1, 1, special(4, &x), ScriptBuf::new())],
        );
        let mut snapshot = Snapshot::new(bytes.as_slice(), Network::Regtest).unwrap();
        assert!(matches!(
            snapshot.next(),
            Some(Err(Error::PublicKey(outpoint))) if outpoint == OutPoint::new(txid(1), 0)
        ));
    }

    #[test]
    fn stops_after_the_announced_coins() {
        let mut bytes = header(Network::Regtest, 1);
        let expected = tx(
            &mut bytes,
            1,
            &[(0, 1, 1, raw(&p2wpkh(&key(1))), p2wpkh(&key(1)))],
        );
        bytes.extend_from_slice(&[0xab; 64]);
        let coins: Vec<SnapshotCoin> = Snapshot::new(bytes.as_slice(), Network::Regtest)
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(coins, expected);
    }
}
