//! The SHRINCS public keys a coordinator learned from its signers, stored apart from the
//! descriptor. A SHRINCS key has no public derivation, so an address is revealed only once
//! every signer issued its key for that index. Each signer issues its keys by ranges of
//! child indices, and the table is refilled ahead of use, like the MuSig2 nonce cache. The
//! keys of an address are pruned once its spend is confirmed.
//!
//! [`issue_keys`] is the signer side: it generates the keys of an issuance from the
//! signer's BIP-39 seed.

use std::collections::BTreeMap;

use bwk_descriptor::derivator::ShrincsSpkDerivator;
use bwk_keys::shrincs::{derive_shrincs_seed, ShrincsBackend};
use bwk_persist::{storage::Store, PersistError};
use miniscript::{
    bitcoin::{
        bip32::{ChildNumber, DerivationPath, Fingerprint, KeySource, Xpriv},
        hex::{DisplayHex, FromHex},
        secp256k1::Secp256k1,
        NetworkKind,
    },
    descriptor::{DescriptorShrincsKey, ShrincsKeyResolver},
    ShrincsPublicKey,
};

use crate::record::{put_len, RecordReader};

const RECORD_MAGIC: &[u8; 4] = b"SKT1";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("SHRINCS key table store: {0}")]
    Store(#[from] PersistError),
    #[error("SHRINCS key table: {0}")]
    Invalid(&'static str),
    #[error("SHRINCS key at [{fingerprint}/{path}] changed")]
    KeyChanged {
        fingerprint: Fingerprint,
        path: DerivationPath,
    },
    #[error("SHRINCS keygen: {0}")]
    Backend(String),
}

/// The SHRINCS keys one signer issued, stored under its fingerprint, by full path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShrincsKeyRecord {
    keys: BTreeMap<DerivationPath, ShrincsPublicKey>,
}

impl ShrincsKeyRecord {
    pub fn keys(&self) -> &BTreeMap<DerivationPath, ShrincsPublicKey> {
        &self.keys
    }
}

/// RamStore value encoder: a JSON string, so every backend stores it, of the hex of
/// [`record_bytes`].
pub fn encode_record(record: &ShrincsKeyRecord) -> Result<Vec<u8>, PersistError> {
    Ok(format!("\"{}\"", record_bytes(record)?.to_lower_hex_string()).into_bytes())
}

pub fn decode_record(value: &[u8]) -> Result<ShrincsKeyRecord, PersistError> {
    let hex = std::str::from_utf8(value)
        .ok()
        .and_then(|text| text.strip_prefix('"')?.strip_suffix('"'))
        .ok_or_else(|| invalid_record("SHRINCS key record is not a JSON string"))?;
    let bytes = Vec::from_hex(hex).map_err(|_| invalid_record("SHRINCS key record is not hex"))?;
    record_from_bytes(&bytes)
}

/// The magic, the entry count, then per entry the path length, its children and the
/// 48-byte key. Integers are little endian u32.
fn record_bytes(record: &ShrincsKeyRecord) -> Result<Vec<u8>, PersistError> {
    let mut bytes = RECORD_MAGIC.to_vec();
    put_len(&mut bytes, record.keys.len())?;
    for (path, key) in &record.keys {
        put_len(&mut bytes, path.len())?;
        for child in path {
            bytes.extend_from_slice(&u32::from(*child).to_le_bytes());
        }
        bytes.extend_from_slice(key.as_byte_array());
    }
    Ok(bytes)
}

fn record_from_bytes(bytes: &[u8]) -> Result<ShrincsKeyRecord, PersistError> {
    let mut reader = RecordReader::new(bytes);
    if reader.take(RECORD_MAGIC.len())? != RECORD_MAGIC {
        return Err(invalid_record("invalid SHRINCS key record version"));
    }
    let mut keys = BTreeMap::new();
    for _ in 0..reader.read_len()? {
        let path = (0..reader.read_len()?)
            .map(|_| Ok(ChildNumber::from(reader.u32()?)))
            .collect::<Result<Vec<_>, PersistError>>()?;
        let key = ShrincsPublicKey::from_byte_array(reader.array()?);
        if keys.insert(DerivationPath::from(path), key).is_some() {
            return Err(invalid_record("duplicate stored SHRINCS key"));
        }
    }
    if !reader.is_empty() {
        return Err(invalid_record("trailing SHRINCS key record bytes"));
    }
    Ok(ShrincsKeyRecord { keys })
}

fn invalid_record(message: &str) -> PersistError {
    PersistError::Serde(message.to_string())
}

/// A range of SHRINCS keys to request from the signer of `fingerprint`: the key of child
/// `i` is the one at `path/leg/i`, for `i` in `start..=end`. `leg` is a step value of the
/// key expression's multipath tuple, the BIP-377 `LEG`, not a multipath position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShrincsIssuance {
    pub fingerprint: Fingerprint,
    /// The origin path of the descriptor's SHRINCS key, e.g. `87'/0'/0'/2`.
    pub path: DerivationPath,
    pub leg: u32,
    pub start: u32,
    pub end: u32,
}

impl ShrincsIssuance {
    /// The leg and every index unhardened, `start` at most `end`.
    pub fn validate(&self) -> Result<(), Error> {
        let unhardened = [self.leg, self.start, self.end]
            .into_iter()
            .all(|index| ChildNumber::from_normal_idx(index).is_ok());
        if !unhardened {
            return Err(Error::Invalid("hardened SHRINCS issuance index"));
        }
        if self.start > self.end {
            return Err(Error::Invalid("SHRINCS issuance start after its end"));
        }
        Ok(())
    }

    pub fn count(&self) -> usize {
        (self.end - self.start) as usize + 1
    }

    /// The origin of the key of child `index`.
    pub fn origin(&self, index: u32) -> KeySource {
        let path = self
            .path
            .child(ChildNumber::Normal { index: self.leg })
            .child(ChildNumber::Normal { index });
        (self.fingerprint, path)
    }

    /// The origin of every key, in order.
    pub fn origins(&self) -> impl Iterator<Item = KeySource> + '_ {
        (self.start..=self.end).map(|index| self.origin(index))
    }
}

/// The SHRINCS keys of one descriptor, by signer fingerprint, through a caller-selected
/// store. Every change is flushed before the call returns.
pub struct ShrincsKeyTable<S: Store<Key = Fingerprint, Value = ShrincsKeyRecord>> {
    /// The descriptor's SHRINCS keys, each once.
    keys: Vec<DescriptorShrincsKey>,
    /// The store's records, read when the table is built and updated once a write to the
    /// store is flushed.
    records: BTreeMap<Fingerprint, ShrincsKeyRecord>,
    store: S,
}

impl<S: Store<Key = Fingerprint, Value = ShrincsKeyRecord>> ShrincsKeyTable<S> {
    /// The table of `derivator`'s descriptor, whose checks hold every SHRINCS key to
    /// `[fingerprint/path]<a;b>/*`, with every record of `store` read into memory.
    pub fn from_store(derivator: &ShrincsSpkDerivator, store: S) -> Result<Self, Error> {
        let descriptor = derivator.descriptor();
        let mut keys: Vec<DescriptorShrincsKey> = Vec::new();
        for key in descriptor.iter_shrincs() {
            if !keys.contains(key) {
                keys.push(key.clone());
            }
        }
        let records = store.iter()?.collect();
        Ok(Self {
            keys,
            records,
            store,
        })
    }

    pub fn key(&self, origin: &KeySource) -> Option<ShrincsPublicKey> {
        self.records
            .get(&origin.0)
            .and_then(|record| record.keys.get(&origin.1).copied())
    }

    /// The origins of the keys the address at child `index` of multipath `position` needs
    /// and the table lacks.
    pub fn missing(&self, position: u32, index: u32) -> Result<Vec<KeySource>, Error> {
        let mut missing = Vec::new();
        for key in &self.keys {
            let origin = key_origin(key, position, index)?;
            if self.key(&origin).is_none() {
                missing.push(origin);
            }
        }
        Ok(missing)
    }

    /// The keys the address at child `index` of multipath `position` needs, by origin,
    /// each once. A key the table lacks is an error.
    pub fn address_keys(
        &self,
        position: u32,
        index: u32,
    ) -> Result<Vec<(KeySource, ShrincsPublicKey)>, Error> {
        self.keys
            .iter()
            .map(|key| {
                let origin = key_origin(key, position, index)?;
                let public_key = self
                    .key(&origin)
                    .ok_or(Error::Invalid("SHRINCS key not issued yet"))?;
                Ok((origin, public_key))
            })
            .collect()
    }

    /// Whether the address at child `index` of multipath `position` can be revealed.
    pub fn ready(&self, position: u32, index: u32) -> Result<bool, Error> {
        Ok(self.missing(position, index)?.is_empty())
    }

    /// The range `start..=end` of multipath `position` to request from the signer of
    /// `fingerprint`, one issuance per SHRINCS key it holds in the descriptor, each on its
    /// key expression's step at `position`.
    pub fn issuances(
        &self,
        fingerprint: Fingerprint,
        position: u32,
        start: u32,
        end: u32,
    ) -> Result<Vec<ShrincsIssuance>, Error> {
        let issuances = self
            .keys
            .iter()
            .filter(|key| key.origin.0 == fingerprint)
            .map(|key| issuance_of(key, position, start, end))
            .collect::<Result<Vec<_>, _>>()?;
        if issuances.is_empty() {
            return Err(Error::Invalid("signer without a SHRINCS key"));
        }
        Ok(issuances)
    }

    /// Merges the keys a signer issued for `issuance`, entry `j` the key of child
    /// `start + j`, and flushes. A signer may issue a prefix of the range: the rest is
    /// left to request again. Nothing is merged unless the issuance
    /// is one of the descriptor's, there is at least one key and no more than it asks, and
    /// every key already held comes back the same.
    pub fn accept(
        &mut self,
        issuance: &ShrincsIssuance,
        keys: &[ShrincsPublicKey],
    ) -> Result<(), Error> {
        issuance.validate()?;
        let known = self.keys.iter().any(|key| {
            key.origin == (issuance.fingerprint, issuance.path.clone())
                && has_leg(key, issuance.leg)
        });
        if !known {
            return Err(Error::Invalid(
                "issuance for no SHRINCS key of the descriptor",
            ));
        }
        if keys.is_empty() || keys.len() > issuance.count() {
            return Err(Error::Invalid("issued key count does not fit the request"));
        }
        let mut record = self
            .records
            .get(&issuance.fingerprint)
            .cloned()
            .unwrap_or_default();
        for ((fingerprint, path), key) in issuance.origins().zip(keys) {
            if let Some(previous) = record.keys.insert(path.clone(), *key) {
                if previous != *key {
                    return Err(Error::KeyChanged { fingerprint, path });
                }
            }
        }
        self.write(BTreeMap::from([(issuance.fingerprint, record)]))
    }

    /// The ranges to request so multipath `position` keeps keys ready for `target` indices
    /// from `next_index`, the first index not revealed yet. A SHRINCS key is refilled only once
    /// the indices it holds in a row from `next_index` drop below `low_water`, so a signer
    /// is asked for keys in batches rather than one at a time.
    pub fn refill(
        &self,
        position: u32,
        next_index: u32,
        low_water: u32,
        target: u32,
    ) -> Result<Vec<ShrincsIssuance>, Error> {
        if low_water > target {
            return Err(Error::Invalid("low water above the refill target"));
        }
        if target == 0 {
            return Ok(Vec::new());
        }
        let end = next_index
            .checked_add(target - 1)
            .ok_or(Error::Invalid("refill range overflows"))?;
        let mut issuances = Vec::new();
        for key in &self.keys {
            let wanted = issuance_of(key, position, next_index, end)?;
            let held = wanted
                .origins()
                .take_while(|origin| self.key(origin).is_some())
                .count() as u32;
            if held < low_water {
                issuances.push(ShrincsIssuance {
                    start: next_index + held,
                    ..wanted
                });
            }
        }
        Ok(issuances)
    }

    /// Drops the keys of the address at child `index` of multipath `position` once the
    /// caller reports its spend confirmed, and flushes. The caller keeps the address's script pubkey to
    /// detect it; a signer left without keys is dropped.
    pub fn prune(&mut self, position: u32, index: u32) -> Result<(), Error> {
        let origins = self
            .keys
            .iter()
            .map(|key| key_origin(key, position, index))
            .collect::<Result<Vec<_>, _>>()?;
        let mut changed = BTreeMap::new();
        for (fingerprint, path) in origins {
            let Some(record) = self.records.get(&fingerprint) else {
                continue;
            };
            changed
                .entry(fingerprint)
                .or_insert_with(|| record.clone())
                .keys
                .remove(&path);
        }
        self.write(changed)
    }

    /// Writes `changed` through to the store, a record left without keys removed, then into
    /// memory once the store is flushed.
    fn write(&mut self, changed: BTreeMap<Fingerprint, ShrincsKeyRecord>) -> Result<(), Error> {
        for (fingerprint, record) in &changed {
            if record.keys.is_empty() {
                self.store.remove(fingerprint)?;
            } else {
                self.store.insert(*fingerprint, record.clone())?;
            }
        }
        self.store.flush()?;
        for (fingerprint, record) in changed {
            if record.keys.is_empty() {
                self.records.remove(&fingerprint);
            } else {
                self.records.insert(fingerprint, record);
            }
        }
        Ok(())
    }
}

/// The keys of `issuance`, each generated by `backend` from its keygen seed under
/// `bip39_seed`. An issuance for another signer than the seed's is refused.
pub fn issue_keys<B: ShrincsBackend>(
    bip39_seed: &[u8],
    backend: &B,
    issuance: &ShrincsIssuance,
) -> Result<Vec<ShrincsPublicKey>, Error> {
    issuance.validate()?;
    let master = Xpriv::new_master(NetworkKind::Main, bip39_seed)
        .map_err(|_| Error::Invalid("invalid BIP-39 seed"))?;
    if master.fingerprint(&Secp256k1::signing_only()) != issuance.fingerprint {
        return Err(Error::Invalid("issuance for another signer"));
    }
    issuance
        .origins()
        .map(|(_, path)| {
            let pair = backend
                .keygen(&derive_shrincs_seed(bip39_seed, &path))
                .map_err(|error| Error::Backend(error.to_string()))?;
            Ok(ShrincsPublicKey::from_byte_array(pair.public_key.0))
        })
        .collect()
}

/// Whether `leg` is one of `key`'s multipath steps.
pub fn has_leg(key: &DescriptorShrincsKey, leg: u32) -> bool {
    key.derivation_paths
        .paths()
        .iter()
        .any(|path| path.as_ref() == [ChildNumber::Normal { index: leg }])
}

/// The step of `key`'s multipath tuple at `position`, e.g. `3` at position `1` of `<2;3>`.
fn step_at(key: &DescriptorShrincsKey, position: u32) -> Result<u32, Error> {
    let paths = key.derivation_paths.paths();
    let path = paths.get(position as usize).map(AsRef::as_ref);
    match path {
        Some([ChildNumber::Normal { index }]) => Ok(*index),
        _ => Err(Error::Invalid("multipath position not in the SHRINCS key")),
    }
}

fn issuance_of(
    key: &DescriptorShrincsKey,
    position: u32,
    start: u32,
    end: u32,
) -> Result<ShrincsIssuance, Error> {
    let issuance = ShrincsIssuance {
        fingerprint: key.origin.0,
        path: key.origin.1.clone(),
        leg: step_at(key, position)?,
        start,
        end,
    };
    issuance.validate()?;
    Ok(issuance)
}

/// The origin of `key`'s child `index` of multipath `position`.
fn key_origin(key: &DescriptorShrincsKey, position: u32, index: u32) -> Result<KeySource, Error> {
    Ok(issuance_of(key, position, index, index)?.origin(index))
}

impl<S: Store<Key = Fingerprint, Value = ShrincsKeyRecord>> ShrincsKeyResolver
    for ShrincsKeyTable<S>
{
    fn shrincs_key(&self, origin: &KeySource) -> Option<ShrincsPublicKey> {
        self.key(origin)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::BTreeMap,
        ops::Range,
        str::FromStr,
        sync::{Arc, Mutex},
    };

    use bip39::Mnemonic;
    use bwk_descriptor::{
        derivator::{Error as DerivatorError, ShrincsSpkDerivator},
        musig::parse_musig_descriptor,
        wallet::Error as WalletError,
    };
    use bwk_keys::shrincs::{
        derive_shrincs_seed, ShrincsBackend, ShrincsKeyPair, ShrincsPublicKey as BackendPublicKey,
        ShrincsSeed,
    };
    use bwk_persist::{
        backend::{json::JsonBackend, PersistenceBackend},
        storage::{ram::RamStore, Store},
        PersistError, SHRINCS_KEYS_STORE_KEY,
    };
    use bwk_utils::test::temp_dir::TempDir;
    use miniscript::{
        bitcoin::{
            bip32::{DerivationPath, Fingerprint, KeySource},
            hashes::{sha256, Hash},
            Network,
        },
        descriptor::ShrincsKeyResolver,
        ShrincsPublicKey,
    };

    use crate::shrincs_table::{
        decode_record, encode_record, issue_keys, record_bytes, record_from_bytes, Error,
        ShrincsIssuance, ShrincsKeyRecord, ShrincsKeyTable,
    };

    type TestStore = RamStore<MemoryBackend, Fingerprint, ShrincsKeyRecord>;

    /// The rows of a single store, shared by every store opened on the backend.
    #[derive(Debug, Clone, Default)]
    struct MemoryBackend(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);

    impl PersistenceBackend for MemoryBackend {
        fn get_row(&self, _: &str, key: &str) -> Result<Option<Vec<u8>>, PersistError> {
            Ok(self.0.lock().unwrap().get(key).cloned())
        }

        fn get_rows(&self, _: &str) -> Result<Vec<(String, Vec<u8>)>, PersistError> {
            Ok(self.0.lock().unwrap().clone().into_iter().collect())
        }

        fn put_row(&self, _: &str, key: &str, bytes: &[u8]) -> Result<(), PersistError> {
            self.0
                .lock()
                .unwrap()
                .insert(key.to_string(), bytes.to_vec());
            Ok(())
        }

        fn delete_row(&self, _: &str, key: &str) -> Result<(), PersistError> {
            self.0.lock().unwrap().remove(key);
            Ok(())
        }
    }

    const TPUB: &str = "tpubDDxT9mkZzWwkKwpGT5fY6iiM9muYTPkTx6Eig8dpHR7TChuGGCWYAHVmpW1ciido5RiFWwjzYsF1GZHkEHg2nrYp3zNtx3QQRkznyLhQ77x";
    const TPUB2: &str = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B";
    /// The fingerprint of the `abandon ... about` mnemonic.
    const FIRST: &str = "73c5da0a";
    const SECOND: &str = "deadbeef";

    fn fingerprint(fingerprint: &str) -> Fingerprint {
        Fingerprint::from_str(fingerprint).unwrap()
    }

    fn path(path: &str) -> DerivationPath {
        DerivationPath::from_str(path).unwrap()
    }

    /// `mr()` with a plain leaf and a leaf backed by the SHRINCS keys of both signers,
    /// one of them twice.
    fn derivator() -> ShrincsSpkDerivator {
        let descriptor = parse_musig_descriptor(&format!(
            "mr({{pk({TPUB}/<0;1>/*),{{and_v(v:multi_shrincs(2,[{FIRST}/87h/1h/0h/2]<0;1>/*,[{SECOND}/87h/1h/0h/2]<0;1>/*),pk({TPUB2}/<0;1>/*)),and_v(v:shrincs([{FIRST}/87h/1h/0h/2]<0;1>/*),pk({TPUB2}/<0;1>/*))}}}})"
        ))
        .unwrap();
        ShrincsSpkDerivator::new(descriptor, Network::Regtest).unwrap()
    }

    fn origin(signer: &str, leg: u32, index: u32) -> KeySource {
        (
            fingerprint(signer),
            path(&format!("m/87h/1h/0h/2/{leg}/{index}")),
        )
    }

    /// A key telling its signer, leg and index apart.
    fn key(signer: &str, leg: u32, index: u32) -> ShrincsPublicKey {
        let mut bytes = [0; 48];
        bytes[..4].copy_from_slice(fingerprint(signer).as_bytes());
        bytes[4] = leg as u8;
        bytes[44..].copy_from_slice(&index.to_be_bytes());
        ShrincsPublicKey::from_byte_array(bytes)
    }

    fn store(backend: &MemoryBackend) -> TestStore {
        RamStore::open(
            backend.clone(),
            SHRINCS_KEYS_STORE_KEY,
            |fingerprint: &Fingerprint| fingerprint.to_string(),
            |text| Fingerprint::from_str(text).map_err(|e| PersistError::Serde(e.to_string())),
            encode_record,
            decode_record,
        )
        .unwrap()
    }

    /// The table over what `backend` holds.
    fn table_on(backend: &MemoryBackend) -> ShrincsKeyTable<TestStore> {
        ShrincsKeyTable::from_store(&derivator(), store(backend)).unwrap()
    }

    /// A table holding the keys of the signer on the leg at the index of every entry.
    fn table_with(entries: &[(&str, u32, u32)]) -> ShrincsKeyTable<TestStore> {
        let backend = MemoryBackend::default();
        let mut store = store(&backend);
        for &(signer, leg, index) in entries {
            let (fingerprint, path) = origin(signer, leg, index);
            let mut record = store.get(&fingerprint).unwrap().unwrap_or_default();
            record.keys.insert(path, key(signer, leg, index));
            store.insert(fingerprint, record).unwrap();
        }
        store.flush().unwrap();
        table_on(&backend)
    }

    /// A store whose reads and flushes fail once `fail` is set.
    struct FlakyStore {
        inner: TestStore,
        fail: bool,
    }

    impl FlakyStore {
        fn check(&self) -> Result<(), PersistError> {
            if self.fail {
                return Err(PersistError::Io("injected failure".to_string()));
            }
            Ok(())
        }
    }

    impl Store for FlakyStore {
        type Key = Fingerprint;
        type Value = ShrincsKeyRecord;

        fn get(&self, key: &Fingerprint) -> Result<Option<ShrincsKeyRecord>, PersistError> {
            self.check()?;
            self.inner.get(key)
        }

        fn len(&self) -> Result<usize, PersistError> {
            self.check()?;
            self.inner.len()
        }

        fn iter(
            &self,
        ) -> Result<Box<dyn Iterator<Item = (Fingerprint, ShrincsKeyRecord)> + '_>, PersistError>
        {
            self.check()?;
            self.inner.iter()
        }

        fn insert(
            &mut self,
            key: Fingerprint,
            value: ShrincsKeyRecord,
        ) -> Result<Option<ShrincsKeyRecord>, PersistError> {
            self.inner.insert(key, value)
        }

        fn remove(&mut self, key: &Fingerprint) -> Result<Option<ShrincsKeyRecord>, PersistError> {
            self.inner.remove(key)
        }

        fn modify<F: FnOnce(&mut ShrincsKeyRecord)>(
            &mut self,
            key: &Fingerprint,
            update: F,
        ) -> Result<bool, PersistError> {
            self.inner.modify(key, update)
        }

        fn flush(&mut self) -> Result<(), PersistError> {
            self.check()?;
            self.inner.flush()
        }
    }

    fn flaky(fail: bool) -> FlakyStore {
        FlakyStore {
            inner: store(&MemoryBackend::default()),
            fail,
        }
    }

    const INJECTED: &str = "SHRINCS key table store: io error: injected failure";

    #[test]
    fn record_round_trip() {
        let record = ShrincsKeyRecord {
            keys: [(0, 0), (0, 1), (1, 7)]
                .into_iter()
                .map(|(leg, index)| {
                    let (_, path) = origin(FIRST, leg, index);
                    (path, key(FIRST, leg, index))
                })
                .collect(),
        };
        let bytes = record_bytes(&record).unwrap();
        assert_eq!(&bytes[..8], b"SKT1\x03\x00\x00\x00");
        assert_eq!(record_from_bytes(&bytes).unwrap(), record);
        let value = encode_record(&record).unwrap();
        assert!(value.starts_with(b"\"534b543103000000"));
        assert_eq!(decode_record(&value).unwrap(), record);
        assert_eq!(
            decode_record(&encode_record(&ShrincsKeyRecord::default()).unwrap()).unwrap(),
            ShrincsKeyRecord::default()
        );
    }

    #[test]
    fn record_decode_refuses_malformed_bytes() {
        let record = ShrincsKeyRecord {
            keys: [(path("m/87h/1h/0h/2/0/0"), key(FIRST, 0, 0))].into(),
        };
        let bytes = record_bytes(&record).unwrap();
        let error = |bytes: &[u8]| record_from_bytes(bytes).unwrap_err().to_string();

        let mut magic = bytes.clone();
        magic[3] = b'2';
        assert_eq!(
            error(&magic),
            "serialization error: invalid SHRINCS key record version"
        );
        assert_eq!(
            error(&bytes[..bytes.len() - 1]),
            "serialization error: truncated record"
        );
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            error(&trailing),
            "serialization error: trailing SHRINCS key record bytes"
        );
        let mut duplicate = bytes.clone();
        duplicate[4] = 2;
        duplicate.extend_from_slice(&bytes[8..]);
        assert_eq!(
            error(&duplicate),
            "serialization error: duplicate stored SHRINCS key"
        );
        let value = |text: &str| decode_record(text.as_bytes()).unwrap_err().to_string();
        assert_eq!(
            value("534b5431"),
            "serialization error: SHRINCS key record is not a JSON string"
        );
        assert_eq!(
            value("\"534b543\""),
            "serialization error: SHRINCS key record is not hex"
        );
    }

    #[test]
    fn table_persists_on_a_json_backend() {
        let dir = TempDir::new().unwrap();
        let open = || {
            let backend: Arc<dyn PersistenceBackend> =
                Arc::new(JsonBackend::open(dir.path().to_path_buf()).unwrap());
            let store = RamStore::open(
                backend,
                SHRINCS_KEYS_STORE_KEY,
                |fingerprint: &Fingerprint| fingerprint.to_string(),
                |text| Fingerprint::from_str(text).map_err(|e| PersistError::Serde(e.to_string())),
                encode_record,
                decode_record,
            )
            .unwrap();
            ShrincsKeyTable::from_store(&derivator(), store).unwrap()
        };
        let mut table = open();
        let keys: Vec<_> = (0..2).map(|index| key(FIRST, 0, index)).collect();
        table.accept(&issuance(FIRST, 0, 0, 1), &keys).unwrap();
        drop(table);
        assert_eq!(open().key(&origin(FIRST, 0, 1)), Some(key(FIRST, 0, 1)));
    }

    #[test]
    fn missing_lists_every_signer_once() {
        let table = table_with(&[]);
        assert_eq!(
            table.missing(0, 3).unwrap(),
            vec![origin(FIRST, 0, 3), origin(SECOND, 0, 3)]
        );
        assert!(!table.ready(0, 3).unwrap());
    }

    #[test]
    fn ready_once_every_signer_issued_the_index() {
        let table = table_with(&[(FIRST, 0, 3), (SECOND, 1, 3), (SECOND, 0, 4)]);
        assert_eq!(table.missing(0, 3).unwrap(), vec![origin(SECOND, 0, 3)]);
        assert_eq!(table.missing(1, 3).unwrap(), vec![origin(FIRST, 1, 3)]);
        assert!(!table.ready(0, 3).unwrap());

        let table = table_with(&[(FIRST, 0, 3), (SECOND, 0, 3)]);
        assert!(table.ready(0, 3).unwrap());
        assert!(!table.ready(1, 3).unwrap());
        assert!(!table.ready(0, 4).unwrap());
    }

    #[test]
    fn address_keys_need_every_signer() {
        let table = table_with(&[(FIRST, 0, 3), (SECOND, 0, 3), (FIRST, 0, 4)]);
        assert_eq!(
            table.address_keys(0, 3).unwrap(),
            vec![
                (origin(FIRST, 0, 3), key(FIRST, 0, 3)),
                (origin(SECOND, 0, 3), key(SECOND, 0, 3)),
            ]
        );
        assert_eq!(
            table.address_keys(0, 4).unwrap_err().to_string(),
            "SHRINCS key table: SHRINCS key not issued yet"
        );
    }

    #[test]
    fn readiness_refuses_a_position_or_index_the_keys_lack() {
        let table = table_with(&[]);
        assert_eq!(
            table.missing(2, 0).unwrap_err().to_string(),
            "SHRINCS key table: multipath position not in the SHRINCS key"
        );
        assert_eq!(
            table.ready(0, 1 << 31).unwrap_err().to_string(),
            "SHRINCS key table: hardened SHRINCS issuance index"
        );
    }

    #[test]
    fn table_resolves_the_keys_it_holds() {
        let table = table_with(&[(FIRST, 0, 3)]);
        assert_eq!(
            table.shrincs_key(&origin(FIRST, 0, 3)),
            Some(key(FIRST, 0, 3))
        );
        assert_eq!(table.shrincs_key(&origin(FIRST, 1, 3)), None);
        assert_eq!(table.shrincs_key(&origin(SECOND, 0, 3)), None);
    }

    #[test]
    fn derivator_reveals_an_address_once_the_table_is_ready() {
        let derivator = derivator();
        let table = table_with(&[(FIRST, 0, 3)]);
        let (fingerprint, path) = origin(SECOND, 0, 3);
        assert!(matches!(
            derivator.receive_at(3, &table),
            Err(DerivatorError::Derivation(WalletError::MissingShrincsKey { fingerprint: f, path: p }))
                if f == fingerprint && p == path
        ));

        let table = table_with(&[(FIRST, 0, 3), (SECOND, 0, 3)]);
        let address = derivator.receive_at(3, &table).unwrap();
        let expected: BTreeMap<KeySource, ShrincsPublicKey> = [
            (origin(FIRST, 0, 3), key(FIRST, 0, 3)),
            (origin(SECOND, 0, 3), key(SECOND, 0, 3)),
        ]
        .into_iter()
        .collect();
        assert_eq!(address, derivator.receive_at(3, &expected).unwrap());
        assert!(derivator.change_at(3, &table).is_err());
    }

    fn issuance(signer: &str, leg: u32, start: u32, end: u32) -> ShrincsIssuance {
        ShrincsIssuance {
            fingerprint: fingerprint(signer),
            path: path("m/87h/1h/0h/2"),
            leg,
            start,
            end,
        }
    }

    /// The keys a signer issues for `issuance`.
    fn issued(issuance: &ShrincsIssuance) -> Vec<ShrincsPublicKey> {
        let signer = issuance.fingerprint.to_string();
        (issuance.start..=issuance.end)
            .map(|index| key(&signer, issuance.leg, index))
            .collect()
    }

    #[test]
    fn issuance_origins_follow_the_leg() {
        let issuance = issuance(FIRST, 1, 4, 6);
        assert_eq!(issuance.count(), 3);
        assert_eq!(
            issuance.origins().collect::<Vec<_>>(),
            vec![
                origin(FIRST, 1, 4),
                origin(FIRST, 1, 5),
                origin(FIRST, 1, 6)
            ]
        );
    }

    #[test]
    fn issuance_refuses_a_bad_range() {
        let error = |issuance: ShrincsIssuance| issuance.validate().unwrap_err().to_string();
        assert_eq!(
            error(issuance(FIRST, 0, 5, 4)),
            "SHRINCS key table: SHRINCS issuance start after its end"
        );
        for (leg, start, end) in [(1 << 31, 0, 0), (0, 1 << 31, 1 << 31), (0, 0, 1 << 31)] {
            assert_eq!(
                error(issuance(FIRST, leg, start, end)),
                "SHRINCS key table: hardened SHRINCS issuance index"
            );
        }
        issuance(FIRST, 0, 4, 4).validate().unwrap();
    }

    #[test]
    fn issuances_take_the_path_from_the_descriptor() {
        let table = table_with(&[]);
        assert_eq!(
            table.issuances(fingerprint(FIRST), 0, 0, 19).unwrap(),
            vec![issuance(FIRST, 0, 0, 19)]
        );
        assert_eq!(
            table.issuances(fingerprint(SECOND), 1, 3, 3).unwrap(),
            vec![issuance(SECOND, 1, 3, 3)]
        );
    }

    #[test]
    fn issuances_refuse_an_unknown_signer_position_or_range() {
        let table = table_with(&[]);
        let error = |fingerprint, leg, start, end| {
            table
                .issuances(fingerprint, leg, start, end)
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            error(Fingerprint::from([1; 4]), 0, 0, 1),
            "SHRINCS key table: signer without a SHRINCS key"
        );
        assert_eq!(
            error(fingerprint(FIRST), 2, 0, 1),
            "SHRINCS key table: multipath position not in the SHRINCS key"
        );
        assert_eq!(
            error(fingerprint(FIRST), 0, 2, 1),
            "SHRINCS key table: SHRINCS issuance start after its end"
        );
    }

    #[test]
    fn accept_merges_and_flushes() {
        let backend = MemoryBackend::default();
        let mut table = table_on(&backend);
        let first = issuance(FIRST, 0, 0, 2);
        table.accept(&first, &issued(&first)).unwrap();
        assert_eq!(
            table_on(&backend).key(&origin(FIRST, 0, 2)),
            Some(key(FIRST, 0, 2))
        );
        assert!(!table.ready(0, 1).unwrap());

        let second = issuance(SECOND, 0, 1, 1);
        table.accept(&second, &issued(&second)).unwrap();
        assert!(table.ready(0, 1).unwrap());
        assert!(!table.ready(0, 0).unwrap());
    }

    #[test]
    fn accept_takes_an_overlapping_range_with_the_same_keys() {
        let mut table = table_with(&[]);
        let first = issuance(FIRST, 0, 0, 2);
        table.accept(&first, &issued(&first)).unwrap();
        let overlap = issuance(FIRST, 0, 1, 4);
        table.accept(&overlap, &issued(&overlap)).unwrap();
        let held = table.store.get(&fingerprint(FIRST)).unwrap().unwrap();
        assert_eq!(held.keys().len(), 5);
    }

    #[test]
    fn accept_refuses_a_changed_key_and_merges_nothing() {
        let mut table = table_with(&[(FIRST, 0, 2)]);
        let issuance = issuance(FIRST, 0, 0, 3);
        let mut keys = issued(&issuance);
        keys[2] = key(SECOND, 0, 2);
        let (fingerprint, path) = origin(FIRST, 0, 2);
        assert!(matches!(
            table.accept(&issuance, &keys),
            Err(Error::KeyChanged { fingerprint: f, path: p }) if f == fingerprint && p == path
        ));
        assert_eq!(table.key(&origin(FIRST, 0, 0)), None);
        assert_eq!(table.key(&origin(FIRST, 0, 2)), Some(key(FIRST, 0, 2)));
    }

    #[test]
    fn accept_refuses_no_key_and_too_many() {
        let mut table = table_with(&[]);
        let issuance = issuance(FIRST, 0, 0, 3);
        let keys = issued(&issuance);
        for count in [0, 5] {
            let keys: Vec<_> = keys.iter().copied().cycle().take(count).collect();
            assert_eq!(
                table.accept(&issuance, &keys).unwrap_err().to_string(),
                "SHRINCS key table: issued key count does not fit the request"
            );
        }
        assert_eq!(table.store.len().unwrap(), 0);
    }

    #[test]
    fn accept_merges_a_prefix() {
        let mut table = table_with(&[]);
        let issuance = issuance(FIRST, 0, 0, 3);
        table.accept(&issuance, &issued(&issuance)[..2]).unwrap();
        assert_eq!(table.key(&origin(FIRST, 0, 1)), Some(key(FIRST, 0, 1)));
        assert_eq!(table.key(&origin(FIRST, 0, 2)), None);
    }

    #[test]
    fn refill_asks_the_rest_of_a_prefix() {
        let mut table = table_with(&[]);
        let issuance = issuance(FIRST, 0, 0, 3);
        table.accept(&issuance, &issued(&issuance)[..2]).unwrap();
        let refill: Vec<_> = table
            .refill(0, 0, 4, 4)
            .unwrap()
            .into_iter()
            .filter(|refill| refill.fingerprint == fingerprint(FIRST))
            .collect();
        assert_eq!(
            refill,
            vec![ShrincsIssuance {
                start: 2,
                ..issuance
            }]
        );
    }

    #[test]
    fn accept_refuses_an_issuance_of_another_key() {
        let mut table = table_with(&[]);
        let unknown = [
            ShrincsIssuance {
                path: path("m/87h/1h/0h/3"),
                ..issuance(FIRST, 0, 0, 0)
            },
            issuance("01010101", 0, 0, 0),
            issuance(FIRST, 2, 0, 0),
        ];
        for issuance in unknown {
            assert_eq!(
                table
                    .accept(&issuance, &issued(&issuance))
                    .unwrap_err()
                    .to_string(),
                "SHRINCS key table: issuance for no SHRINCS key of the descriptor"
            );
        }
        assert_eq!(table.store.len().unwrap(), 0);
    }

    /// A table holding the keys of `leg` at `indexes` for each signer of `signers`.
    fn table_holding(
        signers: &[&str],
        leg: u32,
        indexes: Range<u32>,
    ) -> ShrincsKeyTable<TestStore> {
        let entries: Vec<_> = signers
            .iter()
            .flat_map(|signer| indexes.clone().map(move |index| (*signer, leg, index)))
            .collect();
        table_with(&entries)
    }

    #[test]
    fn refill_an_empty_table_up_to_the_target() {
        let table = table_with(&[]);
        assert_eq!(
            table.refill(0, 0, 5, 20).unwrap(),
            vec![issuance(FIRST, 0, 0, 19), issuance(SECOND, 0, 0, 19)]
        );
        assert_eq!(
            table.refill(1, 7, 5, 20).unwrap(),
            vec![issuance(FIRST, 1, 7, 26), issuance(SECOND, 1, 7, 26)]
        );
    }

    #[test]
    fn refill_waits_for_the_low_water_mark() {
        let table = table_holding(&[FIRST, SECOND], 0, 0..20);
        assert_eq!(table.refill(0, 0, 5, 20).unwrap(), vec![]);
        assert_eq!(table.refill(0, 15, 5, 20).unwrap(), vec![]);
        assert_eq!(
            table.refill(0, 16, 5, 20).unwrap(),
            vec![issuance(FIRST, 0, 20, 35), issuance(SECOND, 0, 20, 35)]
        );
        assert_eq!(
            table.refill(1, 0, 5, 20).unwrap(),
            vec![issuance(FIRST, 1, 0, 19), issuance(SECOND, 1, 0, 19)]
        );
    }

    #[test]
    fn refill_asks_each_signer_for_what_it_lacks() {
        let mut entries: Vec<_> = (0..20).map(|index| (FIRST, 0, index)).collect();
        entries.extend((0..3).map(|index| (SECOND, 0, index)));
        entries.push((SECOND, 0, 4));
        let table = table_with(&entries);
        assert_eq!(
            table.refill(0, 0, 5, 20).unwrap(),
            vec![issuance(SECOND, 0, 3, 19)]
        );
    }

    #[test]
    fn refill_issuances_are_accepted() {
        let mut table = table_with(&[]);
        for issuance in table.refill(0, 0, 5, 20).unwrap() {
            table.accept(&issuance, &issued(&issuance)).unwrap();
        }
        assert!((0..20).all(|index| table.ready(0, index).unwrap()));
        assert_eq!(table.refill(0, 0, 5, 20).unwrap(), vec![]);
    }

    #[test]
    fn refill_refuses_bad_parameters() {
        let table = table_with(&[]);
        let error = |position, next_index, low_water, target| {
            table
                .refill(position, next_index, low_water, target)
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            error(0, 0, 21, 20),
            "SHRINCS key table: low water above the refill target"
        );
        assert_eq!(
            error(0, u32::MAX, 0, 2),
            "SHRINCS key table: refill range overflows"
        );
        assert_eq!(
            error(0, (1 << 31) - 1, 0, 2),
            "SHRINCS key table: hardened SHRINCS issuance index"
        );
        assert_eq!(
            error(2, 0, 5, 20),
            "SHRINCS key table: multipath position not in the SHRINCS key"
        );
        assert_eq!(table.refill(0, 0, 0, 0).unwrap(), vec![]);
    }

    #[test]
    fn prune_drops_the_keys_of_one_address() {
        let backend = MemoryBackend::default();
        let mut table = table_on(&backend);
        for signer in [FIRST, SECOND] {
            for leg in [0, 1] {
                let issuance = issuance(signer, leg, 0, 2);
                table.accept(&issuance, &issued(&issuance)).unwrap();
            }
        }
        table.prune(0, 1).unwrap();

        let table = table_on(&backend);
        assert_eq!(
            table.missing(0, 1).unwrap(),
            vec![origin(FIRST, 0, 1), origin(SECOND, 0, 1)]
        );
        for (leg, index) in [(0, 0), (0, 2), (1, 0), (1, 1), (1, 2)] {
            assert!(table.ready(leg, index).unwrap());
        }
    }

    #[test]
    fn prune_drops_a_signer_left_without_keys() {
        let backend = MemoryBackend::default();
        let mut table = table_on(&backend);
        let issuance = issuance(FIRST, 0, 3, 3);
        table.accept(&issuance, &issued(&issuance)).unwrap();
        table.prune(0, 3).unwrap();
        table.prune(0, 3).unwrap();
        assert!(backend.0.lock().unwrap().is_empty());
    }

    #[test]
    fn prune_refuses_a_position_the_keys_lack() {
        let mut table = table_with(&[(FIRST, 0, 0)]);
        assert_eq!(
            table.prune(2, 0).unwrap_err().to_string(),
            "SHRINCS key table: multipath position not in the SHRINCS key"
        );
        assert_eq!(table.key(&origin(FIRST, 0, 0)), Some(key(FIRST, 0, 0)));
    }

    /// The seed of the `abandon ... about` mnemonic, of fingerprint [`FIRST`].
    fn bip39_seed() -> [u8; 64] {
        Mnemonic::from_str(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
             abandon about",
        )
        .unwrap()
        .to_seed("")
    }

    #[derive(Debug, thiserror::Error)]
    #[error("mock keygen failure")]
    struct MockError;

    /// Public key: the SHA-256 of the seed, then the first 16 bytes of its SHA-256.
    struct MockBackend {
        fail: bool,
    }

    impl ShrincsBackend for MockBackend {
        type SecretKey = ();
        type Error = MockError;

        fn keygen(&self, seed: &ShrincsSeed) -> Result<ShrincsKeyPair<()>, MockError> {
            if self.fail {
                return Err(MockError);
            }
            Ok(ShrincsKeyPair {
                public_key: BackendPublicKey(mock_key(seed.as_bytes())),
                secret_key: (),
            })
        }

        fn sign_stateless(&self, _: &(), _: &[u8; 32]) -> Result<Vec<u8>, MockError> {
            unreachable!("issuance never signs")
        }

        fn verify(&self, _: &BackendPublicKey, _: &[u8; 32], _: &[u8]) -> bool {
            unreachable!("issuance never verifies")
        }
    }

    fn mock_key(seed: &[u8]) -> [u8; 48] {
        let first = sha256::Hash::hash(seed).to_byte_array();
        let second = sha256::Hash::hash(&first).to_byte_array();
        let mut key = [0; 48];
        key[..32].copy_from_slice(&first);
        key[32..].copy_from_slice(&second[..16]);
        key
    }

    #[test]
    fn hot_issuance_derives_each_key_from_its_path() {
        let issuance = issuance(FIRST, 1, 4, 6);
        let keys = issue_keys(&bip39_seed(), &MockBackend { fail: false }, &issuance).unwrap();
        let expected: Vec<_> = [
            "m/87h/1h/0h/2/1/4",
            "m/87h/1h/0h/2/1/5",
            "m/87h/1h/0h/2/1/6",
        ]
        .into_iter()
        .map(|p| {
            let seed = derive_shrincs_seed(&bip39_seed(), &path(p));
            ShrincsPublicKey::from_byte_array(mock_key(seed.as_bytes()))
        })
        .collect();
        assert_eq!(keys, expected);
        assert_ne!(keys[0], keys[1]);
    }

    #[test]
    fn hot_issuance_refuses_another_signer_or_a_bad_range() {
        let backend = MockBackend { fail: false };
        let error = |issuance: ShrincsIssuance| {
            issue_keys(&bip39_seed(), &backend, &issuance)
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            error(issuance(SECOND, 0, 0, 1)),
            "SHRINCS key table: issuance for another signer"
        );
        assert_eq!(
            error(issuance(FIRST, 0, 1, 0)),
            "SHRINCS key table: SHRINCS issuance start after its end"
        );
    }

    #[test]
    fn hot_issuance_reports_a_backend_failure() {
        assert_eq!(
            issue_keys(
                &bip39_seed(),
                &MockBackend { fail: true },
                &issuance(FIRST, 0, 0, 1)
            )
            .unwrap_err()
            .to_string(),
            "SHRINCS keygen: mock keygen failure"
        );
    }

    #[test]
    fn hot_issued_keys_reveal_addresses() {
        let derivator = derivator();
        let mut table = table_with(&[]);
        for issuance in table.refill(0, 0, 2, 3).unwrap() {
            let keys = match issuance.fingerprint.to_string().as_str() {
                FIRST => {
                    issue_keys(&bip39_seed(), &MockBackend { fail: false }, &issuance).unwrap()
                }
                _ => issued(&issuance),
            };
            table.accept(&issuance, &keys).unwrap();
        }
        for index in 0..3 {
            assert!(table.ready(0, index).unwrap());
            derivator.receive_at(index, &table).unwrap();
        }
        assert!(derivator.receive_at(3, &table).is_err());
    }

    #[test]
    fn from_store_returns_a_read_error() {
        let table = ShrincsKeyTable::from_store(&derivator(), flaky(true));
        assert_eq!(table.err().unwrap().to_string(), INJECTED);
    }

    #[test]
    fn accept_returns_a_flush_error_and_serves_nothing() {
        let mut table = ShrincsKeyTable::from_store(&derivator(), flaky(false)).unwrap();
        table.store.fail = true;
        let issuance = issuance(FIRST, 0, 0, 0);
        assert_eq!(
            table
                .accept(&issuance, &issued(&issuance))
                .unwrap_err()
                .to_string(),
            INJECTED
        );
        assert_eq!(table.key(&origin(FIRST, 0, 0)), None);
    }

    #[test]
    fn prune_returns_a_flush_error_and_keeps_serving() {
        let mut table = ShrincsKeyTable::from_store(&derivator(), flaky(false)).unwrap();
        let issuance = issuance(FIRST, 0, 0, 0);
        table.accept(&issuance, &issued(&issuance)).unwrap();
        table.store.fail = true;
        assert_eq!(table.prune(0, 0).unwrap_err().to_string(), INJECTED);
        assert_eq!(table.key(&origin(FIRST, 0, 0)), Some(key(FIRST, 0, 0)));
    }

    /// `mr()` with the SHRINCS key of the first signer on `<2;3>` and that of the second
    /// on `<1;0>`: steps apart from the multipath positions.
    fn crossed_derivator() -> ShrincsSpkDerivator {
        let descriptor = parse_musig_descriptor(&format!(
            "mr({{pk({TPUB}/<0;1>/*),and_v(v:multi_shrincs(2,[{FIRST}/87h/1h/0h/2]<2;3>/*,[{SECOND}/87h/1h/0h/2]<1;0>/*),pk({TPUB2}/<0;1>/*))}})"
        ))
        .unwrap();
        ShrincsSpkDerivator::new(descriptor, Network::Regtest).unwrap()
    }

    #[test]
    fn positions_resolve_to_the_step_of_each_key() {
        let derivator = crossed_derivator();
        let mut table =
            ShrincsKeyTable::from_store(&derivator, store(&MemoryBackend::default())).unwrap();
        for (position, first, second) in [(0, 2, 1), (1, 3, 0)] {
            assert_eq!(
                table.missing(position, 0).unwrap(),
                vec![origin(FIRST, first, 0), origin(SECOND, second, 0)]
            );
            assert_eq!(
                table
                    .issuances(fingerprint(SECOND), position, 0, 1)
                    .unwrap(),
                vec![issuance(SECOND, second, 0, 1)]
            );
            let refill = table.refill(position, 0, 2, 2).unwrap();
            assert_eq!(
                refill,
                vec![issuance(FIRST, first, 0, 1), issuance(SECOND, second, 0, 1)]
            );
            for issuance in refill {
                table.accept(&issuance, &issued(&issuance)).unwrap();
            }
            assert_eq!(
                table.address_keys(position, 1).unwrap(),
                vec![
                    (origin(FIRST, first, 1), key(FIRST, first, 1)),
                    (origin(SECOND, second, 1), key(SECOND, second, 1)),
                ]
            );
        }
        let keys = |first, second| -> BTreeMap<KeySource, ShrincsPublicKey> {
            [
                (origin(FIRST, first, 1), key(FIRST, first, 1)),
                (origin(SECOND, second, 1), key(SECOND, second, 1)),
            ]
            .into_iter()
            .collect()
        };
        assert_eq!(
            derivator.receive_at(1, &table).unwrap(),
            derivator.receive_at(1, &keys(2, 1)).unwrap()
        );
        assert_eq!(
            derivator.change_at(1, &table).unwrap(),
            derivator.change_at(1, &keys(3, 0)).unwrap()
        );

        table.prune(1, 1).unwrap();
        assert_eq!(
            table.missing(1, 1).unwrap(),
            vec![origin(FIRST, 3, 1), origin(SECOND, 0, 1)]
        );
        assert!(table.ready(0, 1).unwrap());
        assert!(table.ready(1, 0).unwrap());
        assert_eq!(
            table.missing(2, 0).unwrap_err().to_string(),
            "SHRINCS key table: multipath position not in the SHRINCS key"
        );
    }
}
