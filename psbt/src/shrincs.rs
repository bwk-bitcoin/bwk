//! The SHRINCS fields of the hashcover PSBT BIP.
//!
//! rust-bitcoin does not model these keytypes: they live in the `unknown` map of a
//! `bitcoin::psbt::Input` / `Output` under their real keytype numbers, so the same
//! functions serve `bitcoin::Psbt` (`psbt.inputs[i]`) and `PsbtV2`
//! (`psbt.inputs[i].psbt`).
//!
//! ```text
//! +------+----------------------+-----------------------------------------------+
//! | type | keydata              | value                                         |
//! +------+----------------------+-----------------------------------------------+
//! | 0x25 | SHRINCS key (48)     | n, leaf hash (32) * n, fingerprint (4), path  |
//! | 0x26 | SHRINCS key (48),    | signature [hash type (1)]                     |
//! |      | leaf hash (32)       |                                               |
//! | 0x0c | SHRINCS key (48), on | as 0x25                                       |
//! |      | an output            |                                               |
//! +------+----------------------+-----------------------------------------------+
//! ```
//!
//! `n` is a compact size uint and each path element a 32-bit little endian uint.
//! A signature has the length `OP_CHECKSHRINCS` accepts for its first byte, the
//! SHRINCS indicator, plus the hash type byte when that is not `SIGHASH_DEFAULT`.

use std::collections::BTreeMap;

use bitcoin::{
    bip32::KeySource,
    consensus::{deserialize_partial, Encodable},
    hashes::Hash,
    psbt::{raw, Input, Output},
    taproot::TapLeafHash,
    TapSighashType,
};

use crate::{get_key_source, remove_type, set_key_source};

pub const PSBT_IN_SHRINCS_DERIVATION: u8 = 0x25;
pub const PSBT_IN_SHRINCS_SIG: u8 = 0x26;
pub const PSBT_OUT_SHRINCS_DERIVATION: u8 = 0x0c;
pub const SHRINCS_PUBLIC_KEY_LEN: usize = 48;
const LEAF_HASH_LEN: usize = 32;
const SIG_KEY_LEN: usize = SHRINCS_PUBLIC_KEY_LEN + LEAF_HASH_LEN;
const STATELESS_INDICATOR: u8 = 0xff;
const STATELESS_SIGNATURE_LEN: usize = 5777;
// A stateful signature: the indicator (1), the randomizer (16) and the leaf index,
// then the FXMSS signature: the tree structure (2), the WOTS+C chains (512) and one
// node per level of the leaf.
const STATEFUL_FIXED_LEN: usize = 1 + 16 + 2 + 512;
const NODE_LEN: usize = 16;
const LEAF_INDEX_MAX_BITS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid SHRINCS field key")]
    InvalidKey,
    #[error("invalid SHRINCS field value")]
    InvalidValue,
    #[error("invalid SHRINCS signature")]
    InvalidSignature,
}

/// Where a SHRINCS key is used and where it derives from: the hashes of the
/// leaves holding it, then the master fingerprint and path of the deterministic
/// SHRINCS key BIP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShrincsDerivation {
    pub leaf_hashes: Vec<TapLeafHash>,
    pub key_source: KeySource,
}

/// A SHRINCS signature and the hash type it signs with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShrincsSignature {
    signature: Vec<u8>,
    sighash_type: TapSighashType,
}

// The length OP_CHECKSHRINCS requires of a signature whose indicator byte is
// `indicator`: 255 marks a stateless signature, any other value a stateful one
// whose leaf is at depth 255 - indicator.
fn signature_len(indicator: u8) -> usize {
    if indicator == STATELESS_INDICATOR {
        return STATELESS_SIGNATURE_LEN;
    }
    let depth = usize::from(u8::MAX - indicator);
    STATEFUL_FIXED_LEN + depth.min(LEAF_INDEX_MAX_BITS).div_ceil(8) + NODE_LEN * depth
}

impl ShrincsSignature {
    /// Refuses a signature whose length is not the one its indicator byte implies.
    pub fn new(signature: Vec<u8>, sighash_type: TapSighashType) -> Result<Self, Error> {
        match signature.first() {
            Some(indicator) if signature.len() == signature_len(*indicator) => Ok(Self {
                signature,
                sighash_type,
            }),
            _ => Err(Error::InvalidSignature),
        }
    }

    /// Reads a signature as `OP_CHECKSHRINCS` does: a byte past the length the
    /// indicator implies is the hash type, which must be valid and never
    /// `SIGHASH_DEFAULT`; any other length is refused.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        let indicator = *bytes.first().ok_or(Error::InvalidSignature)?;
        let len = signature_len(indicator);
        if bytes.len() == len {
            return Self::new(bytes.to_vec(), TapSighashType::Default);
        }
        if bytes.len() != len + 1 {
            return Err(Error::InvalidSignature);
        }
        let sighash_type =
            TapSighashType::from_consensus_u8(bytes[len]).map_err(|_| Error::InvalidSignature)?;
        if sighash_type == TapSighashType::Default {
            return Err(Error::InvalidSignature);
        }
        Self::new(bytes[..len].to_vec(), sighash_type)
    }

    /// The signature, then its hash type byte unless it is `SIGHASH_DEFAULT`.
    pub fn to_vec(&self) -> Vec<u8> {
        let mut bytes = self.signature.clone();
        if self.sighash_type != TapSighashType::Default {
            bytes.push(self.sighash_type as u8);
        }
        bytes
    }

    pub fn signature(&self) -> &[u8] {
        &self.signature
    }

    pub fn sighash_type(&self) -> TapSighashType {
        self.sighash_type
    }
}

fn key(type_value: u8, keydata: &[u8]) -> raw::Key {
    raw::Key {
        type_value,
        key: keydata.to_vec(),
    }
}

fn get_public_key(keydata: &[u8]) -> Result<[u8; SHRINCS_PUBLIC_KEY_LEN], Error> {
    keydata.try_into().map_err(|_| Error::InvalidKey)
}

fn derivation_value(derivation: &ShrincsDerivation) -> Vec<u8> {
    let mut value = Vec::new();
    derivation
        .leaf_hashes
        .consensus_encode(&mut value)
        .expect("writing to a Vec does not fail");
    set_key_source(&mut value, &derivation.key_source);
    value
}

// A SHRINCS key only exists inside a P2MR leaf, so a derivation naming no leaf is
// refused.
fn get_derivation(value: &[u8]) -> Result<ShrincsDerivation, Error> {
    let (leaf_hashes, consumed) =
        deserialize_partial::<Vec<TapLeafHash>>(value).map_err(|_| Error::InvalidValue)?;
    if leaf_hashes.is_empty() {
        return Err(Error::InvalidValue);
    }
    let key_source = get_key_source(&value[consumed..]).ok_or(Error::InvalidValue)?;
    Ok(ShrincsDerivation {
        leaf_hashes,
        key_source,
    })
}

// Helpers shared by the input and output maps, parameterized by keytype.

fn set_derivation(
    unknown: &mut BTreeMap<raw::Key, Vec<u8>>,
    type_value: u8,
    public_key: [u8; SHRINCS_PUBLIC_KEY_LEN],
    derivation: &ShrincsDerivation,
) {
    unknown.insert(key(type_value, &public_key), derivation_value(derivation));
}

fn derivation_for(
    unknown: &BTreeMap<raw::Key, Vec<u8>>,
    type_value: u8,
    public_key: [u8; SHRINCS_PUBLIC_KEY_LEN],
) -> Result<Option<ShrincsDerivation>, Error> {
    unknown
        .get(&key(type_value, &public_key))
        .map(|value| get_derivation(value))
        .transpose()
}

fn list_derivations(
    unknown: &BTreeMap<raw::Key, Vec<u8>>,
    type_value: u8,
) -> Result<BTreeMap<[u8; SHRINCS_PUBLIC_KEY_LEN], ShrincsDerivation>, Error> {
    unknown
        .iter()
        .filter(|(key, _)| key.type_value == type_value)
        .map(|(key, value)| Ok((get_public_key(&key.key)?, get_derivation(value)?)))
        .collect()
}

pub fn set_shrincs_input_derivation(
    input: &mut Input,
    public_key: [u8; SHRINCS_PUBLIC_KEY_LEN],
    derivation: &ShrincsDerivation,
) {
    set_derivation(
        &mut input.unknown,
        PSBT_IN_SHRINCS_DERIVATION,
        public_key,
        derivation,
    );
}

pub fn shrincs_input_derivation(
    input: &Input,
    public_key: [u8; SHRINCS_PUBLIC_KEY_LEN],
) -> Result<Option<ShrincsDerivation>, Error> {
    derivation_for(&input.unknown, PSBT_IN_SHRINCS_DERIVATION, public_key)
}

pub fn shrincs_input_derivations(
    input: &Input,
) -> Result<BTreeMap<[u8; SHRINCS_PUBLIC_KEY_LEN], ShrincsDerivation>, Error> {
    list_derivations(&input.unknown, PSBT_IN_SHRINCS_DERIVATION)
}

/// Drops every 0x25 entry, as a finalizer does; the count removed.
pub fn remove_shrincs_input_derivations(input: &mut Input) -> usize {
    remove_type(&mut input.unknown, PSBT_IN_SHRINCS_DERIVATION)
}

fn sig_key(public_key: [u8; SHRINCS_PUBLIC_KEY_LEN], leaf_hash: TapLeafHash) -> raw::Key {
    let mut keydata = Vec::with_capacity(SIG_KEY_LEN);
    keydata.extend_from_slice(&public_key);
    keydata.extend_from_slice(leaf_hash.as_byte_array());
    key(PSBT_IN_SHRINCS_SIG, &keydata)
}

fn get_sig_key(keydata: &[u8]) -> Result<([u8; SHRINCS_PUBLIC_KEY_LEN], TapLeafHash), Error> {
    if keydata.len() != SIG_KEY_LEN {
        return Err(Error::InvalidKey);
    }
    let (public_key, leaf_hash) = keydata.split_at(SHRINCS_PUBLIC_KEY_LEN);
    Ok((
        get_public_key(public_key)?,
        TapLeafHash::from_slice(leaf_hash).map_err(|_| Error::InvalidKey)?,
    ))
}

pub fn set_shrincs_input_sig(
    input: &mut Input,
    public_key: [u8; SHRINCS_PUBLIC_KEY_LEN],
    leaf_hash: TapLeafHash,
    signature: &ShrincsSignature,
) {
    input
        .unknown
        .insert(sig_key(public_key, leaf_hash), signature.to_vec());
}

pub fn shrincs_input_sig(
    input: &Input,
    public_key: [u8; SHRINCS_PUBLIC_KEY_LEN],
    leaf_hash: TapLeafHash,
) -> Result<Option<ShrincsSignature>, Error> {
    input
        .unknown
        .get(&sig_key(public_key, leaf_hash))
        .map(|value| ShrincsSignature::from_slice(value))
        .transpose()
}

/// Every 0x26 entry, by key and leaf hash.
pub fn shrincs_input_sigs(
    input: &Input,
) -> Result<BTreeMap<([u8; SHRINCS_PUBLIC_KEY_LEN], TapLeafHash), ShrincsSignature>, Error> {
    input
        .unknown
        .iter()
        .filter(|(key, _)| key.type_value == PSBT_IN_SHRINCS_SIG)
        .map(|(key, value)| Ok((get_sig_key(&key.key)?, ShrincsSignature::from_slice(value)?)))
        .collect()
}

/// Drops every 0x26 entry, as a finalizer does; the count removed.
pub fn remove_shrincs_input_sigs(input: &mut Input) -> usize {
    remove_type(&mut input.unknown, PSBT_IN_SHRINCS_SIG)
}

pub fn set_shrincs_output_derivation(
    output: &mut Output,
    public_key: [u8; SHRINCS_PUBLIC_KEY_LEN],
    derivation: &ShrincsDerivation,
) {
    set_derivation(
        &mut output.unknown,
        PSBT_OUT_SHRINCS_DERIVATION,
        public_key,
        derivation,
    );
}

pub fn shrincs_output_derivation(
    output: &Output,
    public_key: [u8; SHRINCS_PUBLIC_KEY_LEN],
) -> Result<Option<ShrincsDerivation>, Error> {
    derivation_for(&output.unknown, PSBT_OUT_SHRINCS_DERIVATION, public_key)
}

pub fn shrincs_output_derivations(
    output: &Output,
) -> Result<BTreeMap<[u8; SHRINCS_PUBLIC_KEY_LEN], ShrincsDerivation>, Error> {
    list_derivations(&output.unknown, PSBT_OUT_SHRINCS_DERIVATION)
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, str::FromStr};

    use bitcoin::{
        bip32::{DerivationPath, Fingerprint},
        hashes::Hash,
        psbt::{Input, Output},
        taproot::TapLeafHash,
        Psbt, TapSighashType,
    };

    use crate::{
        shrincs::{
            derivation_value, key, remove_shrincs_input_derivations, remove_shrincs_input_sigs,
            set_shrincs_input_derivation, set_shrincs_input_sig, set_shrincs_output_derivation,
            shrincs_input_derivation, shrincs_input_derivations, shrincs_input_sig,
            shrincs_input_sigs, shrincs_output_derivation, shrincs_output_derivations, sig_key,
            Error, ShrincsDerivation, ShrincsSignature, PSBT_IN_SHRINCS_DERIVATION,
            PSBT_IN_SHRINCS_SIG, PSBT_OUT_SHRINCS_DERIVATION, SHRINCS_PUBLIC_KEY_LEN,
        },
        test_utils::one_input_psbt,
        PsbtV2, TxModifiable,
    };

    fn public_key(b: u8) -> [u8; SHRINCS_PUBLIC_KEY_LEN] {
        [b; SHRINCS_PUBLIC_KEY_LEN]
    }

    fn leaf_hash(b: u8) -> TapLeafHash {
        TapLeafHash::from_byte_array([b; 32])
    }

    fn derivation(leaves: &[u8], index: u32) -> ShrincsDerivation {
        ShrincsDerivation {
            leaf_hashes: leaves.iter().map(|b| leaf_hash(*b)).collect(),
            key_source: (
                Fingerprint::from([0xde, 0xad, 0xbe, 0xef]),
                DerivationPath::from_str(&format!("m/87'/1'/0'/0/1/{index}")).unwrap(),
            ),
        }
    }

    #[test]
    fn derivation_value_layout() {
        let mut input = Input::default();
        set_shrincs_input_derivation(&mut input, public_key(1), &derivation(&[7, 8], 5));

        let mut expected = vec![2];
        expected.extend([7; 32]);
        expected.extend([8; 32]);
        expected.extend([0xde, 0xad, 0xbe, 0xef]);
        for element in [0x8000_0057u32, 0x8000_0001, 0x8000_0000, 0, 1, 5] {
            expected.extend(element.to_le_bytes());
        }
        assert_eq!(
            input
                .unknown
                .get(&key(PSBT_IN_SHRINCS_DERIVATION, &public_key(1))),
            Some(&expected)
        );
    }

    #[test]
    fn input_derivations_round_trip() {
        let first = derivation(&[7], 0);
        let second = derivation(&[7, 8, 9], 1);
        let mut input = Input::default();

        set_shrincs_input_derivation(&mut input, public_key(1), &first);
        set_shrincs_input_derivation(&mut input, public_key(2), &second);

        assert_eq!(
            shrincs_input_derivation(&input, public_key(2)),
            Ok(Some(second.clone()))
        );
        assert_eq!(shrincs_input_derivation(&input, public_key(3)), Ok(None));
        assert_eq!(
            shrincs_input_derivations(&input),
            Ok(BTreeMap::from([
                (public_key(1), first),
                (public_key(2), second)
            ]))
        );
        assert_eq!(remove_shrincs_input_derivations(&mut input), 2);
        assert_eq!(shrincs_input_derivations(&input), Ok(BTreeMap::new()));
        assert_eq!(remove_shrincs_input_derivations(&mut input), 0);
    }

    #[test]
    fn output_derivations_round_trip() {
        let derivation = derivation(&[7, 8], 3);
        let mut output = Output::default();

        set_shrincs_output_derivation(&mut output, public_key(1), &derivation);

        assert_eq!(
            shrincs_output_derivation(&output, public_key(1)),
            Ok(Some(derivation.clone()))
        );
        assert_eq!(
            shrincs_output_derivations(&output),
            Ok(BTreeMap::from([(public_key(1), derivation)]))
        );
    }

    #[test]
    fn getters_reject_invalid_keys() {
        let value = derivation_value(&derivation(&[7], 0));
        for keydata in [vec![1; SHRINCS_PUBLIC_KEY_LEN - 1], vec![1; 33]] {
            let mut psbt = one_input_psbt();
            psbt.inputs[0]
                .unknown
                .insert(key(PSBT_IN_SHRINCS_DERIVATION, &keydata), value.clone());
            psbt.outputs[0]
                .unknown
                .insert(key(PSBT_OUT_SHRINCS_DERIVATION, &keydata), value.clone());
            assert_eq!(
                shrincs_input_derivations(&psbt.inputs[0]),
                Err(Error::InvalidKey)
            );
            assert_eq!(
                shrincs_output_derivations(&psbt.outputs[0]),
                Err(Error::InvalidKey)
            );
        }
    }

    #[test]
    fn getters_reject_invalid_values() {
        let valid = derivation_value(&derivation(&[7], 0));
        for value in [
            Vec::new(),
            // no leaf hash
            derivation_value(&derivation(&[], 0)),
            // two leaf hashes announced, one present
            [&[2][..], &valid[1..]].concat(),
            // no fingerprint
            valid[..33].to_vec(),
            // a path element cut short
            valid[..valid.len() - 1].to_vec(),
        ] {
            let mut psbt = one_input_psbt();
            psbt.inputs[0].unknown.insert(
                key(PSBT_IN_SHRINCS_DERIVATION, &public_key(1)),
                value.clone(),
            );
            psbt.outputs[0]
                .unknown
                .insert(key(PSBT_OUT_SHRINCS_DERIVATION, &public_key(1)), value);
            assert_eq!(
                shrincs_input_derivation(&psbt.inputs[0], public_key(1)),
                Err(Error::InvalidValue)
            );
            assert_eq!(
                shrincs_input_derivations(&psbt.inputs[0]),
                Err(Error::InvalidValue)
            );
            assert_eq!(
                shrincs_output_derivation(&psbt.outputs[0], public_key(1)),
                Err(Error::InvalidValue)
            );
        }
    }

    #[test]
    fn derivations_survive_v0_and_v2_serialization() {
        let input_derivation = derivation(&[7, 8], 2);
        let output_derivation = derivation(&[9], 4);
        let mut psbt = one_input_psbt();
        set_shrincs_input_derivation(&mut psbt.inputs[0], public_key(1), &input_derivation);
        set_shrincs_output_derivation(&mut psbt.outputs[0], public_key(2), &output_derivation);

        let v0 = Psbt::deserialize(&psbt.serialize()).unwrap();
        assert_eq!(v0, psbt);
        let v2 = PsbtV2::deserialize(&PsbtV2::from_bitcoin_psbt(v0).unwrap().serialize().unwrap())
            .unwrap();
        assert_eq!(
            shrincs_input_derivations(&v2.inputs[0].psbt),
            Ok(BTreeMap::from([(public_key(1), input_derivation)]))
        );
        assert_eq!(
            shrincs_output_derivations(&v2.outputs[0].psbt),
            Ok(BTreeMap::from([(public_key(2), output_derivation)]))
        );
    }

    // A signature of `len` bytes after its indicator byte.
    fn raw_signature(indicator: u8, len: usize) -> Vec<u8> {
        let mut bytes = vec![indicator];
        bytes.resize(len, 0xab);
        bytes
    }

    fn signature(indicator: u8, len: usize, sighash_type: TapSighashType) -> ShrincsSignature {
        ShrincsSignature::new(raw_signature(indicator, len), sighash_type).unwrap()
    }

    // Lengths from the OP_CHECKSHRINCS draft formula, computed apart: 548 for the
    // shallowest stateful leaf, 4619 for the deepest, 5777 for a stateless one.
    #[test]
    fn signature_lengths_follow_the_indicator() {
        for (indicator, len) in [
            (254, 548),
            (253, 564),
            (247, 660),
            (246, 677),
            (191, 1563),
            (190, 1579),
            (0, 4619),
            (255, 5777),
        ] {
            let bytes = raw_signature(indicator, len);
            assert_eq!(
                ShrincsSignature::from_slice(&bytes),
                Ok(signature(indicator, len, TapSighashType::Default))
            );
            for wrong in [len - 1, len + 2] {
                assert_eq!(
                    ShrincsSignature::from_slice(&raw_signature(indicator, wrong)),
                    Err(Error::InvalidSignature)
                );
                assert_eq!(
                    ShrincsSignature::new(raw_signature(indicator, wrong), TapSighashType::All),
                    Err(Error::InvalidSignature)
                );
            }
        }
        assert_eq!(
            ShrincsSignature::from_slice(&[]),
            Err(Error::InvalidSignature)
        );
        assert_eq!(
            ShrincsSignature::new(Vec::new(), TapSighashType::Default),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn signature_hash_type_byte() {
        let default = signature(254, 548, TapSighashType::Default);
        assert_eq!(default.to_vec(), raw_signature(254, 548));
        assert_eq!(default.signature(), &raw_signature(254, 548)[..]);

        let single = signature(254, 548, TapSighashType::SinglePlusAnyoneCanPay);
        let mut bytes = raw_signature(254, 548);
        bytes.push(0x83);
        assert_eq!(single.to_vec(), bytes);
        assert_eq!(ShrincsSignature::from_slice(&bytes), Ok(single));

        for invalid in [0x00, 0x04, 0x80] {
            let mut bytes = raw_signature(255, 5777);
            bytes.push(invalid);
            assert_eq!(
                ShrincsSignature::from_slice(&bytes),
                Err(Error::InvalidSignature)
            );
        }
    }

    #[test]
    fn input_sigs_round_trip() {
        let stateful = signature(254, 548, TapSighashType::Default);
        let stateless = signature(255, 5777, TapSighashType::All);
        let mut input = Input::default();

        set_shrincs_input_sig(&mut input, public_key(1), leaf_hash(7), &stateful);
        set_shrincs_input_sig(&mut input, public_key(1), leaf_hash(8), &stateless);

        assert_eq!(
            input.unknown.get(&sig_key(public_key(1), leaf_hash(7))),
            Some(&raw_signature(254, 548))
        );
        assert_eq!(
            shrincs_input_sig(&input, public_key(1), leaf_hash(8)),
            Ok(Some(stateless.clone()))
        );
        assert_eq!(
            shrincs_input_sig(&input, public_key(2), leaf_hash(8)),
            Ok(None)
        );
        assert_eq!(
            shrincs_input_sigs(&input),
            Ok(BTreeMap::from([
                ((public_key(1), leaf_hash(7)), stateful),
                ((public_key(1), leaf_hash(8)), stateless),
            ]))
        );
        assert_eq!(remove_shrincs_input_sigs(&mut input), 2);
        assert_eq!(shrincs_input_sigs(&input), Ok(BTreeMap::new()));
        assert_eq!(remove_shrincs_input_sigs(&mut input), 0);
    }

    #[test]
    fn sig_getters_reject_invalid_entries() {
        let mut input = Input::default();
        input.unknown.insert(
            key(PSBT_IN_SHRINCS_SIG, &public_key(1)),
            raw_signature(254, 548),
        );
        assert_eq!(shrincs_input_sigs(&input), Err(Error::InvalidKey));

        let mut input = Input::default();
        input.unknown.insert(
            sig_key(public_key(1), leaf_hash(7)),
            raw_signature(254, 549),
        );
        assert_eq!(
            shrincs_input_sig(&input, public_key(1), leaf_hash(7)),
            Err(Error::InvalidSignature)
        );
        assert_eq!(shrincs_input_sigs(&input), Err(Error::InvalidSignature));
    }

    #[test]
    fn sigs_survive_v0_and_v2_serialization() {
        let sig = signature(255, 5777, TapSighashType::NonePlusAnyoneCanPay);
        let mut psbt = one_input_psbt();
        set_shrincs_input_sig(&mut psbt.inputs[0], public_key(1), leaf_hash(7), &sig);

        let v0 = Psbt::deserialize(&psbt.serialize()).unwrap();
        assert_eq!(v0, psbt);
        let v2 = PsbtV2::deserialize(&PsbtV2::from_bitcoin_psbt(v0).unwrap().serialize().unwrap())
            .unwrap();
        assert_eq!(
            shrincs_input_sigs(&v2.inputs[0].psbt),
            Ok(BTreeMap::from([((public_key(1), leaf_hash(7)), sig)]))
        );
    }

    #[test]
    fn a_sighash_single_sig_flags_the_v2_psbt() {
        for (sighash_type, flags) in [
            (TapSighashType::Default, TxModifiable::none()),
            (TapSighashType::All, TxModifiable::none()),
            (
                TapSighashType::Single,
                TxModifiable::try_from(TxModifiable::SIGHASH_SINGLE).unwrap(),
            ),
            (
                TapSighashType::SinglePlusAnyoneCanPay,
                TxModifiable::try_from(TxModifiable::SIGHASH_SINGLE).unwrap(),
            ),
        ] {
            let mut psbt = one_input_psbt();
            set_shrincs_input_sig(
                &mut psbt.inputs[0],
                public_key(1),
                leaf_hash(7),
                &signature(254, 548, sighash_type),
            );
            assert_eq!(
                PsbtV2::from_bitcoin_psbt(psbt).unwrap().tx_modifiable,
                Some(flags)
            );
        }
    }
}
