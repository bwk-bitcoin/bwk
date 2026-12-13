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
//! | 0x0c | SHRINCS key (48), on | as 0x25                                       |
//! |      | an output            |                                               |
//! +------+----------------------+-----------------------------------------------+
//! ```
//!
//! `n` is a compact size uint and each path element a 32-bit little endian uint.

use std::collections::BTreeMap;

use bitcoin::{
    bip32::KeySource,
    consensus::{deserialize_partial, Encodable},
    psbt::{raw, Input, Output},
    taproot::TapLeafHash,
};

use crate::{get_key_source, remove_type, set_key_source};

pub const PSBT_IN_SHRINCS_DERIVATION: u8 = 0x25;
pub const PSBT_OUT_SHRINCS_DERIVATION: u8 = 0x0c;
pub const SHRINCS_PUBLIC_KEY_LEN: usize = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid SHRINCS field key")]
    InvalidKey,
    #[error("invalid SHRINCS field value")]
    InvalidValue,
}

/// Where a SHRINCS key is used and where it derives from: the hashes of the
/// leaves holding it, then the master fingerprint and path of the deterministic
/// SHRINCS key BIP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShrincsDerivation {
    pub leaf_hashes: Vec<TapLeafHash>,
    pub key_source: KeySource,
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
        Psbt,
    };

    use crate::{
        shrincs::{
            derivation_value, key, remove_shrincs_input_derivations, set_shrincs_input_derivation,
            set_shrincs_output_derivation, shrincs_input_derivation, shrincs_input_derivations,
            shrincs_output_derivation, shrincs_output_derivations, Error, ShrincsDerivation,
            PSBT_IN_SHRINCS_DERIVATION, PSBT_OUT_SHRINCS_DERIVATION, SHRINCS_PUBLIC_KEY_LEN,
        },
        test_utils::one_input_psbt,
        PsbtV2,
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
}
