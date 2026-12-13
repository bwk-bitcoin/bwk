//! BIP-360 P2MR control blocks and the P2MR fields of the hashcover PSBT BIP.
//!
//! A P2MR tree hashes its leaves and branches as a BIP-341 tree does, so the
//! `bitcoin::taproot` hash types serve it unchanged. rust-bitcoin does not model
//! the fields: they live in the `unknown` map of a `bitcoin::psbt::Input` under
//! their real keytype numbers, so the same functions serve `bitcoin::Psbt`
//! (`psbt.inputs[i]`) and `PsbtV2` (`psbt.inputs[i].psbt`).
//!
//! ```text
//! +------+--------------------------+-------------------------------------------+
//! | type | keydata                  | value                                     |
//! +------+--------------------------+-------------------------------------------+
//! | 0x24 | control block (1 + 32m)  | script, leaf version (1)                  |
//! | 0x0b | none, on an output       | {depth (1), leaf version (1), script}*    |
//! +------+--------------------------+-------------------------------------------+
//! ```
//!
//! The 0x0b leaves are in depth first order, each script prefixed by its compact
//! size length, as in `PSBT_OUT_TAP_TREE`.
//!
//! A signature in a P2MR leaf signs the BIP-342 message, as BIP-360 requires; only
//! its key_version tells a BIP-340 signature from a SHRINCS one.

use std::borrow::Borrow;

use bitcoin::{
    consensus::{deserialize_partial, Encodable},
    hashes::{Hash, HashEngine},
    psbt::{raw, Input, Output},
    sighash::{Annex, Prevouts, SighashCache, SigningDataError, TaprootError},
    taproot::{
        LeafVersion, TapLeafHash, TapNodeHash, TapTree, TaprootBuilder, TaprootMerkleBranch,
        TAPROOT_CONTROL_NODE_SIZE,
    },
    ScriptBuf, TapSighash, TapSighashType, Transaction, TxOut,
};

use crate::remove_type;

pub const PSBT_IN_P2MR_LEAF_SCRIPT: u8 = 0x24;
pub const PSBT_OUT_P2MR_TREE: u8 = 0x0b;

// P2MR has no key path and so no output key parity: BIP-360 fixes this bit of the
// control byte to 1.
const CONTROL_BYTE_PARITY: u8 = 0x01;

// The BIP-342 signature message ends with key_version (1) then codesep_pos (4).
const KEY_VERSION_FROM_END: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid P2MR control block")]
    InvalidControlBlock,
    #[error("invalid P2MR field key")]
    InvalidKey,
    #[error("invalid P2MR field value")]
    InvalidValue,
}

/// The `1 + 32m` byte control block of a P2MR leaf: the control byte, then the
/// merkle path from the leaf to the root, at most 128 nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2mrControlBlock {
    pub leaf_version: LeafVersion,
    pub merkle_branch: TaprootMerkleBranch,
}

impl P2mrControlBlock {
    /// Refuses a control byte whose parity bit is 0 or whose leaf version is
    /// invalid, and a merkle path that is not a whole number of 32-byte nodes or
    /// is longer than 128 nodes.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (&control_byte, path) = bytes.split_first().ok_or(Error::InvalidControlBlock)?;
        if control_byte & CONTROL_BYTE_PARITY == 0 {
            return Err(Error::InvalidControlBlock);
        }
        let leaf_version = LeafVersion::from_consensus(control_byte & !CONTROL_BYTE_PARITY)
            .map_err(|_| Error::InvalidControlBlock)?;
        let merkle_branch =
            TaprootMerkleBranch::decode(path).map_err(|_| Error::InvalidControlBlock)?;
        Ok(Self {
            leaf_version,
            merkle_branch,
        })
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut bytes =
            Vec::with_capacity(1 + TAPROOT_CONTROL_NODE_SIZE * self.merkle_branch.len());
        bytes.push(self.leaf_version.to_consensus() | CONTROL_BYTE_PARITY);
        bytes.extend(self.merkle_branch.serialize());
        bytes
    }

    /// The root of the tree holding the leaf `leaf_hash` at this path: the witness
    /// program of the P2MR output.
    pub fn merkle_root(&self, leaf_hash: TapLeafHash) -> TapNodeHash {
        self.merkle_branch
            .iter()
            .fold(TapNodeHash::from(leaf_hash), |node, sibling| {
                TapNodeHash::from_node_hashes(node, *sibling)
            })
    }
}

/// A leaf of a P2MR input the signers are expected to sign for. Its leaf version
/// is the one of the control block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2mrLeafScript {
    pub control_block: P2mrControlBlock,
    pub script: ScriptBuf,
}

impl P2mrLeafScript {
    pub fn leaf_hash(&self) -> TapLeafHash {
        TapLeafHash::from_script(&self.script, self.control_block.leaf_version)
    }
}

fn leaf_script_key(control_block: &P2mrControlBlock) -> raw::Key {
    raw::Key {
        type_value: PSBT_IN_P2MR_LEAF_SCRIPT,
        key: control_block.serialize(),
    }
}

// The value repeats the leaf version of the control block: a value that does not
// is refused.
fn get_leaf_script(control_block: &P2mrControlBlock, value: &[u8]) -> Result<ScriptBuf, Error> {
    let (&leaf_version, script) = value.split_last().ok_or(Error::InvalidValue)?;
    if leaf_version != control_block.leaf_version.to_consensus() {
        return Err(Error::InvalidValue);
    }
    Ok(ScriptBuf::from_bytes(script.to_vec()))
}

pub fn set_p2mr_input_leaf_script(input: &mut Input, leaf: &P2mrLeafScript) {
    let mut value = leaf.script.to_bytes();
    value.push(leaf.control_block.leaf_version.to_consensus());
    input
        .unknown
        .insert(leaf_script_key(&leaf.control_block), value);
}

pub fn p2mr_input_leaf_script(
    input: &Input,
    control_block: &P2mrControlBlock,
) -> Result<Option<ScriptBuf>, Error> {
    input
        .unknown
        .get(&leaf_script_key(control_block))
        .map(|value| get_leaf_script(control_block, value))
        .transpose()
}

/// Every 0x24 entry in keydata order.
pub fn p2mr_input_leaf_scripts(input: &Input) -> Result<Vec<P2mrLeafScript>, Error> {
    input
        .unknown
        .iter()
        .filter(|(key, _)| key.type_value == PSBT_IN_P2MR_LEAF_SCRIPT)
        .map(|(key, value)| {
            let control_block =
                P2mrControlBlock::decode(&key.key).map_err(|_| Error::InvalidKey)?;
            let script = get_leaf_script(&control_block, value)?;
            Ok(P2mrLeafScript {
                control_block,
                script,
            })
        })
        .collect()
}

/// Drops every 0x24 entry, as a finalizer does; the count removed.
pub fn remove_p2mr_input_leaf_scripts(input: &mut Input) -> usize {
    remove_type(&mut input.unknown, PSBT_IN_P2MR_LEAF_SCRIPT)
}

fn tree_key() -> raw::Key {
    raw::Key {
        type_value: PSBT_OUT_P2MR_TREE,
        key: Vec::new(),
    }
}

// Refuses a tree that is incomplete, out of depth first order, deeper than 128 or
// empty, as `TapTree` does.
fn get_tree(mut value: &[u8]) -> Result<TapTree, Error> {
    let mut builder = TaprootBuilder::new();
    while let [depth, leaf_version, rest @ ..] = value {
        let (script, consumed) =
            deserialize_partial::<ScriptBuf>(rest).map_err(|_| Error::InvalidValue)?;
        let leaf_version =
            LeafVersion::from_consensus(*leaf_version).map_err(|_| Error::InvalidValue)?;
        builder = builder
            .add_leaf_with_ver(*depth, script, leaf_version)
            .map_err(|_| Error::InvalidValue)?;
        value = &rest[consumed..];
    }
    if !value.is_empty() {
        return Err(Error::InvalidValue);
    }
    TapTree::try_from(builder).map_err(|_| Error::InvalidValue)
}

/// The tree of a P2MR output, whose `root_hash` is the output's witness program.
pub fn set_p2mr_output_tree(output: &mut Output, tree: &TapTree) {
    let mut value = Vec::new();
    for leaf in tree.script_leaves() {
        // A merkle branch holds at most 128 nodes.
        value.push(leaf.merkle_branch().len() as u8);
        value.push(leaf.version().to_consensus());
        leaf.script()
            .consensus_encode(&mut value)
            .expect("writing to a Vec does not fail");
    }
    output.unknown.insert(tree_key(), value);
}

pub fn p2mr_output_tree(output: &Output) -> Result<Option<TapTree>, Error> {
    output
        .unknown
        .get(&tree_key())
        .map(|value| get_tree(value))
        .transpose()
}

/// The BIP-342 key_version of the key a P2MR leaf signature is checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyVersion {
    /// A BIP-340 key, checked by `OP_CHECKSIG*`.
    Bip340,
    /// A SHRINCS key, checked by `OP_CHECKSHRINCS*`.
    Shrincs,
}

impl KeyVersion {
    pub fn to_consensus(self) -> u8 {
        match self {
            KeyVersion::Bip340 => 0x00,
            KeyVersion::Shrincs => 0x03,
        }
    }
}

/// The message a signature in a P2MR leaf signs: the BIP-342 message, with
/// `key_version` in place of BIP-342's 0x00. rust-bitcoin writes the BIP-342
/// preimage, whose key_version byte is then set before the `TapSighash` tagged
/// hash.
pub fn p2mr_sighash<R: Borrow<Transaction>, T: Borrow<TxOut>>(
    cache: &mut SighashCache<R>,
    input_index: usize,
    prevouts: &Prevouts<T>,
    annex: Option<Annex>,
    leaf_hash_code_separator: (TapLeafHash, u32),
    sighash_type: TapSighashType,
    key_version: KeyVersion,
) -> Result<TapSighash, SigningDataError<TaprootError>> {
    let mut preimage = Vec::new();
    cache.taproot_encode_signing_data_to(
        &mut preimage,
        input_index,
        prevouts,
        annex,
        Some(leaf_hash_code_separator),
        sighash_type,
    )?;
    let key_version_index = preimage.len() - KEY_VERSION_FROM_END;
    preimage[key_version_index] = key_version.to_consensus();
    let mut engine = TapSighash::engine();
    engine.input(&preimage);
    Ok(TapSighash::from_engine(engine))
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        absolute,
        hashes::Hash,
        psbt::{raw, Output},
        sighash::{Annex, Prevouts, SighashCache},
        taproot::{LeafVersion, TapLeafHash, TapNodeHash, TapTree, TaprootBuilder},
        transaction, Amount, OutPoint, Psbt, ScriptBuf, Sequence, TapSighashType, Transaction,
        TxIn, TxOut, Txid, Witness,
    };

    use crate::{
        maps_from_v0,
        p2mr::{
            p2mr_input_leaf_script, p2mr_input_leaf_scripts, p2mr_output_tree, p2mr_sighash,
            remove_p2mr_input_leaf_scripts, set_p2mr_input_leaf_script, set_p2mr_output_tree,
            tree_key, Error, KeyVersion, P2mrControlBlock, P2mrLeafScript,
            PSBT_IN_P2MR_LEAF_SCRIPT,
        },
        test_utils::one_input_psbt,
        PsbtV2,
    };

    const PSBT_OUT_TAP_TREE: u8 = 0x06;

    fn leaf_script(byte: u8) -> ScriptBuf {
        ScriptBuf::from_bytes(vec![0x51, byte])
    }

    fn tree(depths: &[u8]) -> TapTree {
        let mut builder = TaprootBuilder::new();
        for (i, depth) in depths.iter().enumerate() {
            builder = builder.add_leaf(*depth, leaf_script(i as u8)).unwrap();
        }
        TapTree::try_from(builder).unwrap()
    }

    fn control_block(nodes: &[u8]) -> P2mrControlBlock {
        P2mrControlBlock {
            leaf_version: LeafVersion::TapScript,
            merkle_branch: nodes
                .iter()
                .map(|b| TapNodeHash::from_byte_array([*b; 32]))
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
        }
    }

    #[test]
    fn control_block_round_trip() {
        for nodes in [&[][..], &[1], &[1, 2, 3], &[7; 128]] {
            let control_block = control_block(nodes);
            let bytes = control_block.serialize();
            assert_eq!(bytes.len(), 1 + 32 * nodes.len());
            assert_eq!(bytes[0], 0xc1);
            assert_eq!(P2mrControlBlock::decode(&bytes), Ok(control_block));
        }
    }

    #[test]
    fn control_block_keeps_a_future_leaf_version() {
        let control_block = P2mrControlBlock {
            leaf_version: LeafVersion::from_consensus(0xc2).unwrap(),
            ..control_block(&[1])
        };
        let bytes = control_block.serialize();
        assert_eq!(bytes[0], 0xc3);
        assert_eq!(P2mrControlBlock::decode(&bytes), Ok(control_block));
    }

    #[test]
    fn decode_rejects_invalid_control_blocks() {
        let valid = control_block(&[1, 2]).serialize();
        let mut parity_zero = valid.clone();
        parity_zero[0] = 0xc0;
        let mut annex_tag = valid.clone();
        annex_tag[0] = 0x51;
        let too_deep = control_block(&[7; 128])
            .serialize()
            .into_iter()
            .chain([7; 32])
            .collect::<Vec<_>>();
        for bytes in [
            Vec::new(),
            parity_zero,
            annex_tag,
            valid[..valid.len() - 1].to_vec(),
            too_deep,
        ] {
            assert_eq!(
                P2mrControlBlock::decode(&bytes),
                Err(Error::InvalidControlBlock)
            );
        }
    }

    #[test]
    fn merkle_root_is_the_tree_root() {
        for depths in [&[0][..], &[1, 1], &[1, 2, 2], &[2, 2, 2, 3, 3]] {
            let tree = tree(depths);
            for leaf in tree.script_leaves() {
                let control_block = P2mrControlBlock {
                    leaf_version: leaf.version(),
                    merkle_branch: leaf.merkle_branch().clone(),
                };
                let leaf_hash = TapLeafHash::from_script(leaf.script(), leaf.version());
                assert_eq!(control_block.merkle_root(leaf_hash), tree.root_hash());
            }
        }
    }

    fn leaf(nodes: &[u8], byte: u8) -> P2mrLeafScript {
        P2mrLeafScript {
            control_block: control_block(nodes),
            script: leaf_script(byte),
        }
    }

    fn raw_key(keydata: Vec<u8>) -> raw::Key {
        raw::Key {
            type_value: PSBT_IN_P2MR_LEAF_SCRIPT,
            key: keydata,
        }
    }

    #[test]
    fn leaf_script_round_trip() {
        let shallow = leaf(&[], 1);
        let deep = leaf(&[1, 2], 2);
        let mut psbt = one_input_psbt();

        set_p2mr_input_leaf_script(&mut psbt.inputs[0], &shallow);
        set_p2mr_input_leaf_script(&mut psbt.inputs[0], &deep);

        assert_eq!(
            psbt.inputs[0].unknown.get(&raw_key(vec![0xc1])),
            Some(&vec![0x51, 1, 0xc0])
        );
        assert_eq!(
            p2mr_input_leaf_script(&psbt.inputs[0], &deep.control_block),
            Ok(Some(deep.script.clone()))
        );
        assert_eq!(
            p2mr_input_leaf_script(&psbt.inputs[0], &control_block(&[3])),
            Ok(None)
        );
        assert_eq!(
            p2mr_input_leaf_scripts(&psbt.inputs[0]),
            Ok(vec![shallow.clone(), deep.clone()])
        );
        assert_eq!(remove_p2mr_input_leaf_scripts(&mut psbt.inputs[0]), 2);
        assert_eq!(p2mr_input_leaf_scripts(&psbt.inputs[0]), Ok(Vec::new()));
        assert_eq!(remove_p2mr_input_leaf_scripts(&mut psbt.inputs[0]), 0);
    }

    #[test]
    fn leaf_hash_is_the_bip341_leaf_hash() {
        let leaf = leaf(&[1], 4);
        assert_eq!(
            leaf.leaf_hash(),
            TapLeafHash::from_script(&leaf_script(4), LeafVersion::TapScript)
        );
    }

    #[test]
    fn leaf_script_getters_reject_invalid_entries() {
        let control_block = control_block(&[1]);
        let mut parity_zero = control_block.serialize();
        parity_zero[0] = 0xc0;
        let mut psbt = one_input_psbt();
        psbt.inputs[0]
            .unknown
            .insert(raw_key(parity_zero), vec![0x51, 0xc0]);
        assert_eq!(
            p2mr_input_leaf_scripts(&psbt.inputs[0]),
            Err(Error::InvalidKey)
        );

        for value in [Vec::new(), vec![0x51, 0xc2]] {
            let mut psbt = one_input_psbt();
            psbt.inputs[0]
                .unknown
                .insert(raw_key(control_block.serialize()), value);
            assert_eq!(
                p2mr_input_leaf_script(&psbt.inputs[0], &control_block),
                Err(Error::InvalidValue)
            );
            assert_eq!(
                p2mr_input_leaf_scripts(&psbt.inputs[0]),
                Err(Error::InvalidValue)
            );
        }
    }

    #[test]
    fn leaf_script_survives_v0_and_v2_serialization() {
        let leaf = leaf(&[1, 2, 3], 5);
        let mut psbt = one_input_psbt();
        set_p2mr_input_leaf_script(&mut psbt.inputs[0], &leaf);

        let v0 = Psbt::deserialize(&psbt.serialize()).unwrap();
        assert_eq!(v0, psbt);
        assert_eq!(
            p2mr_input_leaf_scripts(&v0.inputs[0]),
            Ok(vec![leaf.clone()])
        );
        let v2 = PsbtV2::deserialize(&PsbtV2::from_bitcoin_psbt(v0).unwrap().serialize().unwrap())
            .unwrap();
        assert_eq!(p2mr_input_leaf_scripts(&v2.inputs[0].psbt), Ok(vec![leaf]));
    }

    #[test]
    fn output_tree_round_trip() {
        for depths in [&[0][..], &[1, 1], &[1, 2, 2], &[2, 2, 2, 3, 3]] {
            let tree = tree(depths);
            let mut output = Output::default();
            set_p2mr_output_tree(&mut output, &tree);
            assert_eq!(p2mr_output_tree(&output), Ok(Some(tree)));
        }
        assert_eq!(p2mr_output_tree(&Output::default()), Ok(None));
    }

    #[test]
    fn output_tree_value_is_the_tap_tree_encoding() {
        let tree = tree(&[1, 2, 2]);
        let mut psbt = one_input_psbt();
        psbt.outputs[0].tap_tree = Some(tree.clone());
        let maps = maps_from_v0(&psbt).unwrap();
        let tap_tree_value = maps[2]
            .iter()
            .find(|pair| pair.key.type_value == PSBT_OUT_TAP_TREE)
            .map(|pair| pair.value.clone())
            .unwrap();

        let mut output = Output::default();
        set_p2mr_output_tree(&mut output, &tree);

        assert_eq!(output.unknown.get(&tree_key()), Some(&tap_tree_value));
        assert_eq!(
            tap_tree_value,
            vec![1, 0xc0, 2, 0x51, 0, 2, 0xc0, 2, 0x51, 2, 2, 0xc0, 2, 0x51, 1]
        );
    }

    #[test]
    fn output_tree_getter_rejects_invalid_trees() {
        for value in [
            // empty
            vec![],
            // incomplete: one leaf at depth 1
            vec![1, 0xc0, 2, 0x51, 0],
            // not in depth first order
            vec![2, 0xc0, 1, 0x51, 1, 0xc0, 1, 0x52, 2, 0xc0, 1, 0x53],
            // invalid leaf version
            vec![0, 0xc1, 1, 0x51],
            // truncated script
            vec![0, 0xc0, 2, 0x51],
            // trailing byte
            vec![0, 0xc0, 1, 0x51, 0],
            // deeper than 128
            vec![129, 0xc0, 1, 0x51],
        ] {
            let mut output = Output::default();
            output.unknown.insert(tree_key(), value);
            assert_eq!(p2mr_output_tree(&output), Err(Error::InvalidValue));
        }
    }

    #[test]
    fn output_tree_survives_v0_and_v2_serialization() {
        let tree = tree(&[1, 2, 2]);
        let mut psbt = one_input_psbt();
        set_p2mr_output_tree(&mut psbt.outputs[0], &tree);

        let v0 = Psbt::deserialize(&psbt.serialize()).unwrap();
        assert_eq!(v0, psbt);
        assert_eq!(p2mr_output_tree(&v0.outputs[0]), Ok(Some(tree.clone())));
        let v2 = PsbtV2::deserialize(&PsbtV2::from_bitcoin_psbt(v0).unwrap().serialize().unwrap())
            .unwrap();
        assert_eq!(p2mr_output_tree(&v2.outputs[0].psbt), Ok(Some(tree)));
    }

    fn p2mr_spk() -> ScriptBuf {
        let mut spk = vec![0x52, 0x20];
        spk.extend([9; 32]);
        ScriptBuf::from_bytes(spk)
    }

    fn txin(txid: u8, vout: u32, sequence: u32) -> TxIn {
        TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([txid; 32]),
                vout,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence(sequence),
            witness: Witness::new(),
        }
    }

    fn txout(sats: u64, script_pubkey: ScriptBuf) -> TxOut {
        TxOut {
            value: Amount::from_sat(sats),
            script_pubkey,
        }
    }

    fn sighash_tx() -> Transaction {
        let mut p2wpkh = vec![0x00, 0x14];
        p2wpkh.extend([7; 20]);
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![txin(1, 0, 0xfffffffd), txin(2, 1, 0xffffffff)],
            output: vec![
                txout(150_000, ScriptBuf::from_bytes(p2wpkh)),
                txout(140_000, p2mr_spk()),
            ],
        }
    }

    fn sighash_prevouts() -> [TxOut; 2] {
        [txout(100_000, p2mr_spk()), txout(200_000, p2mr_spk())]
    }

    fn sighash(
        input_index: usize,
        annex: Option<Annex>,
        sighash_type: TapSighashType,
        key_version: KeyVersion,
    ) -> [u8; 32] {
        let tx = sighash_tx();
        let prevouts = sighash_prevouts();
        let leaf_hash = TapLeafHash::from_script(&leaf_script_op_true(), LeafVersion::TapScript);
        p2mr_sighash(
            &mut SighashCache::new(&tx),
            input_index,
            &Prevouts::All(&prevouts),
            annex,
            (leaf_hash, 0xffffffff),
            sighash_type,
            key_version,
        )
        .unwrap()
        .to_byte_array()
    }

    fn leaf_script_op_true() -> ScriptBuf {
        ScriptBuf::from_bytes(vec![0x51])
    }

    fn hex32(hex: &str) -> [u8; 32] {
        hex::decode(hex).unwrap().try_into().unwrap()
    }

    // Expected values from test_vectors/p2mr_sighash.py, an implementation of the
    // signature message apart from rust-bitcoin (hashlib only).
    #[test]
    fn sighash_matches_the_reference_vectors() {
        assert_eq!(
            sighash(1, None, TapSighashType::Default, KeyVersion::Bip340),
            hex32("49fee82ba73dffd151d0daa3db20baafe49165c32fbb89daf01c935d18eb3a70")
        );
        assert_eq!(
            sighash(1, None, TapSighashType::Default, KeyVersion::Shrincs),
            hex32("3e73a3be1ca5fd5d998a806c61f2bdffffd8da449de8237940d29129016ca6da")
        );
        assert_eq!(
            sighash(
                0,
                None,
                TapSighashType::AllPlusAnyoneCanPay,
                KeyVersion::Shrincs
            ),
            hex32("153e8456af871e1d68aa5336680960fb1a4965773e92b6a40cc422051a797cdd")
        );
        assert_eq!(
            sighash(
                1,
                Some(Annex::new(&[0x50, 0x01]).unwrap()),
                TapSighashType::Single,
                KeyVersion::Shrincs
            ),
            hex32("1b58d9ef5bbf2ec842216794b259ce336f2a278e61107bd1acd98ade0f65b371")
        );
    }

    #[test]
    fn bip340_sighash_is_the_bip342_sighash() {
        let tx = sighash_tx();
        let prevouts = sighash_prevouts();
        let leaf_hash = TapLeafHash::from_script(&leaf_script_op_true(), LeafVersion::TapScript);
        for sighash_type in [
            TapSighashType::Default,
            TapSighashType::All,
            TapSighashType::None,
            TapSighashType::Single,
            TapSighashType::AllPlusAnyoneCanPay,
            TapSighashType::NonePlusAnyoneCanPay,
            TapSighashType::SinglePlusAnyoneCanPay,
        ] {
            let expected = SighashCache::new(&tx)
                .taproot_script_spend_signature_hash(
                    1,
                    &Prevouts::All(&prevouts),
                    leaf_hash,
                    sighash_type,
                )
                .unwrap()
                .to_byte_array();
            assert_eq!(sighash(1, None, sighash_type, KeyVersion::Bip340), expected);
            assert_ne!(
                sighash(1, None, sighash_type, KeyVersion::Shrincs),
                expected
            );
        }
    }
}
