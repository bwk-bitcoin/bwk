//! BIP-360 P2MR control blocks and the P2MR fields of the hashcover PSBT BIP.
//!
//! A P2MR tree hashes its leaves and branches as a BIP-341 tree does, so the
//! `bitcoin::taproot` hash types serve it unchanged. rust-bitcoin does not model
//! the fields: they live in the `unknown` map of a `bitcoin::psbt::Input` under
//! their real keytype numbers, so the same functions serve `bitcoin::Psbt`
//! (`psbt.inputs[i]`) and `PsbtV2` (`psbt.inputs[i].psbt`).
//!
//! ```text
//! +------+--------------------------+-------------------------------+
//! | type | keydata                  | value                         |
//! +------+--------------------------+-------------------------------+
//! | 0x24 | control block (1 + 32m)  | script, leaf version (1)      |
//! +------+--------------------------+-------------------------------+
//! ```

use bitcoin::{
    psbt::{raw, Input},
    taproot::{
        LeafVersion, TapLeafHash, TapNodeHash, TaprootMerkleBranch, TAPROOT_CONTROL_NODE_SIZE,
    },
    ScriptBuf,
};

use crate::remove_type;

pub const PSBT_IN_P2MR_LEAF_SCRIPT: u8 = 0x24;

// P2MR has no key path and so no output key parity: BIP-360 fixes this bit of the
// control byte to 1.
const CONTROL_BYTE_PARITY: u8 = 0x01;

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

#[cfg(test)]
mod tests {
    use bitcoin::{
        hashes::Hash,
        psbt::raw,
        taproot::{LeafVersion, TapLeafHash, TapNodeHash, TapTree, TaprootBuilder},
        Psbt, ScriptBuf,
    };

    use crate::{
        p2mr::{
            p2mr_input_leaf_script, p2mr_input_leaf_scripts, remove_p2mr_input_leaf_scripts,
            set_p2mr_input_leaf_script, Error, P2mrControlBlock, P2mrLeafScript,
            PSBT_IN_P2MR_LEAF_SCRIPT,
        },
        test_utils::one_input_psbt,
        PsbtV2,
    };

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
}
