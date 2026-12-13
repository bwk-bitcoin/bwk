//! BIP-360 P2MR control blocks.
//!
//! A P2MR tree hashes its leaves and branches as a BIP-341 tree does, so the
//! `bitcoin::taproot` hash types serve it unchanged.

use bitcoin::taproot::{
    LeafVersion, TapLeafHash, TapNodeHash, TaprootMerkleBranch, TAPROOT_CONTROL_NODE_SIZE,
};

// P2MR has no key path and so no output key parity: BIP-360 fixes this bit of the
// control byte to 1.
const CONTROL_BYTE_PARITY: u8 = 0x01;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid P2MR control block")]
    InvalidControlBlock,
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

#[cfg(test)]
mod tests {
    use bitcoin::{
        hashes::Hash,
        taproot::{LeafVersion, TapLeafHash, TapNodeHash, TapTree, TaprootBuilder},
        ScriptBuf,
    };

    use crate::p2mr::{Error, P2mrControlBlock};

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
}
