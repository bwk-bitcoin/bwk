//! P2MR inputs: the leaves a signer may sign and the SHRINCS keys the PSBT names.
//!
//! A signer signs for a leaf only when its 0x24 control block leads from the leaf to
//! the witness program of the spent output, so a coordinator cannot get a signature for
//! a leaf the output does not commit to.

use std::collections::BTreeMap;

use bwk_psbt::{
    p2mr::{p2mr_input_leaf_scripts, P2mrLeafScript},
    shrincs::shrincs_input_derivations,
};
use miniscript::{
    bitcoin::{
        bip32::KeySource,
        hashes::Hash,
        psbt::Input,
        taproot::{TapLeafHash, TapNodeHash},
        Script, WitnessVersion,
    },
    ShrincsPublicKey,
};

use crate::error::Error;

/// The witness program of a P2MR output, the root of its tree.
pub fn p2mr_program(spk: &Script) -> Option<TapNodeHash> {
    if spk.witness_version() != Some(WitnessVersion::V2) {
        return None;
    }
    let [_, 0x20, program @ ..] = spk.as_bytes() else {
        return None;
    };
    Some(TapNodeHash::from_byte_array(program.try_into().ok()?))
}

/// The 0x24 leaves of `input`, by leaf hash, each checked against `root`: a leaf whose
/// control block leads to another root is [`Error::P2mrLeaf`].
pub fn requested_leaves(
    input: &Input,
    root: TapNodeHash,
) -> Result<BTreeMap<TapLeafHash, P2mrLeafScript>, Error> {
    let leaves = p2mr_input_leaf_scripts(input).map_err(|_| Error::P2mrField)?;
    let mut requested = BTreeMap::new();
    for leaf in leaves {
        let leaf_hash = leaf.leaf_hash();
        if leaf.control_block.merkle_root(leaf_hash) != root {
            return Err(Error::P2mrLeaf);
        }
        requested.insert(leaf_hash, leaf);
    }
    Ok(requested)
}

/// The SHRINCS keys the 0x25 of `input` name, by origin: what derives the input's
/// descriptor, whose SHRINCS keys have no public derivation.
pub fn input_shrincs_keys(input: &Input) -> Result<BTreeMap<KeySource, ShrincsPublicKey>, Error> {
    Ok(shrincs_input_derivations(input)
        .map_err(|_| Error::P2mrField)?
        .into_iter()
        .map(|(key, derivation)| {
            (
                derivation.key_source,
                ShrincsPublicKey::from_byte_array(key),
            )
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use bwk_psbt::{
        p2mr::{set_p2mr_input_leaf_script, P2mrControlBlock, P2mrLeafScript},
        shrincs::{set_shrincs_input_derivation, ShrincsDerivation},
    };
    use miniscript::{
        bitcoin::{
            bip32::{DerivationPath, Fingerprint},
            hashes::Hash,
            psbt::Input,
            taproot::{LeafVersion, TapLeafHash, TapNodeHash, TaprootMerkleBranch},
            ScriptBuf,
        },
        ShrincsPublicKey,
    };

    use crate::{
        error::Error,
        p2mr::{input_shrincs_keys, p2mr_program, requested_leaves},
    };

    fn script(byte: u8) -> ScriptBuf {
        ScriptBuf::from_bytes(vec![0x51, byte])
    }

    fn node(byte: u8) -> TapNodeHash {
        TapNodeHash::from(TapLeafHash::from_script(
            &script(byte),
            LeafVersion::TapScript,
        ))
    }

    /// The leaf of `script(byte)` beside the leaf of `script(sibling)`.
    fn leaf(byte: u8, sibling: u8) -> P2mrLeafScript {
        P2mrLeafScript {
            control_block: P2mrControlBlock {
                leaf_version: LeafVersion::TapScript,
                merkle_branch: TaprootMerkleBranch::try_from(vec![node(sibling)]).unwrap(),
            },
            script: script(byte),
        }
    }

    #[test]
    fn program_is_read_from_a_p2mr_script_only() {
        let mut p2mr = vec![0x52, 0x20];
        p2mr.extend([9; 32]);
        assert_eq!(
            p2mr_program(&ScriptBuf::from_bytes(p2mr.clone())),
            Some(TapNodeHash::from_byte_array([9; 32]))
        );
        let mut p2tr = p2mr.clone();
        p2tr[0] = 0x51;
        assert_eq!(p2mr_program(&ScriptBuf::from_bytes(p2tr)), None);
        let mut short = vec![0x52, 0x14];
        short.extend([9; 20]);
        assert_eq!(p2mr_program(&ScriptBuf::from_bytes(short)), None);
    }

    #[test]
    fn leaves_must_lead_to_the_root() {
        let (left, right) = (leaf(1, 2), leaf(2, 1));
        let root = TapNodeHash::from_node_hashes(node(1), node(2));
        let mut input = Input::default();
        set_p2mr_input_leaf_script(&mut input, &left);
        set_p2mr_input_leaf_script(&mut input, &right);

        let requested = requested_leaves(&input, root).unwrap();
        assert_eq!(requested.len(), 2);
        assert_eq!(requested[&left.leaf_hash()], left);
        assert_eq!(requested[&right.leaf_hash()], right);
        assert_eq!(
            requested_leaves(&input, TapNodeHash::from_byte_array([9; 32])),
            Err(Error::P2mrLeaf)
        );
        assert!(requested_leaves(&Input::default(), root)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn shrincs_keys_are_read_by_origin() {
        let mut input = Input::default();
        let origin = (
            Fingerprint::from([1, 2, 3, 4]),
            "m/87'/1'/0'/2/0/5".parse::<DerivationPath>().unwrap(),
        );
        set_shrincs_input_derivation(
            &mut input,
            [7; 48],
            &ShrincsDerivation {
                leaf_hashes: vec![TapLeafHash::from_byte_array([8; 32])],
                key_source: origin.clone(),
            },
        );
        let keys = input_shrincs_keys(&input).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[&origin], ShrincsPublicKey::from_byte_array([7; 48]));
    }
}
