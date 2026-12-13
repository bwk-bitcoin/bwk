//! P2MR inputs: the leaves a signer may sign, the SHRINCS keys the PSBT names, and the
//! finalizer.
//!
//! A signer signs for a leaf only when its 0x24 control block leads from the leaf to
//! the witness program of the spent output, so a coordinator cannot get a signature for
//! a leaf the output does not commit to.

use std::collections::BTreeMap;

use bwk_keys::shrincs::{ShrincsBackend, ShrincsPublicKey as BackendPublicKey};
use bwk_psbt::{
    p2mr::{p2mr_input_leaf_scripts, p2mr_sighash, KeyVersion, P2mrLeafScript},
    shrincs::{shrincs_input_derivations, shrincs_input_sigs, ShrincsSignature},
};
use miniscript::{
    bitcoin::{
        absolute,
        bip32::KeySource,
        hashes::Hash,
        psbt::Input,
        relative,
        secp256k1::{Message, Secp256k1, XOnlyPublicKey},
        sighash::{Prevouts, SighashCache},
        taproot::{self, TapLeafHash, TapNodeHash},
        Psbt, Script, Witness, WitnessVersion,
    },
    psbt::PsbtInputSatisfier,
    Miniscript, P2mr, Satisfier, ShrincsPublicKey,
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

/// Finalizes every P2MR input not finalized yet, see [`finalize_p2mr_input`]; the first
/// failure, with its input index.
pub fn finalize_p2mr_inputs<B: ShrincsBackend>(
    psbt: &mut Psbt,
    backend: &B,
) -> Result<(), (usize, Error)> {
    for index in 0..psbt.inputs.len() {
        let input = &psbt.inputs[index];
        let p2mr = input
            .witness_utxo
            .as_ref()
            .is_some_and(|spent| p2mr_program(&spent.script_pubkey).is_some());
        if p2mr && input.final_script_witness.is_none() {
            finalize_p2mr_input(psbt, index, backend).map_err(|e| (index, e))?;
        }
    }
    Ok(())
}

/// Verifies every BIP-340 (0x14) and SHRINCS (0x26) signature of the 0x24 leaves of P2MR
/// input `index`, then sets as its final witness the smallest satisfaction of one of
/// those leaves, followed by the leaf script and its control block. Every other field
/// of the input but the spent output is dropped, as BIP-174 finalizers do. The MuSig2
/// partial signatures must be aggregated first.
pub fn finalize_p2mr_input<B: ShrincsBackend>(
    psbt: &mut Psbt,
    index: usize,
    backend: &B,
) -> Result<(), Error> {
    let input = psbt.inputs.get(index).ok_or(Error::InputIndex)?;
    let spent = input
        .witness_utxo
        .as_ref()
        .ok_or(Error::MissingWitnessUtxo)?;
    let root = p2mr_program(&spent.script_pubkey).ok_or(Error::P2mrField)?;
    let leaves = requested_leaves(input, root)?;
    let shrincs_sigs = shrincs_input_sigs(input).map_err(|_| Error::P2mrField)?;
    verify_signatures(psbt, index, &leaves, &shrincs_sigs, backend)?;
    let satisfier = P2mrSatisfier {
        psbt: PsbtInputSatisfier::new(psbt, index),
        shrincs_sigs,
    };
    let witness = leaves
        .values()
        .filter_map(|leaf| leaf_witness(leaf, &satisfier))
        .min_by_key(Witness::size)
        .ok_or(Error::P2mrSatisfaction)?;
    let input = &mut psbt.inputs[index];
    *input = Input {
        witness_utxo: input.witness_utxo.take(),
        non_witness_utxo: input.non_witness_utxo.take(),
        final_script_witness: Some(witness),
        ..Default::default()
    };
    Ok(())
}

/// The satisfaction of `leaf`, its script and its control block; None when the leaf is
/// not miniscript or `satisfier` cannot satisfy it.
fn leaf_witness(leaf: &P2mrLeafScript, satisfier: &P2mrSatisfier) -> Option<Witness> {
    let ms = Miniscript::<XOnlyPublicKey, P2mr>::parse(&leaf.script).ok()?;
    let mut stack = ms.satisfy(satisfier).ok()?;
    stack.push(leaf.script.to_bytes());
    stack.push(leaf.control_block.serialize());
    Some(Witness::from_slice(&stack))
}

/// Checks each signature of a leaf of `leaves` against its message; another leaf's are
/// left out of the witness anyway.
fn verify_signatures<B: ShrincsBackend>(
    psbt: &Psbt,
    index: usize,
    leaves: &BTreeMap<TapLeafHash, P2mrLeafScript>,
    shrincs_sigs: &BTreeMap<([u8; 48], TapLeafHash), ShrincsSignature>,
    backend: &B,
) -> Result<(), Error> {
    let spent_outputs = psbt
        .inputs
        .iter()
        .map(|input| input.witness_utxo.clone().ok_or(Error::MissingWitnessUtxo))
        .collect::<Result<Vec<_>, _>>()?;
    let prevouts = Prevouts::All(&spent_outputs);
    let mut cache = SighashCache::new(&psbt.unsigned_tx);
    let mut sighash = |leaf_hash, sighash_type, key_version| {
        p2mr_sighash(
            &mut cache,
            index,
            &prevouts,
            None,
            (leaf_hash, u32::MAX),
            sighash_type,
            key_version,
        )
        .map(|sighash| sighash.to_byte_array())
        .map_err(|_| Error::InsaneTaptreeInfo)
    };
    let secp = Secp256k1::verification_only();
    for ((key, leaf_hash), signature) in &psbt.inputs[index].tap_script_sigs {
        if !leaves.contains_key(leaf_hash) {
            continue;
        }
        let message = sighash(*leaf_hash, signature.sighash_type, KeyVersion::Bip340)?;
        secp.verify_schnorr(&signature.signature, &Message::from_digest(message), key)
            .map_err(|_| Error::InvalidSignature)?;
    }
    for ((key, leaf_hash), signature) in shrincs_sigs {
        if !leaves.contains_key(leaf_hash) {
            continue;
        }
        let message = sighash(*leaf_hash, signature.sighash_type(), KeyVersion::Shrincs)?;
        if !backend.verify(&BackendPublicKey(*key), &message, signature.signature()) {
            return Err(Error::InvalidSignature);
        }
    }
    Ok(())
}

/// Miniscript's PSBT satisfier, with the SHRINCS signatures of the input.
struct P2mrSatisfier<'a> {
    psbt: PsbtInputSatisfier<'a>,
    shrincs_sigs: BTreeMap<([u8; 48], TapLeafHash), ShrincsSignature>,
}

impl Satisfier<XOnlyPublicKey> for P2mrSatisfier<'_> {
    fn lookup_tap_leaf_script_sig(
        &self,
        key: &XOnlyPublicKey,
        leaf_hash: &TapLeafHash,
    ) -> Option<taproot::Signature> {
        Satisfier::<XOnlyPublicKey>::lookup_tap_leaf_script_sig(&self.psbt, key, leaf_hash)
    }

    fn lookup_shrincs_sig(
        &self,
        key: &ShrincsPublicKey,
        leaf_hash: &TapLeafHash,
    ) -> Option<miniscript::ShrincsSignature> {
        let signature = self.shrincs_sigs.get(&(key.to_byte_array(), *leaf_hash))?;
        miniscript::ShrincsSignature::from_slice(&signature.to_vec()).ok()
    }

    fn check_older(&self, n: relative::LockTime) -> bool {
        Satisfier::<XOnlyPublicKey>::check_older(&self.psbt, n)
    }

    fn check_after(&self, n: absolute::LockTime) -> bool {
        Satisfier::<XOnlyPublicKey>::check_after(&self.psbt, n)
    }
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
