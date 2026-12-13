//! Restricts a PSBT input filled by [`crate::updater::update_input`] to one spend
//! path of its tr() or mr() descriptor, before MuSig2 round 1.
//!
//! Every `tap_key_origins` entry stays, only the leaf hashes change: a Coldcard signs
//! an input only when its origins list every key of the wallet it enrolled (plain
//! keys, musig() aggregates and their participants). A SHRINCS derivation of an mr()
//! input keeps only the chosen leaf's hash, and stays whole when that leaf does not
//! hold its key: the field names at least one leaf, and a signer derives the input's
//! script from every SHRINCS key.

use bwk_psbt::musig::PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS;
#[cfg(feature = "hashcover")]
use bwk_psbt::{
    p2mr::{p2mr_input_leaf_scripts, remove_p2mr_input_leaf_scripts, set_p2mr_input_leaf_script},
    shrincs::{set_shrincs_input_derivation, shrincs_input_derivations},
};
#[cfg(feature = "hashcover")]
use miniscript::P2mr;
use miniscript::{
    bitcoin::{
        psbt::Input,
        secp256k1::PublicKey,
        taproot::{LeafVersion, TapLeafHash},
    },
    descriptor::Tr,
    Miniscript, ScriptContext,
};

#[cfg(feature = "hashcover")]
use crate::spend::Error;
use crate::wallet::WalletDefiniteKey;

/// The key path of `tr` only: no leaf, every key origin with no leaf hash, and the
/// internal aggregate's 0x1a only.
pub fn restrict_input_to_key_path(input: &mut Input, tr: &Tr<WalletDefiniteKey>) {
    input.tap_scripts.clear();
    for (leaf_hashes, _) in input.tap_key_origins.values_mut() {
        leaf_hashes.clear();
    }
    keep_participants(
        input,
        tr.internal_key().as_musig().map(|agg| agg.aggregate()),
    );
}

/// The leaf `ms`, of a tr() or an mr() tree, only: its script, the 0x1a of its
/// aggregates, and every key origin, with the leaf's hash on its keys and no hash on the
/// others.
pub fn restrict_input_to_leaf<C: ScriptContext>(
    input: &mut Input,
    ms: &Miniscript<WalletDefiniteKey, C>,
) {
    let hash = TapLeafHash::from_script(&ms.encode(), LeafVersion::TapScript);
    input
        .tap_scripts
        .retain(|_, (script, version)| TapLeafHash::from_script(script, *version) == hash);
    for (leaf_hashes, _) in input.tap_key_origins.values_mut() {
        leaf_hashes.retain(|leaf| *leaf == hash);
    }
    keep_participants(
        input,
        ms.iter_pk()
            .filter_map(|key| key.as_musig().map(|agg| agg.aggregate())),
    );
}

/// [`restrict_input_to_leaf`] for the leaf `ms` of an mr() tree, which also keeps its
/// 0x24 entry only and, in the SHRINCS derivations of its keys, its hash only. An input
/// with no 0x24 entry for `ms` is [`Error::InputMismatch`].
#[cfg(feature = "hashcover")]
pub fn restrict_input_to_p2mr_leaf(
    input: &mut Input,
    ms: &Miniscript<WalletDefiniteKey, P2mr>,
) -> Result<(), Error> {
    let hash = TapLeafHash::from_script(&ms.encode(), LeafVersion::TapScript);
    let leaves = p2mr_input_leaf_scripts(input).map_err(|_| Error::InputMismatch)?;
    let derivations = shrincs_input_derivations(input).map_err(|_| Error::InputMismatch)?;
    let Some(leaf) = leaves.into_iter().find(|leaf| leaf.leaf_hash() == hash) else {
        return Err(Error::InputMismatch);
    };
    restrict_input_to_leaf(input, ms);
    remove_p2mr_input_leaf_scripts(input);
    set_p2mr_input_leaf_script(input, &leaf);
    for (key, mut derivation) in derivations {
        if derivation.leaf_hashes.contains(&hash) {
            derivation.leaf_hashes = vec![hash];
            set_shrincs_input_derivation(input, key, &derivation);
        }
    }
    Ok(())
}

/// Drops every 0x1a entry whose aggregate is not one of `aggregates`.
fn keep_participants(input: &mut Input, aggregates: impl IntoIterator<Item = PublicKey>) {
    let kept: Vec<[u8; 33]> = aggregates
        .into_iter()
        .map(|aggregate| aggregate.serialize())
        .collect();
    input.unknown.retain(|key, _| {
        key.type_value != PSBT_IN_MUSIG2_PARTICIPANT_PUBKEYS
            || kept.iter().any(|aggregate| key.key == aggregate[..])
    });
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "hashcover")]
    use std::collections::BTreeMap;
    use std::{collections::BTreeSet, str::FromStr};

    use bwk_psbt::musig::musig_input_participants_all;
    #[cfg(feature = "hashcover")]
    use bwk_psbt::{
        p2mr::{p2mr_input_leaf_scripts, remove_p2mr_input_leaf_scripts, P2mrLeafScript},
        shrincs::shrincs_input_derivations,
    };
    use miniscript::{
        bitcoin::{
            absolute,
            bip32::{DerivationPath, Fingerprint, Xpriv, Xpub},
            psbt::Input,
            secp256k1::Secp256k1,
            taproot::{LeafVersion, TapLeafHash},
            transaction, Amount, Network, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn,
            TxOut, Witness,
        },
        descriptor::Tr,
        Descriptor as MsDescriptor,
    };
    #[cfg(feature = "hashcover")]
    use miniscript::{descriptor::Mr, ShrincsPublicKey};

    use crate::{
        descriptor::Descriptor,
        restrict::{restrict_input_to_key_path, restrict_input_to_leaf},
        updater::update_input,
        wallet::{WalletDefiniteDescriptor, WalletDefiniteKey, WalletDescriptorExt},
    };
    #[cfg(feature = "hashcover")]
    use crate::{restrict::restrict_input_to_p2mr_leaf, spend::Error};

    /// `[fp/87'/1'/0'/2]tpub` of the master of seed `byte`, and its fingerprint.
    fn key(byte: u8) -> (String, Fingerprint) {
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(Network::Testnet, &[byte; 64]).unwrap();
        let path = DerivationPath::from_str("m/87'/1'/0'/2").unwrap();
        let xpub = Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).unwrap());
        let fingerprint = master.fingerprint(&secp);
        (format!("[{fingerprint}/87'/1'/0'/2]{xpub}"), fingerprint)
    }

    /// The input spending receive index 0 of `text` as bwk's updater fills it, and
    /// that derived tr().
    fn input(text: &str) -> (Input, Tr<WalletDefiniteKey>) {
        let definite = Descriptor::from_str(text)
            .unwrap()
            .into_miniscript()
            .unwrap()
            .single_paths()
            .unwrap()[0]
            .derive_at(0)
            .unwrap();
        let input = filled_input(&definite);
        let MsDescriptor::Tr(tr) = definite else {
            panic!("expected tr()");
        };
        (input, tr)
    }

    /// The input spending `definite` as bwk's updater fills it.
    fn filled_input(definite: &WalletDefiniteDescriptor) -> Input {
        let spk = definite.script_pubkey();
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(20_000),
            script_pubkey: spk,
        });
        update_input(&mut psbt, 0, definite).unwrap();
        psbt.inputs.remove(0)
    }

    /// The fingerprints of the origins of `input` that list `leaf`, and of those
    /// with no leaf hash.
    fn origins_by_leaf(
        input: &Input,
        leaf: Option<TapLeafHash>,
    ) -> (BTreeSet<Fingerprint>, BTreeSet<Fingerprint>) {
        let mut with_leaf = BTreeSet::new();
        let mut without = BTreeSet::new();
        for (leaf_hashes, (fingerprint, _)) in input.tap_key_origins.values() {
            match leaf_hashes.as_slice() {
                [] => {
                    without.insert(*fingerprint);
                }
                [hash] if Some(*hash) == leaf => {
                    with_leaf.insert(*fingerprint);
                }
                other => panic!("unexpected leaf hashes {other:?}"),
            }
        }
        (with_leaf, without)
    }

    /// `tr(D,{pk(musig(A,B)),pk(musig(A,C))})`.
    fn two_leaves() -> (String, [Fingerprint; 4]) {
        let [(a, fa), (b, fb), (c, fc), (d, fd)] = [1, 2, 3, 4].map(key);
        let text =
            format!("tr({d}/<0;1>/*,{{pk(musig({a},{b})/<0;1>/*),pk(musig({a},{c})/<0;1>/*)}})");
        (text, [fa, fb, fc, fd])
    }

    #[test]
    fn leaf_keeps_every_origin() {
        let (text, [a, b, c, d]) = two_leaves();
        let (mut input, tr) = input(&text);
        let before = input.clone();
        assert_eq!(input.tap_scripts.len(), 2);
        assert_eq!(musig_input_participants_all(&input).unwrap().len(), 2);
        let (_, ms) = tr.iter_scripts().next().unwrap();
        let leaf = TapLeafHash::from_script(&ms.encode(), LeafVersion::TapScript);

        restrict_input_to_leaf(&mut input, ms);

        let kept: Vec<_> = input
            .tap_scripts
            .values()
            .map(|(script, version)| TapLeafHash::from_script(script, *version))
            .collect();
        assert_eq!(kept, vec![leaf]);
        assert_eq!(
            input.tap_key_origins.keys().collect::<Vec<_>>(),
            before.tap_key_origins.keys().collect::<Vec<_>>()
        );
        let (with_leaf, without) = origins_by_leaf(&input, Some(leaf));
        assert!(with_leaf.contains(&a) && with_leaf.contains(&b));
        assert!(without.contains(&c) && without.contains(&d));
        assert!(!with_leaf.contains(&c) && !with_leaf.contains(&d));
        let participants = musig_input_participants_all(&input).unwrap();
        assert_eq!(participants.len(), 1);
        assert_eq!(
            participants[0].aggregate,
            ms.iter_pk()
                .find_map(|k| k.as_musig().cloned())
                .unwrap()
                .aggregate()
        );
    }

    #[test]
    fn key_path_keeps_every_origin_without_leaf_hashes() {
        let (text, _) = two_leaves();
        let (mut input, tr) = input(&text);
        let before = input.clone();

        restrict_input_to_key_path(&mut input, &tr);

        assert!(input.tap_scripts.is_empty());
        assert_eq!(
            input.tap_key_origins.keys().collect::<Vec<_>>(),
            before.tap_key_origins.keys().collect::<Vec<_>>()
        );
        assert!(input
            .tap_key_origins
            .values()
            .all(|(leaf_hashes, _)| leaf_hashes.is_empty()));
        // D is plain: no aggregate left
        assert!(musig_input_participants_all(&input).unwrap().is_empty());
    }

    #[test]
    fn musig_key_path_keeps_the_internal_participants() {
        let [(a, _), (b, _), (c, fc)] = [1, 2, 3].map(key);
        let text = format!("tr(musig({a},{b})/<0;1>/*,pk({c}/<0;1>/*))");
        let (mut input, tr) = input(&text);

        restrict_input_to_key_path(&mut input, &tr);

        assert!(input.tap_scripts.is_empty());
        let (_, without) = origins_by_leaf(&input, None);
        assert!(without.contains(&fc));
        let participants = musig_input_participants_all(&input).unwrap();
        assert_eq!(participants.len(), 1);
        assert_eq!(
            participants[0].aggregate,
            tr.internal_key().as_musig().unwrap().aggregate()
        );
    }

    /// `mr({pk(musig(A,B)),{and_v(v:shrincs(C),pk(musig(A,B))),and_v(v:shrincs(C),pk(C))}})`
    /// at receive index 0, its input and that derived mr().
    #[cfg(feature = "hashcover")]
    fn p2mr_input() -> (Input, Mr<WalletDefiniteKey>) {
        let [(a, _), (b, _), (c, fc)] = [1, 2, 3].map(key);
        let shrincs = format!("shrincs([{fc}/87'/1'/0'/2]<0;1>/*)");
        let text = format!(
            "mr({{pk(musig({a},{b})/<0;1>/*),{{and_v(v:{shrincs},pk(musig({a},{b})/<0;1>/*)),and_v(v:{shrincs},pk({c}/<0;1>/*))}}}})"
        );
        let origin = (fc, DerivationPath::from_str("m/87'/1'/0'/2/0/0").unwrap());
        let table = BTreeMap::from([(origin, ShrincsPublicKey::from_byte_array([5; 48]))]);
        let definite = Descriptor::from_str(&text)
            .unwrap()
            .into_miniscript()
            .unwrap()
            .single_paths()
            .unwrap()[0]
            .derive_at_with(0, &table)
            .unwrap();
        let input = filled_input(&definite);
        let MsDescriptor::Mr(mr) = definite else {
            panic!("expected mr()");
        };
        (input, mr)
    }

    /// The leaf hashes of the 0x24 entries of `input`, and of each SHRINCS derivation.
    #[cfg(feature = "hashcover")]
    fn p2mr_leaf_hashes(input: &Input) -> (Vec<TapLeafHash>, Vec<Vec<TapLeafHash>>) {
        let scripts = p2mr_input_leaf_scripts(input)
            .unwrap()
            .iter()
            .map(P2mrLeafScript::leaf_hash)
            .collect();
        let derivations = shrincs_input_derivations(input)
            .unwrap()
            .into_values()
            .map(|derivation| derivation.leaf_hashes)
            .collect();
        (scripts, derivations)
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn p2mr_leaf_keeps_its_script_and_shrincs_leaf_hash() {
        let (input, mr) = p2mr_input();
        let leaves: Vec<_> = mr.iter_scripts().map(|(_, ms)| ms).collect();
        let hashes: Vec<TapLeafHash> = leaves
            .iter()
            .map(|ms| TapLeafHash::from_script(&ms.encode(), LeafVersion::TapScript))
            .collect();
        let (scripts, shrincs) = p2mr_leaf_hashes(&input);
        assert_eq!(scripts.len(), 3);
        let mut both = vec![hashes[1], hashes[2]];
        both.sort();
        assert_eq!(shrincs, vec![both]);

        let mut backup = input.clone();
        restrict_input_to_p2mr_leaf(&mut backup, leaves[2]).unwrap();
        assert_eq!(
            p2mr_leaf_hashes(&backup),
            (vec![hashes[2]], vec![vec![hashes[2]]])
        );
        assert_eq!(
            backup.tap_key_origins.keys().collect::<Vec<_>>(),
            input.tap_key_origins.keys().collect::<Vec<_>>()
        );
        assert!(musig_input_participants_all(&backup).unwrap().is_empty());

        let mut primary = input.clone();
        restrict_input_to_p2mr_leaf(&mut primary, leaves[0]).unwrap();
        assert_eq!(p2mr_leaf_hashes(&primary), (vec![hashes[0]], shrincs));
        assert_eq!(musig_input_participants_all(&primary).unwrap().len(), 1);
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn p2mr_leaf_missing_from_the_input_is_a_mismatch() {
        let (mut input, mr) = p2mr_input();
        remove_p2mr_input_leaf_scripts(&mut input);
        let before = input.clone();
        let (_, ms) = mr.iter_scripts().next().unwrap();
        assert_eq!(
            restrict_input_to_p2mr_leaf(&mut input, ms),
            Err(Error::InputMismatch)
        );
        assert_eq!(input, before);
    }
}
