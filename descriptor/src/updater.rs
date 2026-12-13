//! Fills PSBT inputs and outputs from a definite descriptor: miniscript's updater,
//! then under `musig` BIP-373 participants (in 0x1a, out 0x08) and every cosigner's
//! tap_key_origins with the aggregate's leaf hashes, as Bitcoin Core does. Under
//! `hashcover` the same for `mr()`, with the origin of every leaf key, plus on an input
//! every leaf script with its control block (0x24) and the SHRINCS derivations (0x25),
//! on an output the P2MR tree (0x0b) and the SHRINCS derivations (0x0c).

#[cfg(feature = "musig")]
use std::collections::BTreeMap;

#[cfg(feature = "musig")]
use bwk_keys::musig::{DefiniteMusigAggregate, DefiniteMusigKey};
#[cfg(feature = "musig")]
use bwk_psbt::musig::{set_musig_input_participants, set_musig_output_participants};
#[cfg(feature = "hashcover")]
use bwk_psbt::{
    p2mr::{set_p2mr_input_leaf_script, set_p2mr_output_tree, P2mrControlBlock, P2mrLeafScript},
    shrincs::{
        set_shrincs_input_derivation, set_shrincs_output_derivation, ShrincsDerivation,
        SHRINCS_PUBLIC_KEY_LEN,
    },
};
#[cfg(feature = "hashcover")]
use miniscript::{
    bitcoin::taproot::{TapTree, TaprootBuilder},
    descriptor::Mr,
};
use miniscript::{bitcoin::Psbt, psbt::PsbtExt};
#[cfg(feature = "musig")]
use miniscript::{
    bitcoin::{
        bip32::KeySource,
        psbt::{Input, Output},
        secp256k1::{Secp256k1, VerifyOnly, XOnlyPublicKey},
        taproot::{LeafVersion, TapLeafHash},
    },
    descriptor::DefiniteShrincsKey,
    translate_hash_clone, DefiniteDescriptorKey, Descriptor, TranslateErr, TranslatePk, Translator,
};

#[cfg(feature = "musig")]
use crate::musig::DefiniteMusigDescriptor;
use crate::wallet::WalletDefiniteDescriptor;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("miniscript update failed: {0}")]
    Miniscript(String),
    #[error("musig2 field: {0}")]
    Musig(String),
}

#[cfg(not(feature = "musig"))]
pub fn update_input(
    psbt: &mut Psbt,
    index: usize,
    descriptor: &WalletDefiniteDescriptor,
) -> Result<(), Error> {
    psbt.update_input_with_descriptor(index, descriptor)
        .map_err(|e| Error::Miniscript(e.to_string()))
}

#[cfg(feature = "musig")]
pub fn update_input(
    psbt: &mut Psbt,
    index: usize,
    descriptor: &WalletDefiniteDescriptor,
) -> Result<(), Error> {
    let plain = to_plain_definite(descriptor)?;
    psbt.update_input_with_descriptor(index, &plain)
        .map_err(|e| Error::Miniscript(e.to_string()))?;
    add_musig_fields(&mut psbt.inputs[index], descriptor)?;
    #[cfg(feature = "hashcover")]
    if let Descriptor::Mr(mr) = descriptor {
        add_p2mr_input_fields(&mut psbt.inputs[index], mr);
    }
    Ok(())
}

#[cfg(not(feature = "musig"))]
pub fn update_output(
    psbt: &mut Psbt,
    index: usize,
    descriptor: &WalletDefiniteDescriptor,
) -> Result<(), Error> {
    psbt.update_output_with_descriptor(index, descriptor)
        .map_err(|e| Error::Miniscript(e.to_string()))
}

#[cfg(feature = "musig")]
pub fn update_output(
    psbt: &mut Psbt,
    index: usize,
    descriptor: &WalletDefiniteDescriptor,
) -> Result<(), Error> {
    let plain = to_plain_definite(descriptor)?;
    psbt.update_output_with_descriptor(index, &plain)
        .map_err(|e| Error::Miniscript(e.to_string()))?;
    add_musig_fields(&mut psbt.outputs[index], descriptor)?;
    #[cfg(feature = "hashcover")]
    if let Descriptor::Mr(mr) = descriptor {
        add_p2mr_output_fields(&mut psbt.outputs[index], mr);
    }
    Ok(())
}

#[cfg(feature = "musig")]
struct ToPlainDefinite;

#[cfg(feature = "musig")]
impl Translator<DefiniteMusigKey, DefiniteDescriptorKey, Error> for ToPlainDefinite {
    fn pk(&mut self, pk: &DefiniteMusigKey) -> Result<DefiniteDescriptorKey, Error> {
        pk.to_plain_definite()
            .map_err(|e| Error::Musig(e.to_string()))
    }

    fn shrincs(&mut self, key: &DefiniteShrincsKey) -> Result<DefiniteShrincsKey, Error> {
        Ok(key.clone())
    }

    translate_hash_clone!(DefiniteMusigKey, DefiniteDescriptorKey, Error);
}

/// Every key through `DefiniteMusigKey::to_plain_definite`.
#[cfg(feature = "musig")]
pub fn to_plain_definite(
    descriptor: &DefiniteMusigDescriptor,
) -> Result<miniscript::Descriptor<miniscript::DefiniteDescriptorKey>, Error> {
    descriptor
        .translate_pk(&mut ToPlainDefinite)
        .map_err(|e| match e {
            TranslateErr::TranslatorErr(e) => e,
            TranslateErr::OuterError(e) => Error::Musig(e.to_string()),
        })
}

#[cfg(feature = "musig")]
type TapKeyOrigins = BTreeMap<XOnlyPublicKey, (Vec<TapLeafHash>, KeySource)>;

/// What the MuSig2 walk writes, on a PSBT input (0x1a) or output (0x08).
#[cfg(feature = "musig")]
trait MusigFields {
    fn set_participants(&mut self, aggregate: &DefiniteMusigAggregate);
    fn tap_key_origins(&mut self) -> &mut TapKeyOrigins;
}

#[cfg(feature = "musig")]
impl MusigFields for Input {
    fn set_participants(&mut self, aggregate: &DefiniteMusigAggregate) {
        set_musig_input_participants(self, aggregate.aggregate(), aggregate.participants());
    }

    fn tap_key_origins(&mut self) -> &mut TapKeyOrigins {
        &mut self.tap_key_origins
    }
}

#[cfg(feature = "musig")]
impl MusigFields for Output {
    fn set_participants(&mut self, aggregate: &DefiniteMusigAggregate) {
        set_musig_output_participants(self, aggregate.aggregate(), aggregate.participants());
    }

    fn tap_key_origins(&mut self) -> &mut TapKeyOrigins {
        &mut self.tap_key_origins
    }
}

/// Every musig() key of a `tr()`: its participants, and each cosigner's origin
/// with the hashes of the leaves the aggregate sits in. Under `hashcover`, every key of
/// an `mr()` too, see [`add_mr_fields`]. Only `tr()` and `mr()` hold musig().
#[cfg(feature = "musig")]
fn add_musig_fields<F: MusigFields>(
    item: &mut F,
    descriptor: &DefiniteMusigDescriptor,
) -> Result<(), Error> {
    let secp = Secp256k1::verification_only();
    match descriptor {
        Descriptor::Tr(tr) => {
            if let Some(aggregate) = tr.internal_key().as_musig() {
                item.set_participants(aggregate);
                add_cosigner_origins(item.tap_key_origins(), aggregate, None, &secp)?;
            }
            for (_depth, ms) in tr.iter_scripts() {
                let leaf_hash = TapLeafHash::from_script(&ms.encode(), LeafVersion::TapScript);
                for key in ms.iter_pk() {
                    if let Some(aggregate) = key.as_musig() {
                        item.set_participants(aggregate);
                        add_cosigner_origins(
                            item.tap_key_origins(),
                            aggregate,
                            Some(leaf_hash),
                            &secp,
                        )?;
                    }
                }
            }
        }
        #[cfg(feature = "hashcover")]
        Descriptor::Mr(mr) => add_mr_fields(item, mr, &secp)?,
        _ => return Ok(()),
    }
    for (leaf_hashes, _) in item.tap_key_origins().values_mut() {
        leaf_hashes.sort();
        leaf_hashes.dedup();
    }
    Ok(())
}

/// The fields an `mr()` reuses from BIP-371 and BIP-373, which miniscript does not
/// write: the origin of every secp256k1 key with the hashes of its leaves, and for a
/// musig() key its participants and each cosigner's origin. The P2MR leaf scripts and
/// the SHRINCS keys have fields of their own.
#[cfg(feature = "hashcover")]
fn add_mr_fields<F: MusigFields>(
    item: &mut F,
    mr: &Mr<DefiniteMusigKey>,
    secp: &Secp256k1<VerifyOnly>,
) -> Result<(), Error> {
    for (_depth, ms) in mr.iter_scripts() {
        let leaf_hash = TapLeafHash::from_script(&ms.encode(), LeafVersion::TapScript);
        for key in ms.iter_pk() {
            add_key_origin(item.tap_key_origins(), &key, leaf_hash, secp)?;
            if let Some(aggregate) = key.as_musig() {
                item.set_participants(aggregate);
                add_cosigner_origins(item.tap_key_origins(), aggregate, Some(leaf_hash), secp)?;
            }
        }
    }
    Ok(())
}

/// Every leaf script of `mr` with its control block, and the SHRINCS derivations.
#[cfg(feature = "hashcover")]
fn add_p2mr_input_fields(input: &mut Input, mr: &Mr<DefiniteMusigKey>) {
    for (script, control_block) in mr.control_blocks() {
        let leaf = P2mrLeafScript {
            control_block: P2mrControlBlock {
                leaf_version: control_block.leaf_version,
                merkle_branch: control_block.merkle_branch,
            },
            script,
        };
        set_p2mr_input_leaf_script(input, &leaf);
    }
    for (key, derivation) in shrincs_derivations(mr) {
        set_shrincs_input_derivation(input, key, &derivation);
    }
}

/// The tree of `mr` and the SHRINCS derivations.
#[cfg(feature = "hashcover")]
fn add_p2mr_output_fields(output: &mut Output, mr: &Mr<DefiniteMusigKey>) {
    let mut builder = TaprootBuilder::new();
    for (depth, ms) in mr.iter_scripts() {
        builder = builder
            .add_leaf(depth, ms.encode())
            .expect("the leaves of an mr() tree, depth first, are a valid tree");
    }
    let tree = TapTree::try_from(builder).expect("an mr() tree is complete");
    set_p2mr_output_tree(output, &tree);
    for (key, derivation) in shrincs_derivations(mr) {
        set_shrincs_output_derivation(output, key, &derivation);
    }
}

/// Each SHRINCS key of `mr`, with the hashes of the leaves holding it and its origin.
#[cfg(feature = "hashcover")]
fn shrincs_derivations(
    mr: &Mr<DefiniteMusigKey>,
) -> BTreeMap<[u8; SHRINCS_PUBLIC_KEY_LEN], ShrincsDerivation> {
    let mut derivations = BTreeMap::new();
    for (_depth, ms) in mr.iter_scripts() {
        let leaf_hash = TapLeafHash::from_script(&ms.encode(), LeafVersion::TapScript);
        for key in ms.iter_shrincs() {
            let derivation = derivations
                .entry(key.key.to_byte_array())
                .or_insert_with(|| ShrincsDerivation {
                    leaf_hashes: vec![],
                    key_source: key.origin.clone(),
                });
            if !derivation.leaf_hashes.contains(&leaf_hash) {
                derivation.leaf_hashes.push(leaf_hash);
            }
        }
    }
    for derivation in derivations.values_mut() {
        derivation.leaf_hashes.sort();
    }
    derivations
}

/// The origin of `key`, the derived aggregate for musig(), with `leaf`.
#[cfg(feature = "hashcover")]
fn add_key_origin(
    origins: &mut TapKeyOrigins,
    key: &DefiniteMusigKey,
    leaf: TapLeafHash,
    secp: &Secp256k1<VerifyOnly>,
) -> Result<(), Error> {
    let plain = key
        .to_plain_definite()
        .map_err(|e| Error::Musig(e.to_string()))?;
    let xonly = plain
        .derive_public_key(secp)
        .map_err(|e| Error::Miniscript(e.to_string()))?
        .inner
        .x_only_public_key()
        .0;
    let path = plain
        .full_derivation_path()
        .ok_or_else(|| Error::Miniscript("key has no single derivation path".into()))?;
    let (leaf_hashes, _) = origins
        .entry(xonly)
        .or_insert_with(|| (vec![], (plain.master_fingerprint(), path)));
    if !leaf_hashes.contains(&leaf) {
        leaf_hashes.push(leaf);
    }
    Ok(())
}

/// Each cosigner's own origin, plus `leaf` when given. An entry already there keeps
/// its origin and gains `leaf`.
#[cfg(feature = "musig")]
fn add_cosigner_origins(
    origins: &mut TapKeyOrigins,
    aggregate: &DefiniteMusigAggregate,
    leaf: Option<TapLeafHash>,
    secp: &Secp256k1<VerifyOnly>,
) -> Result<(), Error> {
    for cosigner in aggregate.cosigners() {
        let key = cosigner
            .derive_public_key(secp)
            .map_err(|e| Error::Musig(e.to_string()))?
            .inner
            .x_only_public_key()
            .0;
        let path = cosigner
            .full_derivation_path()
            .ok_or_else(|| Error::Musig("cosigner has no single derivation path".into()))?;
        let (leaf_hashes, _) = origins
            .entry(key)
            .or_insert_with(|| (vec![], (cosigner.master_fingerprint(), path)));
        if let Some(leaf) = leaf {
            if !leaf_hashes.contains(&leaf) {
                leaf_hashes.push(leaf);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "hashcover")]
    use std::collections::BTreeMap;
    use std::str::FromStr;

    #[cfg(feature = "musig")]
    use bwk_keys::musig::{DefiniteMusigAggregate, MusigKey};
    #[cfg(feature = "musig")]
    use bwk_psbt::musig::{
        musig_input_participants, musig_input_participants_all, musig_output_participants,
        MusigParticipants,
    };
    #[cfg(feature = "musig")]
    use miniscript::bitcoin::{
        bip32::{Fingerprint, KeySource},
        secp256k1::{PublicKey, XOnlyPublicKey},
        taproot::TapLeafHash,
    };
    use miniscript::{
        bitcoin::{
            absolute,
            bip32::{DerivationPath, Xpriv, Xpub},
            secp256k1::Secp256k1,
            transaction, Amount, Network, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn,
            TxOut, Witness,
        },
        psbt::PsbtExt,
        DescriptorPublicKey,
    };

    #[cfg(feature = "hashcover")]
    use bwk_psbt::{
        p2mr::{p2mr_input_leaf_scripts, p2mr_output_tree, P2mrLeafScript},
        shrincs::{shrincs_input_derivations, shrincs_output_derivations, ShrincsDerivation},
    };
    #[cfg(feature = "hashcover")]
    use miniscript::{bitcoin::taproot::LeafVersion, ShrincsPublicKey};

    use crate::{
        descriptor::Descriptor,
        updater::{update_input, update_output},
        wallet::{to_wallet, WalletDefiniteDescriptor, WalletDescriptorExt},
    };

    const XPUB: &str = "tpubDDxT9mkZzWwkKwpGT5fY6iiM9muYTPkTx6Eig8dpHR7TChuGGCWYAHVmpW1ciido5RiFWwjzYsF1GZHkEHg2nrYp3zNtx3QQRkznyLhQ77x";
    const ORIGIN_PATH: &str = "m/87'/1'/0'/2";

    /// A cosigner xpub at `ORIGIN_PATH`, written with its origin.
    struct TestKey {
        text: String,
        #[cfg(feature = "musig")]
        fingerprint: Fingerprint,
        #[cfg(feature = "musig")]
        key: PublicKey,
        #[cfg(feature = "musig")]
        xpub: Xpub,
    }

    #[cfg(feature = "musig")]
    impl TestKey {
        fn origin(&self) -> KeySource {
            (
                self.fingerprint,
                DerivationPath::from_str(ORIGIN_PATH).unwrap(),
            )
        }

        /// The key at `/<path>/<index>` below the xpub.
        fn child(&self, path: u32, index: u32) -> PublicKey {
            let steps = DerivationPath::from_str(&format!("m/{path}/{index}")).unwrap();
            self.xpub
                .derive_pub(&Secp256k1::new(), &steps)
                .unwrap()
                .public_key
        }

        /// The origin of `child(path, index)`, from the master.
        fn child_origin(&self, path: u32, index: u32) -> KeySource {
            (
                self.fingerprint,
                DerivationPath::from_str(&format!("{ORIGIN_PATH}/{path}/{index}")).unwrap(),
            )
        }
    }

    fn test_key(seed: u8) -> TestKey {
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(Network::Testnet, &[seed; 64]).unwrap();
        let path = DerivationPath::from_str(ORIGIN_PATH).unwrap();
        let xpub = Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).unwrap());
        let fingerprint = master.fingerprint(&secp);
        TestKey {
            text: format!("[{fingerprint}/87'/1'/0'/2]{xpub}"),
            #[cfg(feature = "musig")]
            fingerprint,
            #[cfg(feature = "musig")]
            key: xpub.public_key,
            #[cfg(feature = "musig")]
            xpub,
        }
    }

    /// `text` through `Descriptor`, multipath element `path`, at `index`.
    fn derive(text: &str, path: usize, index: u32) -> WalletDefiniteDescriptor {
        Descriptor::from_str(text)
            .unwrap()
            .into_miniscript()
            .unwrap()
            .single_paths()
            .unwrap()[path]
            .derive_at(index)
            .unwrap()
    }

    fn psbt_paying(spk: ScriptBuf) -> Psbt {
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: spk.clone(),
            }],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        psbt.inputs[0].witness_utxo = Some(TxOut {
            value: Amount::from_sat(20_000),
            script_pubkey: spk,
        });
        psbt
    }

    #[cfg(feature = "musig")]
    fn xonly(key: PublicKey) -> XOnlyPublicKey {
        key.x_only_public_key().0
    }

    /// KeySort: by the 33-byte compressed encoding.
    #[cfg(feature = "musig")]
    fn key_sorted(keys: &[PublicKey]) -> Vec<PublicKey> {
        let mut keys = keys.to_vec();
        keys.sort_by_key(PublicKey::serialize);
        keys
    }

    #[cfg(feature = "musig")]
    fn internal_aggregate(descriptor: &WalletDefiniteDescriptor) -> &DefiniteMusigAggregate {
        let miniscript::Descriptor::Tr(tr) = descriptor else {
            panic!("not a tr() descriptor");
        };
        tr.internal_key().as_musig().unwrap()
    }

    /// The musig() aggregate of each leaf, in leaf order.
    #[cfg(feature = "musig")]
    fn leaf_aggregates(descriptor: &WalletDefiniteDescriptor) -> Vec<DefiniteMusigAggregate> {
        let miniscript::Descriptor::Tr(tr) = descriptor else {
            panic!("not a tr() descriptor");
        };
        tr.iter_scripts()
            .flat_map(|(_, ms)| ms.iter_pk())
            .filter_map(|key| key.as_musig().cloned())
            .collect()
    }

    /// The synthetic xpub fingerprint of the internal musig() key, before derivation.
    #[cfg(feature = "musig")]
    fn synthetic_fingerprint(text: &str) -> Fingerprint {
        let descriptor = Descriptor::from_str(text)
            .unwrap()
            .into_miniscript()
            .unwrap();
        let miniscript::Descriptor::Tr(tr) = descriptor else {
            panic!("not a tr() descriptor");
        };
        let MusigKey::Musig(aggregate) = tr.internal_key() else {
            panic!("internal key is not musig()");
        };
        aggregate.synthetic_fingerprint().unwrap()
    }

    #[test]
    fn update_input_matches_miniscript() {
        let plain = miniscript::Descriptor::<DescriptorPublicKey>::from_str(&format!(
            "wpkh([9d69155f/84h/1h/0h]{XPUB}/0/*)"
        ))
        .unwrap();
        let plain_definite = plain.at_derivation_index(3).unwrap();
        let definite = to_wallet(plain).derive_at(3).unwrap();
        let spk = plain_definite.script_pubkey();

        let mut expected = psbt_paying(spk.clone());
        expected
            .update_input_with_descriptor(0, &plain_definite)
            .unwrap();
        expected
            .update_output_with_descriptor(0, &plain_definite)
            .unwrap();

        let mut psbt = psbt_paying(spk);
        update_input(&mut psbt, 0, &definite).unwrap();
        update_output(&mut psbt, 0, &definite).unwrap();

        assert!(!psbt.inputs[0].bip32_derivation.is_empty());
        assert!(psbt.inputs[0].witness_script.is_none());
        assert_eq!(psbt.inputs[0], expected.inputs[0]);
        assert_eq!(psbt.outputs[0], expected.outputs[0]);
    }

    #[test]
    fn plain_descriptor_gets_no_musig_fields() {
        let k = test_key(1);
        for text in [
            format!("tr({}/<0;1>/*)", k.text),
            format!("wpkh({}/<0;1>/*)", k.text),
        ] {
            let plain = miniscript::Descriptor::<DescriptorPublicKey>::from_str(&text)
                .unwrap()
                .into_single_descriptors()
                .unwrap()[0]
                .at_derivation_index(2)
                .unwrap();
            let definite = derive(&text, 0, 2);
            let spk = plain.script_pubkey();
            assert_eq!(definite.script_pubkey(), spk);

            let mut expected = psbt_paying(spk.clone());
            expected.update_input_with_descriptor(0, &plain).unwrap();
            expected.update_output_with_descriptor(0, &plain).unwrap();

            let mut psbt = psbt_paying(spk);
            update_input(&mut psbt, 0, &definite).unwrap();
            update_output(&mut psbt, 0, &definite).unwrap();

            assert_eq!(psbt.inputs[0], expected.inputs[0]);
            assert_eq!(psbt.outputs[0], expected.outputs[0]);
            assert!(psbt.inputs[0].unknown.is_empty());
            assert!(psbt.outputs[0].unknown.is_empty());
        }
    }

    #[cfg(feature = "musig")]
    #[test]
    fn musig_key_path_input_gets_participants_and_origins() {
        let (a, b) = (test_key(1), test_key(2));
        let text = format!("tr(musig({},{})/<0;1>/*)", a.text, b.text);
        let definite = derive(&text, 0, 3);
        let aggregate = internal_aggregate(&definite);

        let mut psbt = psbt_paying(definite.script_pubkey());
        update_input(&mut psbt, 0, &definite).unwrap();
        let input = &psbt.inputs[0];

        let participants = key_sorted(&[a.key, b.key]);
        assert_eq!(aggregate.participants(), participants);
        assert_eq!(input.tap_internal_key, Some(xonly(aggregate.key())));
        assert_eq!(
            musig_input_participants(input, aggregate.aggregate()).unwrap(),
            Some(participants)
        );
        assert_eq!(musig_input_participants_all(input).unwrap().len(), 1);
        assert_eq!(input.tap_key_origins.len(), 3);
        assert_eq!(
            input.tap_key_origins[&xonly(aggregate.key())],
            (
                vec![],
                (
                    synthetic_fingerprint(&text),
                    DerivationPath::from_str("m/0/3").unwrap()
                )
            )
        );
        for key in [&a, &b] {
            assert_eq!(
                input.tap_key_origins[&xonly(key.key)],
                (vec![], key.origin())
            );
        }
    }

    #[cfg(feature = "musig")]
    #[test]
    fn musig_leaf_input_carries_leaf_hash_on_cosigners() {
        let (a, b, c) = (test_key(1), test_key(2), test_key(3));
        let text = format!(
            "tr({}/<0;1>/*,pk(musig({},{})/<0;1>/*))",
            c.text, a.text, b.text
        );
        let definite = derive(&text, 0, 4);
        let aggregate = &leaf_aggregates(&definite)[0];

        let mut psbt = psbt_paying(definite.script_pubkey());
        update_input(&mut psbt, 0, &definite).unwrap();
        let input = &psbt.inputs[0];

        assert_eq!(input.tap_scripts.len(), 1);
        let (script, version) = input.tap_scripts.values().next().unwrap();
        let leaf_hash = TapLeafHash::from_script(script, *version);

        for key in [&a, &b] {
            assert_eq!(
                input.tap_key_origins[&xonly(key.key)],
                (vec![leaf_hash], key.origin())
            );
        }
        assert_eq!(
            input.tap_key_origins[&xonly(aggregate.key())],
            (vec![leaf_hash], aggregate.origin().unwrap().clone())
        );
        let (c_leaves, (c_fingerprint, _)) =
            &input.tap_key_origins[&input.tap_internal_key.unwrap()];
        assert!(c_leaves.is_empty());
        assert_eq!(*c_fingerprint, c.fingerprint);
        assert_eq!(
            musig_input_participants_all(input).unwrap(),
            vec![MusigParticipants {
                aggregate: aggregate.aggregate(),
                participants: key_sorted(&[a.key, b.key]),
            }]
        );
    }

    #[cfg(feature = "musig")]
    #[test]
    fn two_of_three_leaves_merge_cosigner_leaf_hashes() {
        let (a, b, c, d) = (test_key(1), test_key(2), test_key(3), test_key(4));
        let text = format!(
            "tr({}/<0;1>/*,{{pk(musig({},{})/<0;1>/*),{{pk(musig({},{})/<0;1>/*),pk(musig({},{})/<0;1>/*)}}}})",
            d.text, a.text, b.text, a.text, c.text, b.text, c.text
        );
        let definite = derive(&text, 0, 5);
        let aggregates = leaf_aggregates(&definite);
        assert_eq!(aggregates.len(), 3);

        let mut psbt = psbt_paying(definite.script_pubkey());
        update_input(&mut psbt, 0, &definite).unwrap();
        let input = &psbt.inputs[0];

        // miniscript writes the leaf hash of each derived aggregate.
        let leaf_hashes: Vec<TapLeafHash> = aggregates
            .iter()
            .map(|aggregate| {
                let (leaves, _) = &input.tap_key_origins[&xonly(aggregate.key())];
                assert_eq!(leaves.len(), 1);
                leaves[0]
            })
            .collect();
        let (ab, ac, bc) = (leaf_hashes[0], leaf_hashes[1], leaf_hashes[2]);
        assert!(ab != ac && ab != bc && ac != bc);

        let mut expected: Vec<MusigParticipants> = aggregates
            .iter()
            .map(|aggregate| MusigParticipants {
                aggregate: aggregate.aggregate(),
                participants: aggregate.participants().to_vec(),
            })
            .collect();
        expected.sort_by_key(|p| p.aggregate.serialize());
        let mut all = musig_input_participants_all(input).unwrap();
        all.sort_by_key(|p| p.aggregate.serialize());
        assert_eq!(all, expected);
        assert!(all[0].aggregate != all[1].aggregate && all[1].aggregate != all[2].aggregate);

        let sorted = |mut hashes: Vec<TapLeafHash>| {
            hashes.sort();
            hashes
        };
        for (key, leaves) in [
            (&a, sorted(vec![ab, ac])),
            (&b, sorted(vec![ab, bc])),
            (&c, sorted(vec![ac, bc])),
        ] {
            assert_eq!(
                input.tap_key_origins[&xonly(key.key)],
                (leaves, key.origin())
            );
        }
    }

    #[cfg(feature = "musig")]
    #[test]
    fn musig_output_gets_participants() {
        let (a, b) = (test_key(1), test_key(2));
        let text = format!("tr(musig({},{})/<0;1>/*)", a.text, b.text);
        let definite = derive(&text, 1, 1);
        let aggregate = internal_aggregate(&definite);

        let mut psbt = psbt_paying(definite.script_pubkey());
        update_output(&mut psbt, 0, &definite).unwrap();
        let output = &psbt.outputs[0];

        assert_eq!(
            musig_output_participants(output).unwrap(),
            vec![MusigParticipants {
                aggregate: aggregate.aggregate(),
                participants: key_sorted(&[a.key, b.key]),
            }]
        );
        assert_eq!(output.tap_internal_key, Some(xonly(aggregate.key())));
        assert_eq!(
            output.tap_key_origins[&xonly(aggregate.key())],
            (
                vec![],
                (
                    synthetic_fingerprint(&text),
                    DerivationPath::from_str("m/1/1").unwrap()
                )
            )
        );
        for key in [&a, &b] {
            assert_eq!(
                output.tap_key_origins[&xonly(key.key)],
                (vec![], key.origin())
            );
        }
    }

    #[cfg(feature = "musig")]
    #[test]
    fn derive_then_aggregate_input_gets_derived_cosigners() {
        let (a, b) = (test_key(1), test_key(2));
        let text = format!("tr(musig({}/<0;1>/*,{}/<0;1>/*))", a.text, b.text);
        let definite = derive(&text, 0, 7);
        let aggregate = internal_aggregate(&definite);

        let mut psbt = psbt_paying(definite.script_pubkey());
        update_input(&mut psbt, 0, &definite).unwrap();
        let input = &psbt.inputs[0];

        let participants = key_sorted(&[a.child(0, 7), b.child(0, 7)]);
        assert_eq!(aggregate.participants(), participants);
        assert_eq!(input.tap_internal_key, Some(xonly(aggregate.key())));
        assert_eq!(
            musig_input_participants_all(input).unwrap(),
            vec![MusigParticipants {
                aggregate: aggregate.aggregate(),
                participants,
            }]
        );
        for key in [&a, &b] {
            assert_eq!(
                input.tap_key_origins[&xonly(key.child(0, 7))],
                (vec![], key.child_origin(0, 7))
            );
        }
    }

    #[cfg(feature = "musig")]
    #[test]
    fn derive_then_aggregate_output_gets_derived_cosigners() {
        let (a, b) = (test_key(1), test_key(2));
        let text = format!("tr(musig({}/<0;1>/*,{}/<0;1>/*))", a.text, b.text);
        let definite = derive(&text, 1, 2);
        let aggregate = internal_aggregate(&definite);

        let mut psbt = psbt_paying(definite.script_pubkey());
        update_output(&mut psbt, 0, &definite).unwrap();
        let output = &psbt.outputs[0];

        assert_eq!(
            musig_output_participants(output).unwrap(),
            vec![MusigParticipants {
                aggregate: aggregate.aggregate(),
                participants: key_sorted(&[a.child(1, 2), b.child(1, 2)]),
            }]
        );
        for key in [&a, &b] {
            assert_eq!(
                output.tap_key_origins[&xonly(key.child(1, 2))],
                (vec![], key.child_origin(1, 2))
            );
        }
    }

    #[cfg(feature = "musig")]
    #[test]
    fn updater_is_idempotent() {
        let (a, b, c) = (test_key(1), test_key(2), test_key(3));
        let text = format!(
            "tr(musig({},{})/<0;1>/*,pk(musig({},{})/<0;1>/*))",
            a.text, b.text, a.text, c.text
        );
        let definite = derive(&text, 0, 6);

        let mut psbt = psbt_paying(definite.script_pubkey());
        update_input(&mut psbt, 0, &definite).unwrap();
        let once = psbt.inputs[0].clone();
        update_input(&mut psbt, 0, &definite).unwrap();

        assert_eq!(psbt.inputs[0], once);
        assert_eq!(musig_input_participants_all(&once).unwrap().len(), 2);
        assert_eq!(once.tap_key_origins[&xonly(a.key)].0.len(), 1);
    }

    #[cfg(feature = "hashcover")]
    const SHRINCS_KEY: [u8; 48] = [9; 48];

    /// The origin of C's SHRINCS key at receive index 3.
    #[cfg(feature = "hashcover")]
    fn shrincs_origin(c: &TestKey) -> KeySource {
        (
            c.fingerprint,
            DerivationPath::from_str("m/87'/1'/0'/2/0/3").unwrap(),
        )
    }

    /// `mr({pk(musig(A,B)),and_v(v:shrincs(C),pk(C))})` at receive index 3, C's SHRINCS
    /// key `SHRINCS_KEY`.
    #[cfg(feature = "hashcover")]
    fn mr_definite(a: &TestKey, b: &TestKey, c: &TestKey) -> WalletDefiniteDescriptor {
        let text = format!(
            "mr({{pk(musig({},{})/<0;1>/*),and_v(v:shrincs([{}/87'/1'/0'/2]<0;1>/*),pk({}/<0;1>/*))}})",
            a.text, b.text, c.fingerprint, c.text
        );
        let table = BTreeMap::from([(
            shrincs_origin(c),
            ShrincsPublicKey::from_byte_array(SHRINCS_KEY),
        )]);
        Descriptor::from_str(&text)
            .unwrap()
            .into_miniscript()
            .unwrap()
            .single_paths()
            .unwrap()[0]
            .derive_at_with(3, &table)
            .unwrap()
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_input_and_output_carry_leaf_key_origins() {
        let (a, b, c) = (test_key(1), test_key(2), test_key(3));
        let definite = mr_definite(&a, &b, &c);
        let miniscript::Descriptor::Mr(mr) = &definite else {
            panic!("not an mr() descriptor");
        };
        let leaf_hashes: Vec<TapLeafHash> = mr
            .iter_scripts()
            .map(|(_, ms)| TapLeafHash::from_script(&ms.encode(), LeafVersion::TapScript))
            .collect();
        let aggregate = mr
            .iter_scripts()
            .flat_map(|(_, ms)| ms.iter_pk())
            .find_map(|key| key.as_musig().cloned())
            .unwrap();

        let mut psbt = psbt_paying(definite.script_pubkey());
        update_input(&mut psbt, 0, &definite).unwrap();
        update_output(&mut psbt, 0, &definite).unwrap();
        let (input, output) = (&psbt.inputs[0], &psbt.outputs[0]);

        for origins in [&input.tap_key_origins, &output.tap_key_origins] {
            assert_eq!(origins.len(), 4);
            assert_eq!(
                origins[&xonly(aggregate.key())],
                (vec![leaf_hashes[0]], aggregate.origin().unwrap().clone())
            );
            for key in [&a, &b] {
                assert_eq!(
                    origins[&xonly(key.key)],
                    (vec![leaf_hashes[0]], key.origin())
                );
            }
            assert_eq!(
                origins[&xonly(c.child(0, 3))],
                (vec![leaf_hashes[1]], c.child_origin(0, 3))
            );
        }
        let participants = MusigParticipants {
            aggregate: aggregate.aggregate(),
            participants: key_sorted(&[a.key, b.key]),
        };
        assert_eq!(
            musig_input_participants_all(input).unwrap(),
            vec![participants.clone()]
        );
        assert_eq!(
            musig_output_participants(output).unwrap(),
            vec![participants]
        );
        assert!(input.tap_internal_key.is_none());
        assert!(input.tap_merkle_root.is_none());
        assert!(input.tap_scripts.is_empty());
        assert!(output.tap_internal_key.is_none());
        assert!(output.tap_tree.is_none());
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_input_carries_leaf_scripts_and_shrincs_derivations() {
        let (a, b, c) = (test_key(1), test_key(2), test_key(3));
        let definite = mr_definite(&a, &b, &c);
        let miniscript::Descriptor::Mr(mr) = &definite else {
            panic!("not an mr() descriptor");
        };
        let leaf_hashes: Vec<TapLeafHash> = mr
            .iter_scripts()
            .map(|(_, ms)| TapLeafHash::from_script(&ms.encode(), LeafVersion::TapScript))
            .collect();

        let mut psbt = psbt_paying(definite.script_pubkey());
        update_input(&mut psbt, 0, &definite).unwrap();
        let once = psbt.inputs[0].clone();
        update_input(&mut psbt, 0, &definite).unwrap();
        let input = &psbt.inputs[0];
        assert_eq!(*input, once);

        let leaves = p2mr_input_leaf_scripts(input).unwrap();
        assert_eq!(leaves.len(), 2);
        for leaf in &leaves {
            // The control byte with the parity bit, and the sibling leaf.
            assert_eq!(leaf.control_block.serialize().len(), 33);
            assert_eq!(leaf.control_block.serialize()[0], 0xc1);
            assert_eq!(
                leaf.control_block.merkle_root(leaf.leaf_hash()),
                mr.merkle_root()
            );
        }
        let mut hashes: Vec<TapLeafHash> = leaves.iter().map(P2mrLeafScript::leaf_hash).collect();
        hashes.sort();
        let mut expected = leaf_hashes.clone();
        expected.sort();
        assert_eq!(hashes, expected);

        assert_eq!(
            shrincs_input_derivations(input).unwrap(),
            BTreeMap::from([(
                SHRINCS_KEY,
                ShrincsDerivation {
                    leaf_hashes: vec![leaf_hashes[1]],
                    key_source: shrincs_origin(&c),
                }
            )])
        );
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_output_carries_its_tree_and_shrincs_derivations() {
        let (a, b, c) = (test_key(1), test_key(2), test_key(3));
        let definite = mr_definite(&a, &b, &c);
        let miniscript::Descriptor::Mr(mr) = &definite else {
            panic!("not an mr() descriptor");
        };
        let scripts: Vec<ScriptBuf> = mr.iter_scripts().map(|(_, ms)| ms.encode()).collect();

        let mut psbt = psbt_paying(definite.script_pubkey());
        update_output(&mut psbt, 0, &definite).unwrap();
        let once = psbt.outputs[0].clone();
        update_output(&mut psbt, 0, &definite).unwrap();
        let output = &psbt.outputs[0];
        assert_eq!(*output, once);

        let tree = p2mr_output_tree(output).unwrap().unwrap();
        assert_eq!(tree.root_hash(), mr.merkle_root());
        // The builder orders siblings by hash, as for a tr() tree.
        let mut leaves: Vec<(u8, ScriptBuf)> = tree
            .script_leaves()
            .map(|leaf| (leaf.merkle_branch().len() as u8, leaf.script().to_owned()))
            .collect();
        leaves.sort();
        let mut expected = vec![(1, scripts[0].clone()), (1, scripts[1].clone())];
        expected.sort();
        assert_eq!(leaves, expected);

        let backed = TapLeafHash::from_script(&scripts[1], LeafVersion::TapScript);
        assert_eq!(
            shrincs_output_derivations(output).unwrap(),
            BTreeMap::from([(
                SHRINCS_KEY,
                ShrincsDerivation {
                    leaf_hashes: vec![backed],
                    key_source: shrincs_origin(&c),
                }
            )])
        );
    }
}
