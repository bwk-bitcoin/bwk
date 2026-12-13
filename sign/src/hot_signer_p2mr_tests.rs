use std::{collections::BTreeMap, str::FromStr};

use bwk_descriptor::{
    descriptor::Descriptor,
    updater::update_input,
    wallet::{WalletDefiniteDescriptor, WalletDescriptor, WalletDescriptorExt},
};
use bwk_keys::shrincs::{bdk::BdkShrincs, ShrincsBackend, ShrincsPublicKey as BackendPublicKey};
use bwk_psbt::{
    p2mr::{
        p2mr_sighash, remove_p2mr_input_leaf_scripts, set_p2mr_input_leaf_script, KeyVersion,
        P2mrControlBlock, P2mrLeafScript,
    },
    shrincs::{
        remove_shrincs_input_derivations, set_shrincs_input_derivation, set_shrincs_input_sig,
        shrincs_input_sigs, ShrincsDerivation, ShrincsSignature,
    },
};
use bwk_utils::test::{random_output, txid};
use miniscript::{
    bitcoin::{
        absolute::{Height, LockTime},
        bip32::{DerivationPath, KeySource, Xpriv},
        hashes::Hash,
        psbt::Input,
        secp256k1::{Message, Secp256k1},
        sighash::{Prevouts, SighashCache},
        taproot::{LeafVersion, TapLeafHash, TapNodeHash, TaprootMerkleBranch},
        transaction::Version,
        Amount, Network, OutPoint, Psbt, ScriptBuf, Sequence, TapSighashType, Transaction, TxIn,
        TxOut, Witness, XOnlyPublicKey,
    },
    ShrincsPublicKey,
};

use crate::{
    error::Error,
    hot_signer::HotSigner,
    musig::{aggregate_partial_sigs, slot_infos},
    p2mr::finalize_p2mr_input,
    shrincs_table::{issue_keys, ShrincsIssuance},
};

const MNEMONIC_A: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const MNEMONIC_B: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";
const COSIGNER_PATH: &str = "m/87'/1'/0'/2";
const PLAIN_PATH: &str = "m/86'/1'/0'";
const RECOVERY_PATH: &str = "m/86'/1'/1'";
const INDEX: u32 = 3;

// Leaf positions, in the order of `Mr::iter_scripts`.
const MUSIG: usize = 0;
const MULTI_A: usize = 1;
const SHRINCS_MUSIG: usize = 2;
const SHRINCS_MULTI_A: usize = 3;
const SHRINCS_RECOVERY: usize = 4;

fn signer(mnemonic: &str) -> HotSigner {
    HotSigner::new_from_mnemonics(Network::Regtest, mnemonic).unwrap()
}

fn xpub(signer: &HotSigner, path: &str) -> String {
    signer
        .xpub(&DerivationPath::from_str(path).unwrap())
        .to_string()
}

fn shrincs_key(signer: &HotSigner) -> String {
    format!("[{}/87'/1'/0'/2]<0;1>/*", signer.fingerprint())
}

/// The musig leaf, its multisig backup, both backed by SHRINCS keys, and a recovery
/// leaf of `a` backed by its SHRINCS key.
fn wallet(a: &HotSigner, b: &HotSigner) -> WalletDescriptor {
    let musig = format!(
        "pk(musig({},{})/<0;1>/*)",
        xpub(a, COSIGNER_PATH),
        xpub(b, COSIGNER_PATH)
    );
    let multi_a = format!(
        "multi_a(2,{}/<0;1>/*,{}/<0;1>/*)",
        xpub(a, PLAIN_PATH),
        xpub(b, PLAIN_PATH)
    );
    let shrincs = format!("multi_shrincs(2,{},{})", shrincs_key(a), shrincs_key(b));
    let text = format!(
        "mr({{{{{musig},{multi_a}}},{{and_v(v:{shrincs},{musig}),{{and_v(v:{shrincs},{multi_a}),and_v(v:shrincs({}),pk({}/<0;1>/*))}}}}}})",
        shrincs_key(a),
        xpub(a, RECOVERY_PATH)
    );
    Descriptor::from_str(&text)
        .unwrap()
        .into_miniscript()
        .unwrap()
}

/// The SHRINCS keys `signers` issue for receive index `index`.
fn key_table(signers: &[&HotSigner], index: u32) -> BTreeMap<KeySource, ShrincsPublicKey> {
    let mut table = BTreeMap::new();
    for signer in signers {
        let issuance = ShrincsIssuance {
            fingerprint: signer.fingerprint(),
            path: DerivationPath::from_str(COSIGNER_PATH).unwrap(),
            leg: 0,
            start: index,
            end: index,
        };
        let keys = signer.issue_shrincs_keys(&BdkShrincs, &issuance).unwrap();
        table.extend(issuance.origins().zip(keys));
    }
    table
}

fn definite(
    d: &WalletDescriptor,
    table: &BTreeMap<KeySource, ShrincsPublicKey>,
) -> WalletDefiniteDescriptor {
    d.single_paths().unwrap()[0]
        .derive_at_with(INDEX, table)
        .unwrap()
}

/// A PSBT spending the receive output at `INDEX`, filled by the updater, asking for
/// the leaves at `leaves`, with the SHRINCS derivation of every key.
fn spend_psbt(definite: &WalletDefiniteDescriptor, leaves: &[usize]) -> Psbt {
    let tx = Transaction {
        version: Version(2),
        lock_time: LockTime::Blocks(Height::ZERO),
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: txid(),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ZERO,
            witness: Witness::new(),
        }],
        output: vec![random_output()],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    psbt.inputs[0].witness_utxo = Some(TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: definite.script_pubkey(),
    });
    update_input(&mut psbt, 0, definite).unwrap();
    // update_input writes every leaf, the signer must only see the requested ones.
    remove_p2mr_input_leaf_scripts(&mut psbt.inputs[0]);
    remove_shrincs_input_derivations(&mut psbt.inputs[0]);
    add_p2mr_fields(&mut psbt.inputs[0], definite, leaves);
    psbt
}

fn add_p2mr_fields(input: &mut Input, definite: &WalletDefiniteDescriptor, leaves: &[usize]) {
    let miniscript::Descriptor::Mr(mr) = definite else {
        panic!("not an mr() descriptor");
    };
    let mut derivations: BTreeMap<ShrincsPublicKey, ShrincsDerivation> = BTreeMap::new();
    for (position, ((_, ms), (script, control_block))) in
        mr.iter_scripts().zip(mr.control_blocks()).enumerate()
    {
        let leaf_hash = TapLeafHash::from_script(&script, LeafVersion::TapScript);
        if leaves.contains(&position) {
            let leaf = P2mrLeafScript {
                control_block: P2mrControlBlock {
                    leaf_version: control_block.leaf_version,
                    merkle_branch: control_block.merkle_branch,
                },
                script,
            };
            set_p2mr_input_leaf_script(input, &leaf);
        }
        for key in ms.iter_shrincs() {
            derivations
                .entry(key.key)
                .or_insert_with(|| ShrincsDerivation {
                    leaf_hashes: Vec::new(),
                    key_source: key.origin.clone(),
                })
                .leaf_hashes
                .push(leaf_hash);
        }
    }
    for (key, derivation) in derivations {
        set_shrincs_input_derivation(input, key.to_byte_array(), &derivation);
    }
}

fn leaf_hash(definite: &WalletDefiniteDescriptor, position: usize) -> TapLeafHash {
    let miniscript::Descriptor::Mr(mr) = definite else {
        panic!("not an mr() descriptor");
    };
    let (script, _) = &mr.control_blocks()[position];
    TapLeafHash::from_script(script, LeafVersion::TapScript)
}

fn sighash(psbt: &Psbt, leaf_hash: TapLeafHash, key_version: KeyVersion) -> [u8; 32] {
    let prevouts = [psbt.inputs[0].witness_utxo.clone().unwrap()];
    p2mr_sighash(
        &mut SighashCache::new(&psbt.unsigned_tx),
        0,
        &Prevouts::All(&prevouts),
        None,
        (leaf_hash, u32::MAX),
        TapSighashType::Default,
        key_version,
    )
    .unwrap()
    .to_byte_array()
}

/// The (key, leaf) of every BIP-340 signature, each checked against its message.
fn verified_secp_sigs(psbt: &Psbt) -> Vec<(XOnlyPublicKey, TapLeafHash)> {
    let secp = Secp256k1::verification_only();
    psbt.inputs[0]
        .tap_script_sigs
        .iter()
        .map(|((key, leaf_hash), signature)| {
            let message = Message::from_digest(sighash(psbt, *leaf_hash, KeyVersion::Bip340));
            secp.verify_schnorr(&signature.signature, &message, key)
                .unwrap();
            (*key, *leaf_hash)
        })
        .collect()
}

/// The (key, leaf, signature length) of every SHRINCS signature, each checked against
/// its message.
fn verified_shrincs_sigs(psbt: &Psbt) -> Vec<(ShrincsPublicKey, TapLeafHash, usize)> {
    shrincs_input_sigs(&psbt.inputs[0])
        .unwrap()
        .into_iter()
        .map(|((key, leaf_hash), signature)| {
            let message = sighash(psbt, leaf_hash, KeyVersion::Shrincs);
            assert!(BdkShrincs.verify(&BackendPublicKey(key), &message, signature.signature()));
            (
                ShrincsPublicKey::from_byte_array(key),
                leaf_hash,
                signature.signature().len(),
            )
        })
        .collect()
}

fn plain_key(signer: &HotSigner, path: &str) -> XOnlyPublicKey {
    signer
        .public_key_at(
            &DerivationPath::from_str(path)
                .unwrap()
                .child(0.into())
                .child(INDEX.into()),
        )
        .x_only_public_key()
        .0
}

fn table_key(
    signer: &HotSigner,
    table: &BTreeMap<KeySource, ShrincsPublicKey>,
) -> ShrincsPublicKey {
    let path = DerivationPath::from_str(COSIGNER_PATH)
        .unwrap()
        .child(0.into())
        .child(INDEX.into());
    table[&(signer.fingerprint(), path)]
}

struct Setup {
    a: HotSigner,
    b: HotSigner,
    d: WalletDescriptor,
    table: BTreeMap<KeySource, ShrincsPublicKey>,
    definite: WalletDefiniteDescriptor,
}

fn setup() -> Setup {
    setup_with(signer(MNEMONIC_A), signer(MNEMONIC_B))
}

fn setup_with(a: HotSigner, b: HotSigner) -> Setup {
    let d = wallet(&a, &b);
    let table = key_table(&[&a, &b], INDEX);
    let definite = definite(&d, &table);
    Setup {
        a,
        b,
        d,
        table,
        definite,
    }
}

#[test]
fn multi_a_leaf_gets_a_signature_of_each_signer() {
    let s = setup();
    let mut psbt = spend_psbt(&s.definite, &[MULTI_A]);
    s.a.inner_sign(&mut psbt, &s.d).unwrap();
    s.b.inner_sign(&mut psbt, &s.d).unwrap();
    let leaf = leaf_hash(&s.definite, MULTI_A);
    let mut expected = vec![
        (plain_key(&s.a, PLAIN_PATH), leaf),
        (plain_key(&s.b, PLAIN_PATH), leaf),
    ];
    expected.sort();
    assert_eq!(verified_secp_sigs(&psbt), expected);
    assert!(verified_shrincs_sigs(&psbt).is_empty());
}

#[test]
fn shrincs_signs_statelessly() {
    let s = setup();
    let mut psbt = spend_psbt(&s.definite, &[SHRINCS_MULTI_A]);
    s.a.inner_sign(&mut psbt, &s.d).unwrap();
    s.b.inner_sign(&mut psbt, &s.d).unwrap();

    let leaf = leaf_hash(&s.definite, SHRINCS_MULTI_A);
    assert_eq!(verified_secp_sigs(&psbt).len(), 2);
    let mut expected = vec![
        (table_key(&s.a, &s.table), leaf, 5777),
        (table_key(&s.b, &s.table), leaf, 5777),
    ];
    expected.sort();
    assert_eq!(verified_shrincs_sigs(&psbt), expected);

    // A leaf already signed is not signed again.
    let signed = psbt.clone();
    s.a.inner_sign(&mut psbt, &s.d).unwrap();
    assert_eq!(psbt, signed);
}

#[test]
fn recovery_leaf_signs_with_one_signer() {
    let s = setup();
    let mut psbt = spend_psbt(&s.definite, &[SHRINCS_RECOVERY]);
    s.a.inner_sign(&mut psbt, &s.d).unwrap();
    let leaf = leaf_hash(&s.definite, SHRINCS_RECOVERY);
    assert_eq!(
        verified_secp_sigs(&psbt),
        vec![(plain_key(&s.a, RECOVERY_PATH), leaf)]
    );
    assert_eq!(
        verified_shrincs_sigs(&psbt),
        vec![(table_key(&s.a, &s.table), leaf, 5777)]
    );
    assert_eq!(s.b.inner_sign(&mut psbt, &s.d), Err(Error::SigningInfo));
}

#[test]
fn passphrase_signer_issues_and_signs_shrincs() {
    let a = HotSigner::new_from_mnemonics_with_passphrase(Network::Regtest, MNEMONIC_A, "TREZOR")
        .unwrap();
    assert_ne!(a.fingerprint(), signer(MNEMONIC_A).fingerprint());
    assert!(a.to_json().is_none());
    let s = setup_with(a, signer(MNEMONIC_B));

    let seed = bip39::Mnemonic::from_str(MNEMONIC_A)
        .unwrap()
        .to_seed("TREZOR");
    let issuance = ShrincsIssuance {
        fingerprint: s.a.fingerprint(),
        path: DerivationPath::from_str(COSIGNER_PATH).unwrap(),
        leg: 0,
        start: INDEX,
        end: INDEX,
    };
    assert_eq!(
        issue_keys(&seed, &BdkShrincs, &issuance).unwrap(),
        vec![table_key(&s.a, &s.table)]
    );

    let mut psbt = spend_psbt(&s.definite, &[SHRINCS_RECOVERY]);
    s.a.inner_sign(&mut psbt, &s.d).unwrap();
    let leaf = leaf_hash(&s.definite, SHRINCS_RECOVERY);
    assert_eq!(
        verified_shrincs_sigs(&psbt),
        vec![(table_key(&s.a, &s.table), leaf, 5777)]
    );
}

#[test]
fn shrincs_key_the_signer_does_not_derive_is_refused() {
    let s = setup();
    let mut table = s.table.clone();
    let path = DerivationPath::from_str(COSIGNER_PATH)
        .unwrap()
        .child(0.into())
        .child(INDEX.into());
    table.insert(
        (s.a.fingerprint(), path),
        ShrincsPublicKey::from_byte_array([9; 48]),
    );
    let mut psbt = spend_psbt(&definite(&s.d, &table), &[SHRINCS_RECOVERY]);
    let before = psbt.clone();
    assert_eq!(
        s.a.inner_sign(&mut psbt, &s.d),
        Err(Error::ShrincsKeyMismatch)
    );
    assert_eq!(psbt, before);
}

#[test]
fn leaf_outside_the_spent_output_is_refused() {
    let s = setup();
    let mut psbt = spend_psbt(&s.definite, &[MULTI_A]);
    let foreign = P2mrLeafScript {
        control_block: P2mrControlBlock {
            leaf_version: LeafVersion::TapScript,
            merkle_branch: TaprootMerkleBranch::try_from(vec![TapNodeHash::from_byte_array(
                [7; 32],
            )])
            .unwrap(),
        },
        script: ScriptBuf::from_bytes(vec![0x51]),
    };
    set_p2mr_input_leaf_script(&mut psbt.inputs[0], &foreign);
    let before = psbt.clone();
    assert_eq!(s.a.inner_sign(&mut psbt, &s.d), Err(Error::P2mrLeaf));
    assert_eq!(psbt, before);
}

#[test]
fn signer_without_mnemonic_cannot_sign_shrincs() {
    let s = setup();
    let seed = bip39::Mnemonic::from_str(MNEMONIC_A).unwrap().to_seed("");
    let xpriv_signer = HotSigner::new_from_xpriv(
        Network::Regtest,
        Xpriv::new_master(Network::Regtest, &seed).unwrap(),
    );
    let mut psbt = spend_psbt(&s.definite, &[SHRINCS_RECOVERY]);
    let before = psbt.clone();
    assert_eq!(
        xpriv_signer.inner_sign(&mut psbt, &s.d),
        Err(Error::ShrincsSeed)
    );
    assert_eq!(psbt, before);
}

/// Both MuSig2 rounds of `a` and `b`, then the aggregation; the aggregate key signed for.
fn musig_rounds(psbt: &mut Psbt, s: &Setup) -> XOnlyPublicKey {
    s.a.inner_sign(psbt, &s.d).unwrap();
    s.b.inner_sign(psbt, &s.d).unwrap();
    s.a.inner_sign(psbt, &s.d).unwrap();
    s.b.inner_sign(psbt, &s.d).unwrap();
    let aggregate = slot_infos(psbt, &s.d).unwrap()[0].slot.aggregate;
    assert_eq!(aggregate_partial_sigs(psbt, &s.d), Ok(1));
    aggregate.x_only_public_key().0
}

#[test]
fn musig_leaf_signs_in_two_rounds() {
    let s = setup();
    let mut psbt = spend_psbt(&s.definite, &[MUSIG]);
    let leaf = leaf_hash(&s.definite, MUSIG);
    assert_eq!(
        slot_infos(&psbt, &s.d)
            .unwrap()
            .iter()
            .map(|info| info.slot.leaf_hash)
            .collect::<Vec<_>>(),
        vec![Some(leaf), Some(leaf)]
    );
    let aggregate = musig_rounds(&mut psbt, &s);
    assert_eq!(verified_secp_sigs(&psbt), vec![(aggregate, leaf)]);
    assert!(verified_shrincs_sigs(&psbt).is_empty());
}

#[test]
fn shrincs_musig_leaf_gets_both_kinds_of_signatures() {
    let s = setup();
    let mut psbt = spend_psbt(&s.definite, &[SHRINCS_MUSIG]);
    let aggregate = musig_rounds(&mut psbt, &s);
    let leaf = leaf_hash(&s.definite, SHRINCS_MUSIG);
    assert_eq!(verified_secp_sigs(&psbt), vec![(aggregate, leaf)]);
    let mut expected = vec![
        (table_key(&s.a, &s.table), leaf, 5777),
        (table_key(&s.b, &s.table), leaf, 5777),
    ];
    expected.sort();
    assert_eq!(verified_shrincs_sigs(&psbt), expected);
}

#[test]
fn musig_slots_follow_the_requested_leaves() {
    let s = setup();
    let psbt = spend_psbt(&s.definite, &[MULTI_A, SHRINCS_RECOVERY]);
    assert!(slot_infos(&psbt, &s.d).unwrap().is_empty());
    let mut psbt = spend_psbt(&s.definite, &[MUSIG]);
    set_p2mr_input_leaf_script(
        &mut psbt.inputs[0],
        &P2mrLeafScript {
            control_block: P2mrControlBlock {
                leaf_version: LeafVersion::TapScript,
                merkle_branch: TaprootMerkleBranch::try_from(vec![TapNodeHash::from_byte_array(
                    [7; 32],
                )])
                .unwrap(),
            },
            script: ScriptBuf::from_bytes(vec![0x51]),
        },
    );
    assert!(matches!(slot_infos(&psbt, &s.d), Err(Error::P2mrLeaf)));
}

/// The leaf script and control block of the leaf at `position`.
fn leaf_script(definite: &WalletDefiniteDescriptor, position: usize) -> (Vec<u8>, Vec<u8>) {
    let miniscript::Descriptor::Mr(mr) = definite else {
        panic!("not an mr() descriptor");
    };
    let (script, control_block) = &mr.control_blocks()[position];
    (script.to_bytes(), control_block.serialize())
}

fn secp_sig(psbt: &Psbt, key: XOnlyPublicKey, leaf_hash: TapLeafHash) -> Vec<u8> {
    psbt.inputs[0].tap_script_sigs[&(key, leaf_hash)].to_vec()
}

fn shrincs_sig(psbt: &Psbt, key: ShrincsPublicKey, leaf_hash: TapLeafHash) -> Vec<u8> {
    shrincs_input_sigs(&psbt.inputs[0]).unwrap()[&(key.to_byte_array(), leaf_hash)].to_vec()
}

/// The witness `a` finalizes `psbt` with; every other field of the input is dropped.
fn finalized_witness(psbt: &Psbt, s: &Setup) -> Vec<Vec<u8>> {
    let mut finalized = psbt.clone();
    let tx = s.a.finalize(&mut finalized).unwrap();
    assert_eq!(
        finalized.inputs[0],
        Input {
            witness_utxo: psbt.inputs[0].witness_utxo.clone(),
            final_script_witness: Some(tx.input[0].witness.clone()),
            ..Default::default()
        }
    );
    tx.input[0].witness.to_vec()
}

/// The witness of the leaf at `position`: its satisfaction, then its script and control
/// block.
fn leaf_witness(
    definite: &WalletDefiniteDescriptor,
    position: usize,
    satisfaction: Vec<Vec<u8>>,
) -> Vec<Vec<u8>> {
    let (script, control_block) = leaf_script(definite, position);
    let mut witness = satisfaction;
    witness.push(script);
    witness.push(control_block);
    witness
}

#[test]
fn finalizer_picks_the_musig_leaf_among_every_signed_leaf() {
    let s = setup();
    let all = [
        MUSIG,
        MULTI_A,
        SHRINCS_MUSIG,
        SHRINCS_MULTI_A,
        SHRINCS_RECOVERY,
    ];
    let mut psbt = spend_psbt(&s.definite, &all);
    s.a.inner_sign(&mut psbt, &s.d).unwrap();
    s.b.inner_sign(&mut psbt, &s.d).unwrap();
    s.a.inner_sign(&mut psbt, &s.d).unwrap();
    s.b.inner_sign(&mut psbt, &s.d).unwrap();
    assert_eq!(aggregate_partial_sigs(&mut psbt, &s.d), Ok(2));
    // multi_a twice, the recovery key and both aggregates.
    assert_eq!(verified_secp_sigs(&psbt).len(), 7);
    // a in three leaves, b in two.
    assert_eq!(verified_shrincs_sigs(&psbt).len(), 5);

    let leaf = leaf_hash(&s.definite, MUSIG);
    let aggregate = slot_infos(&psbt, &s.d)
        .unwrap()
        .into_iter()
        .find(|info| info.slot.leaf_hash == Some(leaf))
        .unwrap()
        .slot
        .aggregate
        .x_only_public_key()
        .0;
    assert_eq!(
        finalized_witness(&psbt, &s),
        leaf_witness(&s.definite, MUSIG, vec![secp_sig(&psbt, aggregate, leaf)])
    );
}

#[test]
fn finalizes_through_the_multi_a_backup() {
    let s = setup();
    let mut psbt = spend_psbt(&s.definite, &[MULTI_A]);
    s.a.inner_sign(&mut psbt, &s.d).unwrap();
    s.b.inner_sign(&mut psbt, &s.d).unwrap();
    let leaf = leaf_hash(&s.definite, MULTI_A);
    let (key_a, key_b) = (plain_key(&s.a, PLAIN_PATH), plain_key(&s.b, PLAIN_PATH));
    assert_eq!(
        finalized_witness(&psbt, &s),
        leaf_witness(
            &s.definite,
            MULTI_A,
            vec![secp_sig(&psbt, key_b, leaf), secp_sig(&psbt, key_a, leaf)]
        )
    );
}

#[test]
fn finalizes_through_the_shrincs_and_musig_backup() {
    let s = setup();
    let mut psbt = spend_psbt(&s.definite, &[SHRINCS_MUSIG]);
    let aggregate = musig_rounds(&mut psbt, &s);
    let leaf = leaf_hash(&s.definite, SHRINCS_MUSIG);
    let witness = finalized_witness(&psbt, &s);
    assert_eq!(
        witness,
        leaf_witness(
            &s.definite,
            SHRINCS_MUSIG,
            vec![
                secp_sig(&psbt, aggregate, leaf),
                shrincs_sig(&psbt, table_key(&s.b, &s.table), leaf),
                shrincs_sig(&psbt, table_key(&s.a, &s.table), leaf),
            ]
        )
    );
    assert_eq!(
        witness[..3].iter().map(Vec::len).collect::<Vec<_>>(),
        vec![64, 5777, 5777]
    );
}

#[test]
fn finalizes_through_the_shrincs_and_multi_a_backup() {
    let s = setup();
    let mut psbt = spend_psbt(&s.definite, &[SHRINCS_MULTI_A]);
    s.a.inner_sign(&mut psbt, &s.d).unwrap();
    s.b.inner_sign(&mut psbt, &s.d).unwrap();
    let leaf = leaf_hash(&s.definite, SHRINCS_MULTI_A);
    let (key_a, key_b) = (plain_key(&s.a, PLAIN_PATH), plain_key(&s.b, PLAIN_PATH));
    assert_eq!(
        finalized_witness(&psbt, &s),
        leaf_witness(
            &s.definite,
            SHRINCS_MULTI_A,
            vec![
                secp_sig(&psbt, key_b, leaf),
                secp_sig(&psbt, key_a, leaf),
                shrincs_sig(&psbt, table_key(&s.b, &s.table), leaf),
                shrincs_sig(&psbt, table_key(&s.a, &s.table), leaf),
            ]
        )
    );
}

#[test]
fn finalizes_through_the_shrincs_recovery_leaf() {
    let s = setup();
    let mut psbt = spend_psbt(&s.definite, &[SHRINCS_RECOVERY]);
    s.a.inner_sign(&mut psbt, &s.d).unwrap();
    let leaf = leaf_hash(&s.definite, SHRINCS_RECOVERY);
    assert_eq!(
        finalized_witness(&psbt, &s),
        leaf_witness(
            &s.definite,
            SHRINCS_RECOVERY,
            vec![
                secp_sig(&psbt, plain_key(&s.a, RECOVERY_PATH), leaf),
                shrincs_sig(&psbt, table_key(&s.a, &s.table), leaf),
            ]
        )
    );
}

#[test]
fn finalizer_refuses_an_invalid_signature() {
    let s = setup();
    let mut psbt = spend_psbt(&s.definite, &[SHRINCS_RECOVERY]);
    s.a.inner_sign(&mut psbt, &s.d).unwrap();
    let leaf = leaf_hash(&s.definite, SHRINCS_RECOVERY);
    let key = table_key(&s.a, &s.table).to_byte_array();

    let mut forged_shrincs = psbt.clone();
    let mut signature = shrincs_sig(&psbt, table_key(&s.a, &s.table), leaf);
    signature[100] ^= 1;
    set_shrincs_input_sig(
        &mut forged_shrincs.inputs[0],
        key,
        leaf,
        &ShrincsSignature::from_slice(&signature).unwrap(),
    );
    let before = forged_shrincs.clone();
    assert_eq!(
        finalize_p2mr_input(&mut forged_shrincs, 0, &BdkShrincs),
        Err(Error::InvalidSignature)
    );
    assert_eq!(forged_shrincs, before);

    let mut forged_secp = psbt.clone();
    let recovery_key = plain_key(&s.a, RECOVERY_PATH);
    forged_secp.inputs[0]
        .tap_script_sigs
        .get_mut(&(recovery_key, leaf))
        .unwrap()
        .sighash_type = TapSighashType::All;
    assert_eq!(
        finalize_p2mr_input(&mut forged_secp, 0, &BdkShrincs),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn finalizer_refuses_an_unsatisfied_input() {
    let s = setup();
    let mut psbt = spend_psbt(&s.definite, &[MULTI_A]);
    s.a.inner_sign(&mut psbt, &s.d).unwrap();
    let before = psbt.clone();
    assert_eq!(
        finalize_p2mr_input(&mut psbt, 0, &BdkShrincs),
        Err(Error::P2mrSatisfaction)
    );
    assert_eq!(psbt, before);
}
