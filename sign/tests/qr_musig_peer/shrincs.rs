use std::str::FromStr;

use bip377::{
    backend::{rust_bitcoin::RustBitcoin, Backend},
    ll::{
        decode, encode_request, encode_response,
        request::{self, Descriptor as QrDescriptor, DescriptorBody, IssueShrincsKeys},
        response, types, Message, Request as QrRequest, RequestId as QrRequestId,
        Response as QrResponse, SignResponseKind,
    },
};
use bwk_descriptor::{
    derivator::ShrincsSpkDerivator,
    descriptor::Descriptor,
    updater::update_input,
    wallet::{WalletDefiniteDescriptor, WalletDescriptor, WalletDescriptorExt},
};
use bwk_psbt::{
    p2mr::{p2mr_input_leaf_scripts, remove_p2mr_input_leaf_scripts, set_p2mr_input_leaf_script},
    shrincs::{shrincs_input_derivations, shrincs_input_sigs},
};
use bwk_sign::{
    bwk_keys::shrincs::bdk::BdkShrincs,
    hot_signer::HotSigner,
    protocol::{Request, RequestId, Response},
    qr_musig::QrMusigPeer,
    qr_musig_host::{merge_signatures, QrMusigHost, QrMusigHostResponse},
    qr_shrincs::{accept_issued, issue_request, shrincs_key_entries, Error},
    shrincs_table::{ShrincsIssuance, ShrincsKeyRecord, ShrincsKeyTable},
};
use bwk_utils::test::{random_output, txid};
use miniscript::{
    bitcoin::{
        absolute::LockTime,
        bip32::{DerivationPath, Fingerprint},
        hashes::Hash,
        taproot::TapLeafHash,
        transaction::Version,
        Amount, Network, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    },
    ShrincsPublicKey,
};

use crate::{signer, signer_id, spend, Peer, TestStore};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const OTHER_MNEMONIC: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";
const STATELESS_SIGNATURE_LEN: usize = 5777;
const SHRINCS_PATH: &str = "m/87'/1'/0'/2";
const PLAIN_PATH: &str = "m/86'/1'/0'";
const RECOVERY_PATH: &str = "m/86'/1'/1'";

fn seeded_signer() -> HotSigner {
    HotSigner::new_from_mnemonics(Network::Regtest, MNEMONIC).unwrap()
}

fn path(path: &str) -> DerivationPath {
    DerivationPath::from_str(path).unwrap()
}

fn peer(signer: HotSigner) -> Peer {
    QrMusigPeer::from_store(
        signer,
        TestStore::open(&Default::default()),
        TestStore::open(&Default::default()),
    )
}

/// `mr({pk(plain),and_v(v:shrincs(key),pk(recovery))})` of `signer`.
fn wallet_text(signer: &HotSigner) -> String {
    format!(
        "mr({{pk({}/<0;1>/*),and_v(v:shrincs([{}/87'/1'/0'/2]<0;1>/*),pk({}/<0;1>/*))}})",
        signer.xpub(&path(PLAIN_PATH)),
        signer.fingerprint(),
        signer.xpub(&path(RECOVERY_PATH)),
    )
}

fn wallet(text: &str) -> WalletDescriptor {
    Descriptor::from_str(text)
        .unwrap()
        .into_miniscript()
        .unwrap()
}

fn descriptors(text: &str) -> Vec<QrDescriptor> {
    vec![QrDescriptor {
        alias: "shrincs".to_string(),
        descriptor: Some(DescriptorBody::Bip380(text.to_string())),
        proof: None,
    }]
}

type Table = ShrincsKeyTable<TestStore<Fingerprint, ShrincsKeyRecord>>;

fn table(text: &str) -> Table {
    let derivator = ShrincsSpkDerivator::new(wallet(text), Network::Regtest).unwrap();
    ShrincsKeyTable::from_store(&derivator, TestStore::open(&Default::default())).unwrap()
}

/// Sends `body` to `peer` over the wire, and its answer back.
fn exchange(peer: &mut Peer, body: request::Body) -> response::Body {
    let request = QrRequest {
        id: QrRequestId([3, 1]),
        body,
    };
    let Message::Request(request) = decode(&encode_request(&request).unwrap()).unwrap() else {
        panic!("not a request");
    };
    let response = peer.handle(request);
    let Message::Response(response) = decode(&encode_response(&response).unwrap()).unwrap() else {
        panic!("not a response");
    };
    assert_eq!(response.id, QrRequestId([3, 1]));
    response.body
}

fn issuance(signer: &HotSigner, leg: u32, start: u32, end: u32) -> ShrincsIssuance {
    ShrincsIssuance {
        fingerprint: signer.fingerprint(),
        path: path(SHRINCS_PATH),
        leg,
        start,
        end,
    }
}

fn error_of(response: &bip377::ll::Response) -> response::Error {
    let response::Body::Error(error) = &response.body else {
        panic!("not an error: {response:?}");
    };
    error.error
}

#[test]
fn seeded_peer_advertises_shrincs() {
    let answered = response::Capabilities::BIP380_DESCRIPTORS
        | response::Capabilities::BIP388_WALLET_POLICIES
        | response::Capabilities::MINISCRIPT_TAPROOT
        | response::Capabilities::MUSIG2
        | response::Capabilities::NONCE_CACHE
        | response::Capabilities::P2MR
        | response::Capabilities::SHRINCS;
    assert_eq!(
        peer(seeded_signer()).capabilities(),
        response::Capabilities(answered)
    );
}

#[test]
fn peer_without_a_seed_refuses_a_shrincs_descriptor() {
    let text = wallet_text(&seeded_signer());
    let mut peer = peer(signer(1));
    let registration = peer.handle(QrRequest {
        id: QrRequestId([1, 1]),
        body: request::Body::RegisterDescriptor(request::RegisterDescriptor {
            descriptor_alias: "shrincs".to_string(),
            descriptor: Some(DescriptorBody::Bip380(text.clone())),
        }),
    });
    assert_eq!(
        error_of(&registration),
        response::Error::UnsupportedOperation
    );
    let signing = peer.handle(QrRequest {
        id: QrRequestId([1, 2]),
        body: request::Body::Sign(request::Sign {
            descriptors: descriptors(&text),
            psbt: spend(&wallet(&text), &[]).serialize(),
            want_kind: None,
            accept_trimmed: false,
        }),
    });
    assert_eq!(error_of(&signing), response::Error::UnsupportedOperation);
}

#[test]
fn host_requires_p2mr_and_shrincs_for_an_mr_descriptor() {
    let a = seeded_signer();
    let text = wallet_text(&a);
    let psbt = spend(&wallet(&text), &[]);
    let mut host = QrMusigHost::from_store(TestStore::open(&Default::default()));
    let request = |host: &mut QrMusigHost<_>, capabilities| {
        host.two_round_request(
            signer_id(),
            response::Capabilities(capabilities),
            QrRequestId([2, 1]),
            descriptors(&text),
            &psbt,
            None,
        )
        .map(|_| ())
        .map_err(|error| error.to_string())
    };
    let refused = Err("QR MuSig host: peer does not advertise the capability".to_string());
    let musig = response::Capabilities::MUSIG2;
    assert_eq!(request(&mut host, musig), refused);
    assert_eq!(
        request(&mut host, musig | response::Capabilities::P2MR),
        refused
    );
    assert_eq!(
        request(
            &mut host,
            musig | response::Capabilities::P2MR | response::Capabilities::SHRINCS
        ),
        Ok(())
    );
}

/// A two-round request for `text` to a signer advertising `capabilities`.
fn two_round(text: &str, capabilities: u32) -> Result<(), String> {
    let mut host = QrMusigHost::from_store(TestStore::open(&Default::default()));
    host.two_round_request(
        signer_id(),
        response::Capabilities(capabilities),
        QrRequestId([2, 2]),
        descriptors(text),
        &spend(&wallet(text), &[]),
        None,
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

#[test]
fn host_asks_musig2_only_of_an_mr_descriptor_with_a_musig_key() {
    let a = seeded_signer();
    let plain = a.xpub(&path(PLAIN_PATH));
    let recovery = a.xpub(&path(RECOVERY_PATH));
    let shrincs = format!("[{}/87'/1'/0'/2]<0;1>/*", a.fingerprint());
    let backup =
        format!("and_v(v:shrincs({shrincs}),multi_a(2,{plain}/<2;3>/*,{recovery}/<2;3>/*))");
    let multi_a = format!("mr({{multi_a(1,{plain}/<0;1>/*,{recovery}/<0;1>/*),{backup}}})");
    let musig = format!("mr({{pk(musig({plain},{recovery})/<0;1>/*),{backup}}})");
    let refused = Err("QR MuSig host: peer does not advertise the capability".to_string());
    let p2mr_shrincs = response::Capabilities::P2MR | response::Capabilities::SHRINCS;

    assert_eq!(two_round(&multi_a, p2mr_shrincs), Ok(()));
    assert_eq!(two_round(&musig, p2mr_shrincs), refused);
    assert_eq!(
        two_round(&musig, p2mr_shrincs | response::Capabilities::MUSIG2),
        Ok(())
    );
    assert_eq!(two_round(&multi_a, response::Capabilities::P2MR), refused);
}

#[test]
fn key_issuance_round_trip_fills_the_table() {
    let a = seeded_signer();
    let text = wallet_text(&a);
    let mut peer = peer(seeded_signer());
    let mut table = table(&text);
    assert!(!table.ready(0, 0).unwrap());

    let issuances = table.issuances(a.fingerprint(), 0, 0, 2).unwrap();
    assert_eq!(issuances, vec![issuance(&a, 0, 0, 2)]);
    let request = issue_request(
        peer.capabilities(),
        &issuances[0],
        Some(descriptors(&text).remove(0)),
    )
    .unwrap();
    assert_eq!(
        request.derivation_path,
        types::DerivationPath(vec![0x8000_0057, 0x8000_0001, 0x8000_0000, 2])
    );
    assert_eq!((request.leg, request.start, request.end), (0, 0, Some(2)));
    let answer = exchange(&mut peer, request::Body::IssueShrincsKeys(request));
    accept_issued(&mut table, &issuances[0], &answer).unwrap();

    let expected = a.issue_shrincs_keys(&BdkShrincs, &issuances[0]).unwrap();
    assert_eq!(expected.len(), 3);
    for (origin, key) in issuances[0].origins().zip(&expected) {
        assert_eq!(table.key(&origin), Some(*key));
    }
    assert_ne!(expected[0], expected[1]);
    assert!(table.ready(0, 0).unwrap());
    assert!(table.ready(0, 2).unwrap());
    assert!(!table.ready(0, 3).unwrap());
    assert!(!table.ready(1, 0).unwrap());
}

#[test]
fn key_issuance_refusals() {
    let a = seeded_signer();
    let text = wallet_text(&a);
    let issue = |peer: &mut Peer, request: IssueShrincsKeys| {
        let response = peer.handle(QrRequest {
            id: QrRequestId([4, 1]),
            body: request::Body::IssueShrincsKeys(request),
        });
        error_of(&response)
    };
    let request = |derivation_path: &str, leg: u32, start: u32| IssueShrincsKeys {
        descriptor: Some(descriptors(&text).remove(0)),
        derivation_path: RustBitcoin::to_ll_path(&path(derivation_path)),
        leg,
        start,
        end: None,
    };

    let mut unseeded = peer(signer(1));
    assert_eq!(
        issue(&mut unseeded, request(SHRINCS_PATH, 0, 0)),
        response::Error::UnsupportedOperation
    );
    let mut peer = peer(seeded_signer());
    for refused in [
        request("m/87'/1'/0'/3", 0, 0),
        request(SHRINCS_PATH, 2, 0),
        request(SHRINCS_PATH, 0, 1 << 31),
    ] {
        assert_eq!(issue(&mut peer, refused), response::Error::MalformedRequest);
    }

    let without_shrincs =
        response::Capabilities(response::Capabilities::P2MR | response::Capabilities::MUSIG2);
    assert_eq!(
        issue_request(without_shrincs, &issuance(&a, 0, 0, 1), None)
            .unwrap_err()
            .to_string(),
        "QR SHRINCS: peer does not advertise SHRINCS"
    );
    assert_eq!(
        issue_request(peer.capabilities(), &issuance(&a, 0, 2, 1), None)
            .unwrap_err()
            .to_string(),
        "SHRINCS key table: SHRINCS issuance start after its end"
    );
}

/// The answer of a signer issuing `keys`.
fn issued(keys: &[ShrincsPublicKey]) -> response::Body {
    response::Body::ShrincsKeysIssued(response::ShrincsKeysIssued {
        keys: keys
            .iter()
            .map(|key| types::ShrincsKey(key.to_byte_array()))
            .collect(),
    })
}

#[test]
fn coordinator_merges_a_partial_issuance_and_asks_the_rest() {
    let a = seeded_signer();
    let text = wallet_text(&a);
    let mut table = table(&text);
    let asked = issuance(&a, 0, 0, 3);
    let keys = a.issue_shrincs_keys(&BdkShrincs, &asked).unwrap();

    accept_issued(&mut table, &asked, &issued(&keys[..1])).unwrap();
    assert_eq!(table.key(&asked.origin(0)), Some(keys[0]));
    assert_eq!(table.key(&asked.origin(1)), None);
    let rest = table.refill(0, 0, 4, 4).unwrap();
    assert_eq!(rest, vec![issuance(&a, 0, 1, 3)]);

    accept_issued(&mut table, &rest[0], &issued(&keys[1..])).unwrap();
    assert!(table.ready(0, 3).unwrap());
    assert!(table.refill(0, 0, 4, 4).unwrap().is_empty());
}

#[test]
fn coordinator_refuses_an_empty_or_oversized_issuance() {
    let a = seeded_signer();
    let text = wallet_text(&a);
    let mut table = table(&text);
    let asked = issuance(&a, 0, 0, 1);
    let keys = a
        .issue_shrincs_keys(&BdkShrincs, &issuance(&a, 0, 0, 2))
        .unwrap();
    for answer in [issued(&[]), issued(&keys)] {
        assert_eq!(
            accept_issued(&mut table, &asked, &answer)
                .unwrap_err()
                .to_string(),
            "SHRINCS key table: issued key count does not fit the request"
        );
    }
    assert_eq!(table.key(&asked.origin(0)), None);
}

#[test]
fn coordinator_surfaces_a_refused_issuance() {
    let a = seeded_signer();
    let text = wallet_text(&a);
    let mut table = table(&text);
    let asked = issuance(&a, 0, 0, 1);
    let mut unseeded = peer(signer(1));
    let request = issue_request(
        response::Capabilities(response::Capabilities::P2MR | response::Capabilities::SHRINCS),
        &asked,
        None,
    )
    .unwrap();
    let answer = exchange(&mut unseeded, request::Body::IssueShrincsKeys(request));
    assert!(matches!(
        accept_issued(&mut table, &asked, &answer),
        Err(Error::Refused {
            error: response::Error::UnsupportedOperation,
            ..
        })
    ));
    assert_eq!(
        accept_issued(
            &mut table,
            &asked,
            &response::Body::AddressUri(response::AddressUri { uri: String::new() })
        )
        .unwrap_err()
        .to_string(),
        "QR SHRINCS: not a SHRINCS Key Issuance answer"
    );
    assert_eq!(table.key(&asked.origin(0)), None);
}

/// Issues the receive keys `start..=end` of `signer`'s SHRINCS key through `peer`
/// into `table`.
fn issue_through(peer: &mut Peer, table: &mut Table, signer: &HotSigner, start: u32, end: u32) {
    let issuance = issuance(signer, 0, start, end);
    let request = issue_request(peer.capabilities(), &issuance, None).unwrap();
    let answer = exchange(peer, request::Body::IssueShrincsKeys(request));
    accept_issued(table, &issuance, &answer).unwrap();
}

/// A spend of `definite`'s output asking only for its SHRINCS leaf.
fn shrincs_spend(definite: &WalletDefiniteDescriptor) -> (Psbt, TapLeafHash) {
    let tx = Transaction {
        version: Version(2),
        lock_time: LockTime::ZERO,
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
    let input = &mut psbt.inputs[0];
    input.witness_utxo = Some(TxOut {
        value: Amount::from_sat(100_000),
        script_pubkey: definite.script_pubkey(),
    });
    update_input(&mut psbt, 0, definite).unwrap();
    let input = &mut psbt.inputs[0];
    let derivations = shrincs_input_derivations(input).unwrap();
    let shrincs_leaf = derivations.values().next().unwrap().leaf_hashes[0];
    let leaves = p2mr_input_leaf_scripts(input).unwrap();
    remove_p2mr_input_leaf_scripts(input);
    let leaf = leaves
        .iter()
        .find(|leaf| leaf.leaf_hash() == shrincs_leaf)
        .unwrap();
    set_p2mr_input_leaf_script(input, leaf);
    (psbt, shrincs_leaf)
}

#[test]
fn shrincs_leaf_signing_round_trip() {
    let a = seeded_signer();
    let text = wallet_text(&a);
    let mut peer = peer(seeded_signer());
    let mut table = table(&text);
    issue_through(&mut peer, &mut table, &a, 0, 0);
    let definite = wallet(&text).single_paths().unwrap()[0]
        .derive_at_with(0, &table)
        .unwrap();
    let (psbt, shrincs_leaf) = shrincs_spend(&definite);
    let key = table.key(&issuance(&a, 0, 0, 0).origin(0)).unwrap();

    let mut host = QrMusigHost::from_store(TestStore::open(&Default::default()));
    let bytes = host
        .two_round_request(
            signer_id(),
            peer.capabilities(),
            QrRequestId([5, 1]),
            descriptors(&text),
            &psbt,
            Some(SignResponseKind::Signatures),
        )
        .unwrap();
    let outer = RequestId::new(5);
    host.bind_outer_request(outer).unwrap();
    let response = peer.handle_remote(Request::Raw {
        request: outer,
        signer: signer_id(),
        payload: bytes,
    });
    let Response::Raw { payload, .. } = &response else {
        panic!("not a Raw response");
    };
    let Message::Response(QrResponse {
        body: response::Body::Signed(response::Signed::Signatures(entries)),
        ..
    }) = decode(payload).unwrap()
    else {
        panic!("not signature entries");
    };
    assert_eq!(entries.len(), 2);
    assert!(matches!(
        &entries[0],
        response::SignatureEntry::TapScript { input_index: 0, tap_leaf_hash, signature, .. }
            if *tap_leaf_hash == shrincs_leaf.to_byte_array() && signature.len() == 64
    ));
    assert!(matches!(
        &entries[1],
        response::SignatureEntry::Shrincs { input_index: 0, key: entry_key, tap_leaf_hash, signature }
            if entry_key.0 == key.to_byte_array()
                && *tap_leaf_hash == shrincs_leaf.to_byte_array()
                && signature.len() == STATELESS_SIGNATURE_LEN
    ));

    let QrMusigHostResponse::Signed(mut signed) = host.accept_response(&response).unwrap() else {
        panic!("not a signed response");
    };
    let sigs = shrincs_input_sigs(&signed.inputs[0]).unwrap();
    assert_eq!(
        sigs.keys().collect::<Vec<_>>(),
        vec![&(key.to_byte_array(), shrincs_leaf)]
    );
    assert_eq!(signed.inputs[0].tap_script_sigs.len(), 1);
    let merged = signed.clone();
    let tx = a.finalize(&mut signed).unwrap();
    assert!(!tx.input[0].witness.is_empty());

    let mut changed = entries[1].clone();
    let response::SignatureEntry::Shrincs { signature, .. } = &mut changed else {
        unreachable!();
    };
    signature[STATELESS_SIGNATURE_LEN - 1] ^= 1;
    assert_eq!(
        merge_signatures(merged, &[changed])
            .unwrap_err()
            .to_string(),
        "QR MuSig host: returned SHRINCS signature changed"
    );
}

#[test]
fn p2mr_signing_refuses_a_peer_without_a_key() {
    let a = seeded_signer();
    let text = wallet_text(&a);
    let mut table = table(&text);
    issue_through(&mut peer(seeded_signer()), &mut table, &a, 0, 0);
    let definite = wallet(&text).single_paths().unwrap()[0]
        .derive_at_with(0, &table)
        .unwrap();
    let (psbt, _) = shrincs_spend(&definite);
    let other = HotSigner::new_from_mnemonics(Network::Regtest, OTHER_MNEMONIC).unwrap();
    let response = peer(other).handle(QrRequest {
        id: QrRequestId([6, 1]),
        body: request::Body::Sign(request::Sign {
            descriptors: descriptors(&text),
            psbt: psbt.serialize(),
            want_kind: None,
            accept_trimmed: false,
        }),
    });
    assert_eq!(error_of(&response), response::Error::NothingToSign);
}

fn verification(text: &str, index: u32, address: Option<String>) -> request::VerifyAddress {
    request::VerifyAddress {
        descriptor_alias: "shrincs".to_string(),
        derivation_path: types::DerivationPath(vec![0, index]),
        address,
        descriptor: Some(DescriptorBody::Bip380(text.to_string())),
        proof: None,
        shrincs_keys: None,
    }
}

#[test]
fn address_verification_with_the_issued_keys() {
    let a = seeded_signer();
    let text = wallet_text(&a);
    let mut peer = peer(seeded_signer());
    let mut table = table(&text);
    issue_through(&mut peer, &mut table, &a, 0, 1);
    let derivator = ShrincsSpkDerivator::new(wallet(&text), Network::Regtest).unwrap();
    let address = derivator.receive_at(1, &table).unwrap().to_string();

    let entries = shrincs_key_entries(peer.capabilities(), &table, 0, 1).unwrap();
    assert_eq!(
        entries,
        vec![request::ShrincsKeyEntry {
            fingerprint: RustBitcoin::to_ll_fingerprint(&a.fingerprint()),
            derivation_path: RustBitcoin::to_ll_path(&path("m/87'/1'/0'/2/0/1")),
            key: types::ShrincsKey(
                table
                    .key(&issuance(&a, 0, 1, 1).origin(1))
                    .unwrap()
                    .to_byte_array()
            ),
        }]
    );
    let request = request::VerifyAddress {
        shrincs_keys: Some(entries),
        ..verification(&text, 1, Some(address.clone()))
    };
    assert_eq!(
        exchange(&mut peer, request::Body::VerifyAddress(request)),
        response::Body::AddressUri(response::AddressUri {
            uri: format!("bitcoin:{address}")
        })
    );
}

#[test]
fn address_verification_refusals() {
    let a = seeded_signer();
    let text = wallet_text(&a);
    let mut unseeded = peer(signer(1));
    let mut peer = peer(seeded_signer());
    let mut table = table(&text);
    issue_through(&mut peer, &mut table, &a, 0, 1);
    let derivator = ShrincsSpkDerivator::new(wallet(&text), Network::Regtest).unwrap();
    let address = derivator.receive_at(1, &table).unwrap().to_string();
    let entries = shrincs_key_entries(peer.capabilities(), &table, 0, 1).unwrap();
    let verify = |peer: &mut Peer, request: request::VerifyAddress| {
        let response = peer.handle(QrRequest {
            id: QrRequestId([7, 1]),
            body: request::Body::VerifyAddress(request),
        });
        error_of(&response)
    };

    // The key of index 0 under the origin of index 1.
    let mut swapped = entries.clone();
    swapped[0].key = shrincs_key_entries(peer.capabilities(), &table, 0, 0).unwrap()[0].key;
    let refusals = [
        (
            request::VerifyAddress {
                shrincs_keys: Some(swapped),
                ..verification(&text, 1, None)
            },
            response::Error::AddressMismatch,
        ),
        (
            request::VerifyAddress {
                shrincs_keys: Some(entries.clone()),
                ..verification(&text, 0, Some(address.clone()))
            },
            response::Error::MalformedRequest,
        ),
        (
            request::VerifyAddress {
                shrincs_keys: Some(shrincs_key_entries(peer.capabilities(), &table, 0, 0).unwrap()),
                ..verification(&text, 1, Some(address.clone()))
            },
            response::Error::MalformedRequest,
        ),
        (
            verification(&text, 1, Some(address.clone())),
            response::Error::MalformedRequest,
        ),
    ];
    for (request, error) in refusals {
        assert_eq!(verify(&mut peer, request), error);
    }
    let other = derivator.receive_at(0, &table).unwrap().to_string();
    assert_eq!(
        verify(
            &mut peer,
            request::VerifyAddress {
                shrincs_keys: Some(entries.clone()),
                ..verification(&text, 1, Some(other))
            }
        ),
        response::Error::AddressMismatch
    );
    assert_eq!(
        verify(
            &mut unseeded,
            request::VerifyAddress {
                shrincs_keys: Some(entries),
                ..verification(&text, 1, Some(address))
            }
        ),
        response::Error::UnsupportedOperation
    );

    let without_shrincs = response::Capabilities(response::Capabilities::P2MR);
    assert_eq!(
        shrincs_key_entries(without_shrincs, &table, 0, 1)
            .unwrap_err()
            .to_string(),
        "QR SHRINCS: peer does not advertise SHRINCS"
    );
    assert_eq!(
        shrincs_key_entries(peer.capabilities(), &table, 0, 2)
            .unwrap_err()
            .to_string(),
        "SHRINCS key table: SHRINCS key not issued yet"
    );
}

/// `mr({pk(plain),and_v(v:multi_shrincs(2,QA,QB),pk(recovery))})` of `a`, `QA` the
/// SHRINCS key of `a` on `<2;3>` and `QB` that of `b` on `<1;0>`: steps apart from the
/// multipath positions.
fn crossed_steps_text(a: &HotSigner, b: &HotSigner) -> String {
    format!(
        "mr({{pk({}/<0;1>/*),and_v(v:multi_shrincs(2,[{}/87'/1'/0'/2]<2;3>/*,[{}/87'/1'/0'/2]<1;0>/*),pk({}/<0;1>/*))}})",
        a.xpub(&path(PLAIN_PATH)),
        a.fingerprint(),
        b.fingerprint(),
        a.xpub(&path(RECOVERY_PATH)),
    )
}

/// The QR peer of `A` and the hot signer `B` issue the keys of both positions, each on
/// its own step, and the peer verifies the receive and change addresses they derive.
#[test]
fn issuance_and_address_verification_on_steps_apart_from_positions() {
    let a = seeded_signer();
    let b = HotSigner::new_from_mnemonics(Network::Regtest, OTHER_MNEMONIC).unwrap();
    let text = crossed_steps_text(&a, &b);
    let mut peer = peer(seeded_signer());
    let mut table = table(&text);
    for (position, a_step, b_step) in [(0, 2, 1), (1, 3, 0)] {
        let [qr] = &table.issuances(a.fingerprint(), position, 0, 1).unwrap()[..] else {
            panic!("one SHRINCS key of A");
        };
        assert_eq!(*qr, issuance(&a, a_step, 0, 1));
        let request = issue_request(peer.capabilities(), qr, descriptors(&text).pop()).unwrap();
        assert_eq!(request.leg, a_step);
        let answer = exchange(&mut peer, request::Body::IssueShrincsKeys(request));
        accept_issued(&mut table, qr, &answer).unwrap();

        let [hot] = &table.issuances(b.fingerprint(), position, 0, 1).unwrap()[..] else {
            panic!("one SHRINCS key of B");
        };
        assert_eq!(*hot, issuance(&b, b_step, 0, 1));
        let keys = b.issue_shrincs_keys(&BdkShrincs, hot).unwrap();
        table.accept(hot, &keys).unwrap();
        assert!(table.ready(position, 1).unwrap());
        assert!(!table.ready(position, 2).unwrap());
    }

    // The position as a LEG is no step of A's key expression.
    let request = IssueShrincsKeys {
        leg: 0,
        ..issue_request(
            peer.capabilities(),
            &issuance(&a, 2, 0, 0),
            descriptors(&text).pop(),
        )
        .unwrap()
    };
    let response = peer.handle(QrRequest {
        id: QrRequestId([4, 1]),
        body: request::Body::IssueShrincsKeys(request),
    });
    assert_eq!(error_of(&response), response::Error::MalformedRequest);

    let derivator = ShrincsSpkDerivator::new(wallet(&text), Network::Regtest).unwrap();
    let receive = derivator.receive_at(1, &table).unwrap().to_string();
    let change = derivator.change_at(1, &table).unwrap().to_string();
    assert_ne!(receive, change);
    for (position, address, a_path, b_path) in [
        (0, receive, "m/87'/1'/0'/2/2/1", "m/87'/1'/0'/2/1/1"),
        (1, change, "m/87'/1'/0'/2/3/1", "m/87'/1'/0'/2/0/1"),
    ] {
        let entries = shrincs_key_entries(peer.capabilities(), &table, position, 1).unwrap();
        let paths: Vec<_> = entries
            .iter()
            .map(|entry| entry.derivation_path.clone())
            .collect();
        assert_eq!(
            paths,
            [
                RustBitcoin::to_ll_path(&path(a_path)),
                RustBitcoin::to_ll_path(&path(b_path))
            ]
        );
        let request = request::VerifyAddress {
            derivation_path: types::DerivationPath(vec![position, 1]),
            shrincs_keys: Some(entries),
            ..verification(&text, 1, Some(address.clone()))
        };
        assert_eq!(
            exchange(&mut peer, request::Body::VerifyAddress(request)),
            response::Body::AddressUri(response::AddressUri {
                uri: format!("bitcoin:{address}")
            })
        );
    }
}
