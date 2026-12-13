use std::str::FromStr;

use bip377::ll::{
    request::{self, Descriptor as QrDescriptor, DescriptorBody},
    response, Request as QrRequest, RequestId as QrRequestId,
};
use bwk_descriptor::{descriptor::Descriptor, wallet::WalletDescriptor};
use bwk_sign::{hot_signer::HotSigner, qr_musig::QrMusigPeer, qr_musig_host::QrMusigHost};
use miniscript::bitcoin::{bip32::DerivationPath, Network};

use crate::{signer, signer_id, spend, Peer, TestStore};

const MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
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
