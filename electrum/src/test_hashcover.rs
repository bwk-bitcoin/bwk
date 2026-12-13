//! An mr() descriptor with one SHRINCS key, and a key table recording what the scan
//! tells it.

use std::{
    collections::BTreeMap,
    ops::RangeInclusive,
    str::FromStr,
    sync::{Arc, Mutex},
};

use bwk_descriptor::{
    derivator::ShrincsSpkDerivator, musig::parse_musig_descriptor, wallet::WalletDescriptor,
};
use bwk_sign::hot_signer::HotSigner;
use miniscript::{
    bitcoin::{
        bip32::{DerivationPath, Fingerprint, KeySource},
        Network,
    },
    descriptor::ShrincsKeyResolver,
    ShrincsPublicKey,
};

use crate::derivator::{AddressDerivator, ShrincsKeyring};

const SHRINCS_ORIGIN: &str = "m/87'/1'/0'/2";

fn fingerprint() -> Fingerprint {
    Fingerprint::from_str("deadbeef").unwrap()
}

/// `mr({pk(A),and_v(v:shrincs(Q),pk(B))})`, `Q` the SHRINCS key of `deadbeef`.
pub fn mr_descriptor() -> WalletDescriptor {
    mr_descriptor_on("<0;1>")
}

/// [`mr_descriptor`] with `Q` on the multipath tuple `steps`, e.g. `<2;3>`.
pub fn mr_descriptor_on(steps: &str) -> WalletDescriptor {
    let xpub = |path: &str| {
        HotSigner::new(Network::Regtest)
            .unwrap()
            .xpub(&DerivationPath::from_str(path).unwrap())
            .to_string()
    };
    let (a, b) = (xpub("m/86'/1'/0'"), xpub("m/86'/1'/1'"));
    let shrincs = format!("[{}/87'/1'/0'/2]{steps}/*", fingerprint());
    parse_musig_descriptor(&format!(
        "mr({{pk({a}/<0;1>/*),and_v(v:shrincs({shrincs}),pk({b}/<0;1>/*))}})"
    ))
    .unwrap()
}

pub fn shrincs_origin(step: u32, index: u32) -> KeySource {
    let path = format!("{SHRINCS_ORIGIN}/{step}/{index}");
    (fingerprint(), DerivationPath::from_str(&path).unwrap())
}

/// A key table recording every `wants` and `spent` call of the scan.
#[derive(Debug, Default)]
pub struct Keyring {
    keys: Mutex<BTreeMap<KeySource, ShrincsPublicKey>>,
    pub wanted: Mutex<Vec<(u32, u32, u32)>>,
    pub spent: Mutex<Vec<(u32, u32)>>,
}

impl Keyring {
    /// Holds the keys of `indices` of the multipath step `step`.
    pub fn issue(&self, step: u32, indices: RangeInclusive<u32>) {
        let mut keys = self.keys.lock().unwrap();
        for index in indices {
            let mut key = [step as u8; 48];
            key[44..].copy_from_slice(&index.to_be_bytes());
            keys.insert(
                shrincs_origin(step, index),
                ShrincsPublicKey::from_byte_array(key),
            );
        }
    }

    pub fn prune(&self, step: u32, index: u32) {
        self.keys
            .lock()
            .unwrap()
            .remove(&shrincs_origin(step, index));
    }
}

impl ShrincsKeyResolver for Keyring {
    fn shrincs_key(&self, origin: &KeySource) -> Option<ShrincsPublicKey> {
        self.keys.lock().unwrap().get(origin).copied()
    }
}

impl ShrincsKeyring for Keyring {
    fn wants(&self, position: u32, ready: u32, end: u32) {
        self.wanted.lock().unwrap().push((position, ready, end));
    }

    fn spent(&self, position: u32, index: u32) {
        self.spent.lock().unwrap().push((position, index));
    }
}

/// The derivator of `descriptor`'s addresses through `keyring`.
pub fn derivator(descriptor: WalletDescriptor, keyring: &Arc<Keyring>) -> AddressDerivator {
    AddressDerivator::Shrincs(
        ShrincsSpkDerivator::new(descriptor, Network::Regtest).unwrap(),
        keyring.clone(),
    )
}
