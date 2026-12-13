//! A 2-of-2 musig() wallet with the hashcover backups of its musig() leaf, and its
//! SHRINCS key table.

use std::{collections::BTreeMap, str::FromStr, sync::Arc};

use bwk_descriptor::{musig::parse_musig_descriptor, wallet::WalletDescriptor};
use miniscript::{
    bitcoin::{
        bip32::{DerivationPath, Fingerprint, KeySource, Xpriv, Xpub},
        secp256k1::Secp256k1,
        Network,
    },
    ShrincsPublicKey,
};

use crate::ShrincsKeys;

const ORIGIN_PATH: &str = "m/87'/1'/0'/2";

/// The fingerprint and `[fingerprint/87'/1'/0'/2]tpub` of the master of seed `seed`.
pub fn signer(seed: u8) -> (Fingerprint, String) {
    let secp = Secp256k1::new();
    let master = Xpriv::new_master(Network::Regtest, &[seed; 32]).unwrap();
    let path = DerivationPath::from_str(ORIGIN_PATH).unwrap();
    let xpub = Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).unwrap());
    let fingerprint = master.fingerprint(&secp);
    (fingerprint, format!("[{fingerprint}/87'/1'/0'/2]{xpub}"))
}

/// `mr({pk(musig(A,B)),{multi_a(2,A,B),{and_v(v:multi_shrincs(2,QA,QB),pk(musig(A,B))),
/// and_v(v:multi_shrincs(2,QA,QB),multi_a(2,A,B))}}})`: the musig() leaf at depth 1, its
/// nonce backup at depth 2, its two SHRINCS backups at depth 3.
pub fn descriptor() -> WalletDescriptor {
    let (fa, a) = signer(1);
    let (fb, b) = signer(2);
    let musig = format!("pk(musig({a},{b})/<0;1>/*)");
    let multi_a = format!("multi_a(2,{a}/<0;1>/*,{b}/<0;1>/*)");
    let shrincs = format!("v:multi_shrincs(2,[{fa}/87'/1'/0'/2]<0;1>/*,[{fb}/87'/1'/0'/2]<0;1>/*)");
    let text = format!(
        "mr({{{musig},{{{multi_a},{{and_v({shrincs},{musig}),and_v({shrincs},{multi_a})}}}}}})"
    );
    parse_musig_descriptor(&text).unwrap()
}

/// The origin of the SHRINCS key of signer `seed` at `path`/`index`.
pub fn shrincs_origin(seed: u8, path: u32, index: u32) -> KeySource {
    let (fingerprint, _) = signer(seed);
    let path = DerivationPath::from_str(&format!("{ORIGIN_PATH}/{path}/{index}")).unwrap();
    (fingerprint, path)
}

/// The SHRINCS key of signer `seed` at `path`/`index`.
pub fn shrincs_key(seed: u8, path: u32, index: u32) -> ShrincsPublicKey {
    let mut key = [seed; 48];
    key[46] = path as u8;
    key[47] = index as u8;
    ShrincsPublicKey::from_byte_array(key)
}

/// Both signers' receive and change SHRINCS keys at `indices`.
pub fn table(indices: &[u32]) -> ShrincsKeys {
    let mut table = BTreeMap::new();
    for &index in indices {
        for seed in [1, 2] {
            for path in [0, 1] {
                table.insert(
                    shrincs_origin(seed, path, index),
                    shrincs_key(seed, path, index),
                );
            }
        }
    }
    Arc::new(table)
}
