//! Deterministic SHRINCS key seeds, derived from the BIP-39 seed by HMAC-SHA512 only.
//!
//! The derivation never goes through secp256k1, so a break of the discrete log there does
//! not reveal any SHRINCS seed:
//! - root: `HMAC-SHA512(key = "Bitcoin SHRINCS seed", data = bip39_seed)`, split into a
//!   32-byte key and a 32-byte chain code;
//! - child `i`: `HMAC-SHA512(key = parent chain code, data = 0x00 || parent key || ser32(i))`,
//!   split the same way. A hardened label only sets the top bit of `i`, the derivation is
//!   the same at every level;
//! - keygen seed: the first 48 bytes of
//!   `HMAC-SHA512(key = chain code, data = 0x01 || key)` of the node at the end of the
//!   path, split into `sk_seed`, `sk_prf` and `pk_seed` of 16 bytes each.
//!
//! The SHRINCS scheme itself sits behind [`ShrincsBackend`]; [`bdk::BdkShrincs`] implements
//! it.

pub mod bdk;

use std::{fmt, str::FromStr};

use bitcoin::{
    bip32::DerivationPath,
    hashes::{hmac, sha512, Hash, HashEngine},
    hex::{DisplayHex, FromHex, HexToArrayError},
};

const ROOT_KEY: &[u8] = b"Bitcoin SHRINCS seed";
const NODE_PART_LEN: usize = 32;
pub const SEED_PART_LEN: usize = 16;
pub const SEED_LEN: usize = 3 * SEED_PART_LEN;
pub const PUBLIC_KEY_LEN: usize = 48;
/// The SHRINCS context of a signature in a P2MR leaf, the one `OP_CHECKSHRINCS` checks.
pub const SHRINCS_CONTEXT: &[u8] = b"bitcoin/tapscript";
/// The depth of the stateful tree of every key.
pub const UXMSS_DEPTH: u8 = 255;

/// The 48-byte keygen seed of one SHRINCS key. Erased when dropped; `Debug` does not print
/// it.
#[derive(PartialEq, Eq)]
pub struct ShrincsSeed([u8; SEED_LEN]);

impl ShrincsSeed {
    pub fn as_bytes(&self) -> &[u8; SEED_LEN] {
        &self.0
    }

    /// Bytes 0 to 16 of the seed.
    pub fn sk_seed(&self) -> &[u8; SEED_PART_LEN] {
        self.part(0)
    }

    /// Bytes 16 to 32 of the seed.
    pub fn sk_prf(&self) -> &[u8; SEED_PART_LEN] {
        self.part(1)
    }

    /// Bytes 32 to 48 of the seed.
    pub fn pk_seed(&self) -> &[u8; SEED_PART_LEN] {
        self.part(2)
    }

    fn part(&self, index: usize) -> &[u8; SEED_PART_LEN] {
        &self.0.as_chunks::<SEED_PART_LEN>().0[index]
    }
}

impl fmt::Debug for ShrincsSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ShrincsSeed(..)")
    }
}

impl Drop for ShrincsSeed {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// The SHRINCS keygen seed of `path` under `bip39_seed`.
pub fn derive_shrincs_seed(bip39_seed: &[u8], path: &DerivationPath) -> ShrincsSeed {
    Node::at(bip39_seed, path).keygen_seed()
}

/// A SHRINCS public key, printed and parsed as hex.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShrincsPublicKey(pub [u8; PUBLIC_KEY_LEN]);

impl fmt::Display for ShrincsPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.as_hex())
    }
}

impl FromStr for ShrincsPublicKey {
    type Err = HexToArrayError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        <[u8; PUBLIC_KEY_LEN]>::from_hex(s).map(Self)
    }
}

/// The SHRINCS signature scheme: key generation, stateless signing and verification. bwk
/// derives the seeds; the scheme is left to the implementer.
///
/// Every signature is made and checked under [`SHRINCS_CONTEXT`], as `OP_CHECKSHRINCS` does.
pub trait ShrincsBackend {
    /// The secret key of one key pair.
    type SecretKey;
    type Error: std::error::Error;

    /// The key pair of `seed`, on the unbalanced FXMSS tree (UXMSS) of depth
    /// [`UXMSS_DEPTH`]. The same seed always gives the same public key.
    fn keygen(&self, seed: &ShrincsSeed) -> Result<ShrincsKeyPair<Self::SecretKey>, Self::Error>;

    /// A stateless signature of `message`: it keeps no counter, so a key restored from its
    /// seed never reuses one.
    fn sign_stateless(
        &self,
        secret_key: &Self::SecretKey,
        message: &[u8; 32],
    ) -> Result<Vec<u8>, Self::Error>;

    /// Whether `signature`, stateful or stateless, is valid for `message` under `public_key`.
    fn verify(&self, public_key: &ShrincsPublicKey, message: &[u8; 32], signature: &[u8]) -> bool;
}

/// What [`ShrincsBackend::keygen`] returns.
pub struct ShrincsKeyPair<K> {
    pub public_key: ShrincsPublicKey,
    pub secret_key: K,
}

/// One step of the derivation: a key and its chain code.
struct Node {
    key: [u8; NODE_PART_LEN],
    chain_code: [u8; NODE_PART_LEN],
}

impl Node {
    fn at(bip39_seed: &[u8], path: &DerivationPath) -> Self {
        path.into_iter()
            .fold(Self::root(bip39_seed), |node, &child| {
                node.child(u32::from(child))
            })
    }

    fn root(bip39_seed: &[u8]) -> Self {
        Self::from_hmac(ROOT_KEY, &[bip39_seed])
    }

    fn child(&self, index: u32) -> Self {
        Self::from_hmac(&self.chain_code, &[&[0], &self.key, &index.to_be_bytes()])
    }

    fn keygen_seed(&self) -> ShrincsSeed {
        let mut out = hmac_sha512(&self.chain_code, &[&[1], &self.key]);
        let mut seed = ShrincsSeed([0; SEED_LEN]);
        seed.0.copy_from_slice(&out[..SEED_LEN]);
        wipe(&mut out);
        seed
    }

    fn from_hmac(key: &[u8], data: &[&[u8]]) -> Self {
        let mut out = hmac_sha512(key, data);
        let mut node = Self {
            key: [0; NODE_PART_LEN],
            chain_code: [0; NODE_PART_LEN],
        };
        node.key.copy_from_slice(&out[..NODE_PART_LEN]);
        node.chain_code.copy_from_slice(&out[NODE_PART_LEN..]);
        wipe(&mut out);
        node
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        wipe(&mut self.key);
        wipe(&mut self.chain_code);
    }
}

fn hmac_sha512(key: &[u8], data: &[&[u8]]) -> [u8; 64] {
    let mut engine = hmac::HmacEngine::<sha512::Hash>::new(key);
    for part in data {
        engine.input(part);
    }
    hmac::Hmac::<sha512::Hash>::from_engine(engine).to_byte_array()
}

/// Zeroes a secret with volatile writes, which the compiler cannot drop as dead stores.
fn wipe(secret: &mut [u8]) {
    for byte in secret.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, exclusive reference.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use bip39::Mnemonic;
    use bitcoin::{
        bip32::{ChildNumber, DerivationPath},
        hex::DisplayHex,
    };

    use crate::shrincs::{derive_shrincs_seed, Node, ShrincsPublicKey};

    const BIP39_SEED: [u8; 64] = [7; 64];
    const VECTORS: &str = include_str!("../test_vectors/shrincs_derivation.txt");
    const VECTOR_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon \
                                   abandon abandon abandon abandon about";
    const VECTOR_PATHS: [&str; 7] = [
        "m",
        "m/87'/0'/0'/0/0/0",
        "m/87'/0'/0'/0/0/1",
        "m/87'/0'/0'/0/1/0",
        "m/87'/0'/0'/7/0/0",
        "m/87'/1'/0'/0/0/0",
        "m/87'/0'/0'/0'/0'/0'",
    ];

    fn path(s: &str) -> DerivationPath {
        DerivationPath::from_str(s).unwrap()
    }

    #[test]
    fn child_of_a_node_is_the_node_of_the_longer_path() {
        let parent = Node::at(&BIP39_SEED, &path("m/87'/0'/0'"));
        let child = parent.child(5);
        let direct = Node::at(&BIP39_SEED, &path("m/87'/0'/0'/5"));
        assert_eq!(child.key, direct.key);
        assert_eq!(child.chain_code, direct.chain_code);
    }

    #[test]
    fn hardened_label_changes_the_seed() {
        assert_ne!(
            derive_shrincs_seed(&BIP39_SEED, &path("m/87'/0'/0'/0")),
            derive_shrincs_seed(&BIP39_SEED, &path("m/87'/0'/0'/0'"))
        );
    }

    #[test]
    fn hardened_label_is_the_index_with_its_top_bit() {
        let hardened = Node::root(&BIP39_SEED).child(0x8000_0057);
        let labelled = Node::at(
            &BIP39_SEED,
            &DerivationPath::from(vec![ChildNumber::from_hardened_idx(87).unwrap()]),
        );
        assert_eq!(hardened.key, labelled.key);
        assert_eq!(hardened.chain_code, labelled.chain_code);
    }

    #[test]
    fn seed_depends_on_the_bip39_seed_and_the_index() {
        let p = path("m/87'/0'/0'/0/0/0");
        let seed = derive_shrincs_seed(&BIP39_SEED, &p);
        assert_eq!(seed, derive_shrincs_seed(&BIP39_SEED, &p));
        assert_ne!(seed, derive_shrincs_seed(&[8; 64], &p));
        assert_ne!(
            seed,
            derive_shrincs_seed(&BIP39_SEED, &path("m/87'/0'/0'/0/0/1"))
        );
    }

    #[test]
    fn named_parts_split_the_seed_in_order() {
        let seed = derive_shrincs_seed(&BIP39_SEED, &path("m/87'/0'/0'/0/0/0"));
        assert_eq!(seed.sk_seed(), &seed.as_bytes()[..16]);
        assert_eq!(seed.sk_prf(), &seed.as_bytes()[16..32]);
        assert_eq!(seed.pk_seed(), &seed.as_bytes()[32..]);
    }

    #[test]
    fn debug_hides_the_seed() {
        let seed = derive_shrincs_seed(&BIP39_SEED, &path("m"));
        assert_eq!(format!("{seed:?}"), "ShrincsSeed(..)");
    }

    #[test]
    fn public_key_hex_round_trip() {
        let hex = "00".repeat(47) + "ff";
        let key = ShrincsPublicKey::from_str(&hex).unwrap();
        let mut expected = [0; 48];
        expected[47] = 0xff;
        assert_eq!(key, ShrincsPublicKey(expected));
        assert_eq!(key.to_string(), hex);
    }

    #[test]
    fn public_key_refuses_a_wrong_length() {
        assert!(ShrincsPublicKey::from_str(&"00".repeat(47)).is_err());
        assert!(ShrincsPublicKey::from_str(&"00".repeat(49)).is_err());
        assert!(ShrincsPublicKey::from_str(&("00".repeat(47) + "zz")).is_err());
    }

    #[test]
    fn test_vectors_match() {
        let bip39_seed = Mnemonic::from_str(VECTOR_MNEMONIC).unwrap().to_seed("");
        let mut expected = format!(
            "# SHRINCS keygen seeds (bwk-keys, feature hashcover).\n\
             # Checked by shrincs::tests::test_vectors_match.\n\
             \n\
             mnemonic: {VECTOR_MNEMONIC}\n\
             passphrase: (empty)\n\
             bip39_seed: {}\n",
            bip39_seed.as_hex()
        );
        for p in VECTOR_PATHS {
            let node = Node::at(&bip39_seed, &path(p));
            expected += &format!(
                "\npath: {p}\nkey: {}\nchain_code: {}\nkeygen_seed: {}\n",
                node.key.as_hex(),
                node.chain_code.as_hex(),
                derive_shrincs_seed(&bip39_seed, &path(p))
                    .as_bytes()
                    .as_hex()
            );
        }
        assert_eq!(VECTORS, expected);
    }
}
