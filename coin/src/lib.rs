//! Coin domain types.
//!
//! These describe what scanning finds and what spending consumes, so they sit
//! below both `bwk-electrum` and `bwk-tx` rather than inside either.

use bwk_descriptor::wallet::{
    Error as WalletError, WalletDefiniteDescriptor, WalletDescriptor, WalletDescriptorExt,
};
use miniscript::bitcoin::{self, absolute, key::rand, psbt, Psbt, ScriptBuf, TxIn, Witness};
#[cfg(feature = "hashcover")]
use miniscript::descriptor::ShrincsKeyResolver;
use serde::{Deserialize, Serialize};

/// Errors constructing or converting a [`Coin`].
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("failed to derive the descriptor: {0}")]
    Derivation(WalletError),
    #[error("unknown keychain")]
    KeyChain,
    #[error("expected a single-path descriptor")]
    MultiDescriptor,
    #[error("failed to update the psbt input")]
    Update,
}

/// Witness satisfaction weight (WU) of a single taproot key-spend input:
/// Schnorr sig 64 + sighash byte 1 + witness-stack length byte 1 = 66.
pub const TAPROOT_KEYSPEND_SATISFACTION_WU: u64 = 66;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyChain {
    Receive,
    Change,
    Custom(u32),
}

/// The multipath branch of `value`: 0 receive, 1 change, the inverse of
/// `From<u32> for KeyChain`.
impl From<KeyChain> for u32 {
    fn from(value: KeyChain) -> Self {
        match value {
            KeyChain::Receive => 0,
            KeyChain::Change => 1,
            KeyChain::Custom(c) => c,
        }
    }
}

impl From<u32> for KeyChain {
    fn from(value: u32) -> Self {
        match value {
            0 => Self::Receive,
            1 => Self::Change,
            c => Self::Custom(c),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
pub enum CoinStatus {
    Unconfirmed,
    /// Server claims this coin's tx is confirmed at some height, but we
    /// haven't yet proved inclusion via a merkle branch verified
    /// against a stored header. Spendable, but consumers that gate on
    /// "fully verified confirmed" should not treat it as `Confirmed`.
    ConfirmedUnverified,
    Confirmed,
    BeingSpend,
    Spent,
}

type Label = String;

/// Signing-specific information for a coin.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum CoinSpendInfo {
    /// Descriptor-based coin (standard wallets)
    Bip32 {
        coin_path: (KeyChain, u32),
        descriptor: WalletDescriptor,
    },
    /// Silent Payment coin (BIP352)
    Sp { tweak: [u8; 32] },
}

/// High-level source/classification for a wallet coin.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CoinSourceKind {
    SilentPayment,
    Segwit,
    Taproot,
    /// A witness v2 output, of an mr() descriptor.
    P2mr,
    Other,
}

/// `OP_2 <32 bytes>`: a P2MR output.
fn is_p2mr(spk: &bitcoin::Script) -> bool {
    spk.witness_version() == Some(bitcoin::WitnessVersion::V2) && spk.len() == 34
}

/// A spendable coin (UTXO) with all information needed for transaction building and signing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Coin {
    pub txout: bitcoin::TxOut,
    pub outpoint: bitcoin::OutPoint,
    pub height: Option<u64>,
    pub sequence: bitcoin::Sequence,
    pub status: CoinStatus,
    pub label: Option<Label>,
    pub satisfaction_size: u64,
    pub spend_info: CoinSpendInfo,
}

impl From<Coin> for bitcoin::TxIn {
    fn from(value: Coin) -> Self {
        TxIn {
            previous_output: value.outpoint,
            script_sig: ScriptBuf::new(),
            sequence: value.sequence,
            witness: Witness::new(),
        }
    }
}

impl TryFrom<Coin> for bitcoin::psbt::Input {
    type Error = Error;

    fn try_from(coin: Coin) -> Result<Self, Self::Error> {
        coin.to_psbt_input()
    }
}

impl Coin {
    pub fn spk(&self) -> ScriptBuf {
        self.txout.script_pubkey.clone()
    }

    pub fn value(&self) -> bitcoin::Amount {
        self.txout.value
    }

    /// The (keychain, index) the coin derives at, none for a silent payment coin.
    pub fn coin_path(&self) -> Option<(KeyChain, u32)> {
        match &self.spend_info {
            CoinSpendInfo::Bip32 { coin_path, .. } => Some(*coin_path),
            CoinSpendInfo::Sp { .. } => None,
        }
    }

    pub fn is_bip32(&self) -> bool {
        matches!(self.spend_info, CoinSpendInfo::Bip32 { .. })
    }

    pub fn is_sp(&self) -> bool {
        matches!(self.spend_info, CoinSpendInfo::Sp { .. })
    }

    pub fn source(&self) -> CoinSourceKind {
        match &self.spend_info {
            CoinSpendInfo::Sp { .. } => CoinSourceKind::SilentPayment,
            CoinSpendInfo::Bip32 { .. } if self.txout.script_pubkey.is_p2wpkh() => {
                CoinSourceKind::Segwit
            }
            CoinSpendInfo::Bip32 { .. } if self.txout.script_pubkey.is_p2tr() => {
                CoinSourceKind::Taproot
            }
            CoinSpendInfo::Bip32 { .. } if is_p2mr(&self.txout.script_pubkey) => {
                CoinSourceKind::P2mr
            }
            CoinSpendInfo::Bip32 { .. } => CoinSourceKind::Other,
        }
    }

    /// A descriptor with SHRINCS keys needs [`Self::to_psbt_input_with`].
    pub fn to_psbt_input(&self) -> Result<psbt::Input, Error> {
        match &self.spend_info {
            CoinSpendInfo::Bip32 {
                coin_path: (keychain, index),
                descriptor,
            } => self.spk_to_psbt_input(&derive_descriptor(descriptor, *keychain, *index)?),
            CoinSpendInfo::Sp { tweak } => self.sp_to_psbt_input(*tweak),
        }
    }

    /// [`Self::to_psbt_input`], the SHRINCS keys at the coin's index read from `table`.
    #[cfg(feature = "hashcover")]
    pub fn to_psbt_input_with<T: ShrincsKeyResolver + ?Sized>(
        &self,
        table: &T,
    ) -> Result<psbt::Input, Error> {
        match &self.spend_info {
            CoinSpendInfo::Bip32 {
                coin_path: (keychain, index),
                descriptor,
            } => self.spk_to_psbt_input(&derive_descriptor_with(
                descriptor, *keychain, *index, table,
            )?),
            CoinSpendInfo::Sp { tweak } => self.sp_to_psbt_input(*tweak),
        }
    }

    fn spk_to_psbt_input(&self, descr: &WalletDefiniteDescriptor) -> Result<psbt::Input, Error> {
        let inp = psbt::Input {
            witness_utxo: Some(self.txout.clone()),
            ..Default::default()
        };

        let dummy_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![self.clone().into()],
            output: vec![],
        };

        let mut dummy_psbt = Psbt {
            unsigned_tx: dummy_tx,
            version: 0,
            xpub: Default::default(),
            proprietary: Default::default(),
            unknown: Default::default(),
            inputs: vec![inp],
            outputs: vec![],
        };
        bwk_descriptor::updater::update_input(&mut dummy_psbt, 0, descr)
            .map_err(|_| Error::Update)?;

        Ok(dummy_psbt.inputs[0].clone())
    }

    fn sp_to_psbt_input(&self, tweak: [u8; 32]) -> Result<psbt::Input, Error> {
        let mut input = psbt::Input {
            witness_utxo: Some(self.txout.clone()),
            ..Default::default()
        };
        bwk_psbt::sp::set_sp_input_tweak(&mut input, tweak);
        Ok(input)
    }
}

/// Derive the definite descriptor of a keychain at an index, out of a two-path
/// multipath descriptor. A descriptor with SHRINCS keys needs
/// [`derive_descriptor_with`].
pub fn derive_descriptor(
    descriptor: &WalletDescriptor,
    keychain: KeyChain,
    index: u32,
) -> Result<WalletDefiniteDescriptor, Error> {
    single_path(descriptor, keychain)?
        .derive_at(index)
        .map_err(Error::Derivation)
}

/// [`derive_descriptor`], the SHRINCS keys at `index` read from `table`.
#[cfg(feature = "hashcover")]
pub fn derive_descriptor_with<T: ShrincsKeyResolver + ?Sized>(
    descriptor: &WalletDescriptor,
    keychain: KeyChain,
    index: u32,
    table: &T,
) -> Result<WalletDefiniteDescriptor, Error> {
    single_path(descriptor, keychain)?
        .derive_at_with(index, table)
        .map_err(Error::Derivation)
}

/// The receive or change path of a two-path multipath descriptor.
fn single_path(
    descriptor: &WalletDescriptor,
    keychain: KeyChain,
) -> Result<WalletDescriptor, Error> {
    let mut descriptors = descriptor
        .single_paths()
        .map_err(|_| Error::MultiDescriptor)?
        .into_iter();
    let recv = descriptors.next().ok_or(Error::MultiDescriptor)?;
    let change = descriptors.next().ok_or(Error::MultiDescriptor)?;

    match keychain {
        KeyChain::Receive => Ok(recv),
        KeyChain::Change => Ok(change),
        KeyChain::Custom(_) => Err(Error::KeyChain),
    }
}

pub fn shuffle_coins(mut vec: Vec<Coin>) -> Vec<Coin> {
    use rand::seq::SliceRandom;
    vec.shuffle(&mut rand::thread_rng());
    vec
}

/// Trait for managing change address index tip.
/// Implemented by wallet types that need to track the next change index.
/// Called by RecipientProvider implementations when deriving new change addresses.
pub trait ChangeTip {
    fn next_index(&mut self) -> Result<u32, ChangeTipError>;
}

/// The wallet cannot hand out its next change index.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChangeTipError {
    #[error("the SHRINCS keys of change address {index} are not all issued")]
    ShrincsKeysMissing { index: u32 },
}

pub trait CoinSource {
    fn spendable_coins(&self) -> Vec<Coin>;
    #[cfg(feature = "test")]
    fn add_coin(&mut self, _coin: Coin) {}
    #[cfg(feature = "test")]
    fn remove_coin(&mut self, _coin: &Coin) {}
}

#[cfg(feature = "test")]
impl CoinSource for std::collections::BTreeMap<miniscript::bitcoin::OutPoint, Coin> {
    fn spendable_coins(&self) -> Vec<Coin> {
        self.values().cloned().collect()
    }

    fn add_coin(&mut self, coin: Coin) {
        self.insert(coin.outpoint, coin);
    }

    fn remove_coin(&mut self, coin: &Coin) {
        self.remove(&coin.outpoint);
    }
}

/// Estimate the satisfaction size for an input, returning the result
/// in weight units (WU).
/// Note: The output of this function represent the worst case scenario.
pub fn max_input_satisfaction_size(descriptor: &WalletDescriptor) -> usize {
    descriptor
        .single_paths()
        .expect("multikey")
        .first()
        .expect("multikey")
        .clone()
        .max_weight_to_satisfy()
        .expect("invalid descriptor")
        .to_wu() as usize
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::bip32::Xpriv;
    #[cfg(feature = "hashcover")]
    use bitcoin::bip32::{DerivationPath, Fingerprint};
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use bwk_descriptor::wallet::to_wallet;
    #[cfg(feature = "hashcover")]
    use bwk_psbt::{p2mr::p2mr_input_leaf_scripts, shrincs::shrincs_input_derivations};
    #[cfg(feature = "hashcover")]
    use miniscript::ShrincsPublicKey;
    use miniscript::{Descriptor, DescriptorPublicKey};
    #[cfg(feature = "hashcover")]
    use std::collections::BTreeMap;
    use std::str::FromStr;

    fn bip32_descriptor() -> WalletDescriptor {
        let secp = Secp256k1::new();
        let xpriv = Xpriv::new_master(bitcoin::Network::Regtest, &[3u8; 32]).unwrap();
        let xpub = bitcoin::bip32::Xpub::from_priv(&secp, &xpriv);
        to_wallet(
            Descriptor::<DescriptorPublicKey>::from_str(&format!("wpkh({xpub}/<0;1>/*)")).unwrap(),
        )
    }

    fn bip32_coin(script_pubkey: ScriptBuf) -> Coin {
        Coin {
            txout: bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey,
            },
            outpoint: bitcoin::OutPoint::null(),
            height: Some(1),
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            status: CoinStatus::Confirmed,
            label: None,
            satisfaction_size: 0,
            spend_info: CoinSpendInfo::Bip32 {
                coin_path: (KeyChain::Receive, 0),
                descriptor: bip32_descriptor(),
            },
        }
    }

    #[test]
    fn source_classifies_silent_payment() {
        let coin = Coin {
            txout: bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            },
            outpoint: bitcoin::OutPoint::null(),
            height: Some(1),
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            status: CoinStatus::Confirmed,
            label: None,
            satisfaction_size: 0,
            spend_info: CoinSpendInfo::Sp { tweak: [0u8; 32] },
        };

        assert_eq!(coin.source(), CoinSourceKind::SilentPayment);
    }

    #[test]
    fn silent_payment_input_has_tweak() {
        let coin = Coin {
            txout: bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            },
            outpoint: bitcoin::OutPoint::null(),
            height: Some(1),
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            status: CoinStatus::Confirmed,
            label: None,
            satisfaction_size: 0,
            spend_info: CoinSpendInfo::Sp { tweak: [9u8; 32] },
        };

        let input = coin.to_psbt_input().unwrap();
        assert_eq!(bwk_psbt::sp::sp_input_tweak(&input), Ok(Some([9u8; 32])));
    }

    #[test]
    fn source_classifies_segwit_taproot_p2mr_and_other_bip32() {
        let secp = Secp256k1::new();
        let secret_key = SecretKey::from_slice(&[4u8; 32]).unwrap();
        let public_key: bitcoin::CompressedPublicKey =
            bitcoin::PublicKey::new(secret_key.public_key(&secp))
                .try_into()
                .unwrap();
        let p2wpkh =
            bitcoin::Address::p2wpkh(&public_key, bitcoin::Network::Regtest).script_pubkey();
        let (xonly, _parity) = secret_key.public_key(&secp).x_only_public_key();
        let tweaked = bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(xonly);
        let p2tr =
            bitcoin::Address::p2tr_tweaked(tweaked, bitcoin::Network::Regtest).script_pubkey();

        assert_eq!(bip32_coin(p2wpkh).source(), CoinSourceKind::Segwit);
        assert_eq!(bip32_coin(p2tr).source(), CoinSourceKind::Taproot);
        let p2mr = ScriptBuf::new_witness_program(
            &bitcoin::WitnessProgram::new(bitcoin::WitnessVersion::V2, &[7; 32]).unwrap(),
        );
        assert_eq!(bip32_coin(p2mr).source(), CoinSourceKind::P2mr);
        let v2_other = ScriptBuf::new_witness_program(
            &bitcoin::WitnessProgram::new(bitcoin::WitnessVersion::V2, &[7; 20]).unwrap(),
        );
        assert_eq!(bip32_coin(v2_other).source(), CoinSourceKind::Other);
        assert_eq!(bip32_coin(ScriptBuf::new()).source(), CoinSourceKind::Other);
    }

    #[test]
    fn keychain_branch_round_trips() {
        assert_eq!(u32::from(KeyChain::Receive), 0);
        assert_eq!(u32::from(KeyChain::Change), 1);
        assert_eq!(u32::from(KeyChain::Custom(7)), 7);
        for branch in [0, 1, 7] {
            assert_eq!(u32::from(KeyChain::from(branch)), branch);
        }
    }

    #[test]
    fn coin_path_of_bip32_and_silent_payment_coins() {
        assert_eq!(
            bip32_coin(ScriptBuf::new()).coin_path(),
            Some((KeyChain::Receive, 0))
        );
        let sp = Coin {
            spend_info: CoinSpendInfo::Sp { tweak: [0u8; 32] },
            ..bip32_coin(ScriptBuf::new())
        };
        assert_eq!(sp.coin_path(), None);
    }

    #[test]
    fn bip32_coin_round_trips_through_serde() {
        let coin = bip32_coin(ScriptBuf::new());
        let json = serde_json::to_string(&coin).unwrap();
        let decoded: Coin = serde_json::from_str(&json).unwrap();
        assert_eq!(coin, decoded);
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn mr_coin_input_derives_through_the_key_table() {
        let secp = Secp256k1::new();
        let xpriv = Xpriv::new_master(bitcoin::Network::Regtest, &[3u8; 32]).unwrap();
        let xpub = bitcoin::bip32::Xpub::from_priv(&secp, &xpriv);
        let descriptor = to_wallet(
            Descriptor::<DescriptorPublicKey>::from_str(&format!(
                "mr({{pk({xpub}/<0;1>/*),and_v(v:shrincs([deadbeef/87h/1h/0h/2]<0;1>/*),pk({xpub}/<0;1>/*))}})"
            ))
            .unwrap(),
        );
        let fingerprint = Fingerprint::from_str("deadbeef").unwrap();
        let path = DerivationPath::from_str("m/87h/1h/0h/2/0/0").unwrap();
        let table = BTreeMap::from([(
            (fingerprint, path.clone()),
            ShrincsPublicKey::from_byte_array([4; 48]),
        )]);
        let definite = derive_descriptor_with(&descriptor, KeyChain::Receive, 0, &table).unwrap();
        let mut coin = bip32_coin(definite.script_pubkey());
        coin.spend_info = CoinSpendInfo::Bip32 {
            coin_path: (KeyChain::Receive, 0),
            descriptor,
        };

        let Err(Error::Derivation(WalletError::MissingShrincsKey {
            fingerprint: missing_fingerprint,
            path: missing_path,
        })) = coin.to_psbt_input()
        else {
            panic!("an mr() coin derives through the key table only");
        };
        assert_eq!((missing_fingerprint, missing_path), (fingerprint, path));

        let input = coin.to_psbt_input_with(&table).unwrap();
        assert_eq!(input.witness_utxo, Some(coin.txout.clone()));
        assert_eq!(p2mr_input_leaf_scripts(&input).unwrap().len(), 2);
        assert_eq!(
            shrincs_input_derivations(&input)
                .unwrap()
                .into_keys()
                .collect::<Vec<_>>(),
            vec![[4; 48]]
        );
    }
}
