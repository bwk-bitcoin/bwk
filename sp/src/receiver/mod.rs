//! The silent-payment receiver: BIP352 key material plus address/output
//! derivation and scan-matching. No network I/O, that is the blindbit module.
//!
//! Source: adapted from cygnet3/spdk. See `sp/NOTICE`.

pub mod error;

use error::Error;
// Re-export commonly used external types.
#[cfg(feature = "mnemonic")]
pub use bip39;
pub use bitcoin;

use std::str::FromStr;

use bitcoin::{
    absolute::Height,
    bip32,
    hex::{DisplayHex, FromHex},
    secp256k1::{All, PublicKey, Secp256k1, SecretKey},
    Address, Amount, BlockHash, Network, ScriptBuf, Txid,
};
use bwk::bwk_electrum::tx_store::Inclusion;
use bwk_address::{backend::rust_bitcoin::SilentPaymentAddress, sp::Network as SpNetwork};
use serde::{Deserialize, Serialize};

use crate::core::{
    receiving::{Label, Receiver},
    SpVersion,
};

const SP_PURPOSE: u32 = 352;
const SP_SPEND_KEY: u32 = 0;
const SP_SCAN_KEY: u32 = 1;
const SP_KEY_INDEX: u32 = 0;

/// The BIP352 `purpose'/coin_type'/account'` prefix shared by the scan and
/// spend derivation paths.
pub fn bip352_base_derivation(
    network: Network,
    account: bip32::ChildNumber,
) -> Vec<bip32::ChildNumber> {
    let network_idx = match network {
        Network::Bitcoin => 0u32,
        _ => 1,
    };
    vec![
        bip32::ChildNumber::from_hardened_idx(SP_PURPOSE).expect("valid purpose"),
        bip32::ChildNumber::from_hardened_idx(network_idx).expect("0 or 1"),
        account,
    ]
}

/// Derive the BIP352 spend secret key (`b_spend`) at
/// `m/352'/{0,1}'/account'/0'/0`. Shared by [`SpReceiver`] and
/// `bwk_sp::signer::SpSigner`, the only two owners of this key.
pub fn derive_spend_key(
    master_xpriv: &bip32::Xpriv,
    secp: &Secp256k1<All>,
    network: Network,
    account: bip32::ChildNumber,
) -> Result<SecretKey, Error> {
    let mut spend_deriv = bip352_base_derivation(network, account);
    spend_deriv.push(bip32::ChildNumber::from_hardened_idx(SP_SPEND_KEY).expect("valid spend key"));
    spend_deriv.push(bip32::ChildNumber::from_normal_idx(SP_KEY_INDEX).expect("valid key index"));

    master_xpriv
        .derive_priv(secp, &spend_deriv)
        .map_err(|_| Error::KeyDerivation("spend"))
        .map(|k| k.private_key)
}

// Blockchain data fetched via the blindbit transport.

pub struct BlockData {
    pub blkheight: Height,
    pub blkhash: BlockHash,
    // Raw 33-byte compressed tweak points, NOT parsed to `PublicKey` here: point
    // validation is crypto and is deferred to the bounded compute threads (see
    // `process_block_outputs`), so the many fetch workers stay pure I/O and never
    // oversubscribe the cores.
    pub tweaks: Vec<[u8; 33]>,
    pub new_utxo_filter: FilterData,
}

#[derive(Clone)]
pub struct UtxoData {
    pub txid: Txid,
    pub vout: u32,
    pub value: Amount,
    pub scriptpubkey: ScriptBuf,
    pub spent: bool,
}

pub struct SpentIndexData {
    pub data: Vec<Vec<u8>>,
}

#[derive(Clone)]
pub struct FilterData {
    pub block_hash: BlockHash,
    pub data: Vec<u8>,
}

// Owned outputs, recipient addresses, and spend keys.

type SpendingTxId = [u8; 32];

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub enum OutputSpendStatus {
    Unspent,
    /// Spent by a known transaction, whose confirmation is tracked by
    /// `inclusion`.
    Spent {
        txid: SpendingTxId,
        inclusion: Inclusion,
    },
    /// Reported spent by a scan in that block, by an unknown transaction.
    Mined {
        height: u32,
        block_hash: BlockHash,
    },
}

impl OutputSpendStatus {
    /// Height of the block the spend is reported or proven in.
    pub fn height(&self) -> Option<u32> {
        match self {
            Self::Unspent => None,
            Self::Spent { inclusion, .. } => inclusion.height(),
            Self::Mined { height, .. } => Some(*height),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct OwnedOutput {
    pub inclusion: Inclusion,
    pub tweak: [u8; 32], // scalar in big endian format
    pub amount: Amount,
    pub script: ScriptBuf,
    pub label: Option<Label>,
    pub spend_status: OutputSpendStatus,
}

#[derive(Debug, Serialize, Clone, PartialEq)]
#[serde(untagged)]
pub enum RecipientAddress {
    LegacyAddress(Address),
    SpAddress(SilentPaymentAddress),
    Data(Vec<u8>), // OpReturn output
}

impl RecipientAddress {
    /// Parse `value` and reject an address that is not valid on `network`.
    pub fn parse(value: &str, network: Network) -> Result<Self, Error> {
        if let Ok(sp_address) = SilentPaymentAddress::try_from(value) {
            let network = SpNetwork::from(network);
            if sp_address.get_network() != network {
                return Err(Error::SpNetworkMismatch {
                    address: sp_address.get_network(),
                    account: network,
                });
            }
            Ok(Self::SpAddress(sp_address))
        } else if let Ok(legacy_address) = Address::from_str(value) {
            Ok(Self::LegacyAddress(
                legacy_address.require_network(network)?,
            ))
        } else if let Ok(data) = Vec::from_hex(value) {
            Ok(Self::Data(data))
        } else {
            Err(Error::UnknownAddressType)
        }
    }
}

impl From<RecipientAddress> for String {
    fn from(value: RecipientAddress) -> Self {
        match value {
            RecipientAddress::LegacyAddress(address) => address.to_string(),
            RecipientAddress::SpAddress(sp_address) => sp_address.to_string(),
            RecipientAddress::Data(data) => data.to_lower_hex_string(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
pub enum SpendKey {
    Secret(SecretKey),
    Public(PublicKey),
}

impl TryInto<SecretKey> for SpendKey {
    type Error = Error;
    fn try_into(self) -> Result<SecretKey, Error> {
        match self {
            Self::Secret(k) => Ok(k),
            Self::Public(_) => Err(Error::MissingSecretKey),
        }
    }
}

impl From<&SpendKey> for PublicKey {
    fn from(value: &SpendKey) -> Self {
        match value {
            SpendKey::Secret(k) => {
                let secp = Secp256k1::signing_only();
                k.public_key(&secp)
            }
            SpendKey::Public(p) => *p,
        }
    }
}

impl From<SpendKey> for PublicKey {
    fn from(value: SpendKey) -> Self {
        (&value).into()
    }
}

impl From<SecretKey> for SpendKey {
    fn from(value: SecretKey) -> Self {
        Self::Secret(value)
    }
}

// The receiver: key material + address/output derivation.

#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
pub struct SpReceiver {
    scan_sk: SecretKey,
    spend_key: SpendKey,
    pub receiver: Receiver,
    network: Network,
}

#[cfg(test)]
use bitcoin::{key::constants::ONE, secp256k1::Scalar, XOnlyPublicKey};

#[cfg(test)]
impl Default for SpReceiver {
    fn default() -> Self {
        let default_sk = SecretKey::from_slice(&[0xcd; 32]).unwrap();
        let default_pubkey = XOnlyPublicKey::from_str(
            "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0",
        )
        .unwrap()
        .public_key(bitcoin::key::Parity::Even);
        Self {
            scan_sk: default_sk,
            spend_key: SpendKey::Secret(default_sk),
            receiver: Receiver::new(
                SpVersion::V0,
                default_pubkey,
                default_pubkey,
                Scalar::from_be_bytes(ONE).unwrap().into(),
                SpNetwork::Regtest,
            )
            .unwrap(),
            network: Network::Regtest,
        }
    }
}

impl SpReceiver {
    pub fn new(scan_sk: SecretKey, spend_key: SpendKey, network: Network) -> Result<Self, Error> {
        let secp = Secp256k1::new();
        Self::new_inner(scan_sk, spend_key, network, secp)
    }
    fn new_inner(
        scan_sk: SecretKey,
        spend_key: SpendKey,
        network: Network,
        secp: Secp256k1<All>,
    ) -> Result<Self, Error> {
        let scan_pubkey = scan_sk.public_key(&secp);
        let change_label = Label::new(scan_sk, 0);

        let receiver = Receiver::new(
            SpVersion::V0,
            scan_pubkey,
            (&spend_key).into(),
            change_label,
            network.into(),
        )?;

        Ok(Self {
            scan_sk,
            spend_key,
            receiver,
            network,
        })
    }
    #[cfg(feature = "mnemonic")]
    pub fn new_from_mnemonic(mnemonic: bip39::Mnemonic, network: Network) -> Result<Self, Error> {
        use bitcoin::bip32::ChildNumber;

        Self::new_from_mnemonic_with_passphrase_and_account(
            mnemonic,
            "",
            network,
            ChildNumber::from_hardened_idx(0).expect("zero"),
        )
    }

    #[cfg(feature = "mnemonic")]
    pub fn new_from_mnemonic_with_passphrase_and_account(
        mnemonic: bip39::Mnemonic,
        pp: &str,
        network: Network,
        account: bip32::ChildNumber,
    ) -> Result<Self, Error> {
        use bitcoin::bip32;

        let secp = Secp256k1::new();
        let seed = mnemonic.to_seed(pp);
        let master_xpriv =
            bip32::Xpriv::new_master(network, &seed).map_err(|_| Error::SeedDerivation)?;

        let mut scan_deriv = bip352_base_derivation(network, account);
        scan_deriv
            .push(bip32::ChildNumber::from_hardened_idx(SP_SCAN_KEY).expect("valid scan key"));
        scan_deriv
            .push(bip32::ChildNumber::from_normal_idx(SP_KEY_INDEX).expect("valid key index"));

        let scan = master_xpriv
            .derive_priv(&secp, &scan_deriv)
            .map_err(|_| Error::KeyDerivation("scan"))?
            .private_key;

        let spend = derive_spend_key(&master_xpriv, &secp, network, account)?;

        Self::new_inner(scan, spend.into(), network, secp)
    }

    pub fn get_receiving_address(&self) -> SilentPaymentAddress {
        self.receiver.get_receiving_address()
    }

    pub fn get_scan_key(&self) -> SecretKey {
        self.scan_sk
    }

    pub fn try_get_secret_spend_key(&self) -> Result<SecretKey, Error> {
        match self.spend_key {
            SpendKey::Public(_) => Err(Error::MissingSecretKey),
            SpendKey::Secret(sk) => Ok(sk),
        }
    }
}
