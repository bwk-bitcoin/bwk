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

/// The BIP352 scan derivation path, `m/352'/{0,1}'/account'/1'/0`. Shared by
/// [`SpReceiver`]'s mnemonic constructors and a later BIP376 updater.
pub fn scan_path(network: Network, account: bip32::ChildNumber) -> bip32::DerivationPath {
    let mut path = bip352_base_derivation(network, account);
    path.push(bip32::ChildNumber::from_hardened_idx(SP_SCAN_KEY).expect("valid scan key"));
    path.push(bip32::ChildNumber::from_normal_idx(SP_KEY_INDEX).expect("valid key index"));
    path.into()
}

/// The BIP352 spend derivation path, `m/352'/{0,1}'/account'/0'/0`. Shared by
/// [`SpReceiver`], `bwk_sp::signer::SpSigner`, and a later BIP376 updater.
pub fn spend_path(network: Network, account: bip32::ChildNumber) -> bip32::DerivationPath {
    let mut path = bip352_base_derivation(network, account);
    path.push(bip32::ChildNumber::from_hardened_idx(SP_SPEND_KEY).expect("valid spend key"));
    path.push(bip32::ChildNumber::from_normal_idx(SP_KEY_INDEX).expect("valid key index"));
    path.into()
}

/// Derive the BIP352 spend secret key (`b_spend`) at [`spend_path`]. Shared by
/// [`SpReceiver`] and `bwk_sp::signer::SpSigner`, the only two owners of this
/// key.
pub fn derive_spend_key(
    master_xpriv: &bip32::Xpriv,
    secp: &Secp256k1<All>,
    network: Network,
    account: bip32::ChildNumber,
) -> Result<SecretKey, Error> {
    master_xpriv
        .derive_priv(secp, &spend_path(network, account))
        .map_err(|_| Error::KeyDerivation("spend"))
        .map(|k| k.private_key)
}

/// Derives the BIP32 master fingerprint from `mnemonic`, without handing back
/// any private key material. Lets a consumer cache a [`bip32::Fingerprint`]
/// for BIP376 key-origin metadata without ever holding a master xpriv.
#[cfg(feature = "mnemonic")]
pub fn mnemonic_fingerprint(mnemonic: &str, network: Network) -> Option<bip32::Fingerprint> {
    let mnemonic = bip39::Mnemonic::from_str(mnemonic).ok()?;
    let seed = mnemonic.to_seed("");
    let master = bip32::Xpriv::new_master(network, &seed).ok()?;
    Some(master.fingerprint(&Secp256k1::new()))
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

// The receiver: key material + address/output derivation.

#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
pub struct SpReceiver {
    scan_sk: SecretKey,
    spend_pk: PublicKey,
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
            spend_pk: default_sk.public_key(&Secp256k1::new()),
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
    pub fn new(scan_sk: SecretKey, spend_pk: PublicKey, network: Network) -> Result<Self, Error> {
        let secp = Secp256k1::new();
        Self::new_inner(scan_sk, spend_pk, network, secp)
    }
    fn new_inner(
        scan_sk: SecretKey,
        spend_pk: PublicKey,
        network: Network,
        secp: Secp256k1<All>,
    ) -> Result<Self, Error> {
        let scan_pubkey = scan_sk.public_key(&secp);
        let change_label = Label::new(scan_sk, 0);

        let receiver = Receiver::new(
            SpVersion::V0,
            scan_pubkey,
            spend_pk,
            change_label,
            network.into(),
        )?;

        Ok(Self {
            scan_sk,
            spend_pk,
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

        let scan = master_xpriv
            .derive_priv(&secp, &scan_path(network, account))
            .map_err(|_| Error::KeyDerivation("scan"))?
            .private_key;

        let spend = derive_spend_key(&master_xpriv, &secp, network, account)?;

        Self::new_inner(scan, spend.public_key(&secp), network, secp)
    }

    pub fn get_receiving_address(&self) -> SilentPaymentAddress {
        self.receiver.get_receiving_address()
    }

    pub fn get_scan_key(&self) -> SecretKey {
        self.scan_sk
    }

    pub fn spend_pubkey(&self) -> PublicKey {
        self.spend_pk
    }
}

#[cfg(all(test, feature = "mnemonic"))]
mod tests {
    use bip377::{
        backend::{rust_bitcoin::RustBitcoin as CodecBackend, Backend},
        ll::{
            request::{Scan, SpKeys},
            types::DerivationPath,
        },
    };
    use bitcoin::{
        bip32,
        secp256k1::{Secp256k1, SecretKey},
        Network,
    };
    use bwk_address::backend::rust_bitcoin::SilentPaymentAddress;

    use crate::{
        core::{receiving::Label, SpVersion},
        receiver::{derive_spend_key, scan_path, spend_path, SpReceiver},
    };

    const TEST_MNEMONIC: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
        abandon abandon abandon about";

    fn test_mnemonic() -> bip39::Mnemonic {
        bip39::Mnemonic::parse(TEST_MNEMONIC).unwrap()
    }

    #[test]
    fn mnemonic_receiver_holds_no_secret_spend_key() {
        let secp = Secp256k1::new();
        let network = Network::Signet;
        let account = bip32::ChildNumber::from_hardened_idx(0).unwrap();

        let receiver = SpReceiver::new_from_mnemonic(test_mnemonic(), network).unwrap();

        let seed = test_mnemonic().to_seed("");
        let master_xpriv = bip32::Xpriv::new_master(network, &seed).unwrap();
        let expected_spend_pk = derive_spend_key(&master_xpriv, &secp, network, account)
            .unwrap()
            .public_key(&secp);

        assert_eq!(receiver.spend_pubkey(), expected_spend_pk);
    }

    #[test]
    fn watch_only_and_mnemonic_receivers_match() {
        let secp = Secp256k1::new();
        let network = Network::Signet;
        let account = bip32::ChildNumber::from_hardened_idx(0).unwrap();

        let mnemonic_receiver = SpReceiver::new_from_mnemonic(test_mnemonic(), network).unwrap();

        let seed = test_mnemonic().to_seed("");
        let master_xpriv = bip32::Xpriv::new_master(network, &seed).unwrap();
        let scan_sk = master_xpriv
            .derive_priv(&secp, &scan_path(network, account))
            .unwrap()
            .private_key;
        let spend_pk = derive_spend_key(&master_xpriv, &secp, network, account)
            .unwrap()
            .public_key(&secp);

        let watch_only_receiver = SpReceiver::new(scan_sk, spend_pk, network).unwrap();

        assert_eq!(
            mnemonic_receiver.get_receiving_address(),
            watch_only_receiver.get_receiving_address()
        );
    }

    /// The recipe a signer follows for a silent payment Address Verification request
    /// (bip377 `DescriptorBody::SpKeys`): from its own seed, derive the spend
    /// key at the path the request names, derive the scan key at its path or take the
    /// scan private key the request carries, apply the label `DERIV` names, if any,
    /// then encode the address.
    fn signer_address(
        master_xpriv: &bip32::Xpriv,
        keys: &SpKeys,
        label: Option<u32>,
        network: Network,
    ) -> SilentPaymentAddress {
        let secp = Secp256k1::new();
        assert_eq!(
            CodecBackend::from_ll_fingerprint(&keys.fingerprint),
            master_xpriv.fingerprint(&secp)
        );
        let spend_pk = master_xpriv
            .derive_priv(&secp, &CodecBackend::from_ll_path(&keys.spend_path))
            .unwrap()
            .private_key
            .public_key(&secp);
        let scan_sk = match &keys.scan {
            Scan::Path(path) => {
                master_xpriv
                    .derive_priv(&secp, &CodecBackend::from_ll_path(path))
                    .unwrap()
                    .private_key
            }
            Scan::Key(key) => CodecBackend::from_ll_secret_key(key).unwrap(),
        };
        let m_pubkey = match label {
            Some(m) => spend_pk
                .add_exp_tweak(&secp, Label::new(scan_sk, m).as_inner())
                .unwrap(),
            None => spend_pk,
        };
        SilentPaymentAddress::new(
            scan_sk.public_key(&secp),
            m_pubkey,
            network.into(),
            SpVersion::V0.as_u8(),
        )
        .unwrap()
    }

    #[test]
    fn sp_keys_rebuild_the_receiving_address() {
        let secp = Secp256k1::new();
        let network = Network::Signet;
        let account = bip32::ChildNumber::from_hardened_idx(0).unwrap();
        let receiver = SpReceiver::new_from_mnemonic(test_mnemonic(), network).unwrap();

        let seed = test_mnemonic().to_seed("");
        let master_xpriv = bip32::Xpriv::new_master(network, &seed).unwrap();
        let keys = SpKeys {
            fingerprint: CodecBackend::to_ll_fingerprint(&master_xpriv.fingerprint(&secp)),
            spend_path: CodecBackend::to_ll_path(&spend_path(network, account)),
            scan: Scan::Path(CodecBackend::to_ll_path(&scan_path(network, account))),
        };

        assert_eq!(
            signer_address(&master_xpriv, &keys, None, network),
            receiver.get_receiving_address()
        );
    }

    /// BIP-352 test vector "Receiving with labels: label with even parity": its scan
    /// key is foreign to a signer whose master key is the vector's spend key, at the
    /// empty spend path, and each label rebuilds the vector's address for it.
    #[test]
    fn sp_keys_with_a_foreign_scan_key_rebuild_the_labelled_addresses() {
        let secp = Secp256k1::new();
        let network = Network::Bitcoin;
        let spend_sk: SecretKey =
            "9d6ad855ce3417ef84e836892e5a56392bfba05fa5d97ccea30e266f540e08b3"
                .parse()
                .unwrap();
        let scan_sk: SecretKey = "0f694e068028a717f8af6b9411f9a133dd3565258714cc226594b34db90c1f2c"
            .parse()
            .unwrap();
        let master_xpriv = bip32::Xpriv {
            network: network.into(),
            depth: 0,
            parent_fingerprint: bip32::Fingerprint::default(),
            child_number: bip32::ChildNumber::from_normal_idx(0).unwrap(),
            private_key: spend_sk,
            chain_code: bip32::ChainCode::from([0; 32]),
        };
        let keys = SpKeys {
            fingerprint: CodecBackend::to_ll_fingerprint(&master_xpriv.fingerprint(&secp)),
            spend_path: DerivationPath(vec![]),
            scan: Scan::Key(CodecBackend::to_ll_secret_key(&scan_sk)),
        };

        let expected = [
            (
                None,
                "sp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgqjuexzk6murw56suy3e0rd2cgqvycxttddwsvgxe2usfpxumr70xc9pkqwv",
            ),
            (
                Some(2),
                "sp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgqjex54dmqmmv6rw353tsuqhs99ydvadxzrsy9nuvk74epvee55drs734pqq",
            ),
            (
                Some(3),
                "sp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgqsg59z2rppn4qlkx0yz9sdltmjv3j8zgcqadjn4ug98m3t6plujsq9qvu5n",
            ),
            (
                Some(1001337),
                "sp1qqgste7k9hx0qftg6qmwlkqtwuy6cycyavzmzj85c6qdfhjdpdjtdgq7c2zfthc6x3a5yecwc52nxa0kfd20xuz08zyrjpfw4l2j257yq6qgnkdh5",
            ),
        ];
        for (label, address) in expected {
            assert_eq!(
                signer_address(&master_xpriv, &keys, label, network).to_string(),
                address,
                "label {label:?}"
            );
        }
    }

    #[test]
    fn bip352_paths_match_bip352() {
        let account = bip32::ChildNumber::from_hardened_idx(0).unwrap();

        assert_eq!(
            scan_path(Network::Bitcoin, account).to_string(),
            "352'/0'/0'/1'/0"
        );
        assert_eq!(
            spend_path(Network::Bitcoin, account).to_string(),
            "352'/0'/0'/0'/0"
        );
        assert_eq!(
            scan_path(Network::Signet, account).to_string(),
            "352'/1'/0'/1'/0"
        );
        assert_eq!(
            spend_path(Network::Signet, account).to_string(),
            "352'/1'/0'/0'/0"
        );
    }
}
