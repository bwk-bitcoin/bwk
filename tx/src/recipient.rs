use miniscript::{
    bitcoin::{
        self, absolute, address::NetworkUnchecked, secp256k1::PublicKey, Address, Network,
        ScriptBuf, TxOut, Weight, WitnessProgram, WitnessVersion,
    },
    Descriptor, DescriptorPublicKey,
};
use serde::{Deserialize, Serialize};

#[cfg(feature = "hashcover")]
use bwk_coin::derive_descriptor_with;
use bwk_coin::{derive_descriptor, ChangeTip, ChangeTipError, Coin, KeyChain};
use bwk_descriptor::wallet::{WalletDefiniteDescriptor, WalletDescriptor, WalletDescriptorExt};

#[cfg(feature = "hashcover")]
use crate::ShrincsKeys;

use crate::{
    error::Error,
    transaction::{Amount, Error as TxError},
};

/// Context passed during transaction finalization.
/// Contains all information needed to create output scripts.
pub struct FinalizationContext<'a> {
    /// Selected input coins
    pub inputs: &'a [Coin],
    /// Bitcoin network
    pub network: Network,
}

/// Trait for updating BIP375 fields on a PSBTv2's silent-payment inputs.
/// Implemented by signers in bwk-sp; the wallet never needs a private key to
/// build a template, so the default body is a no-op.
pub trait SpUpdater {
    fn update_sp_inputs(&self, _psbt: &mut bwk_psbt::PsbtV2, _coins: &[Coin]) -> Result<(), Error> {
        Ok(())
    }
}

/// Trait for types that can provide recipient output information.
/// Implemented by Address, SilentPaymentAddress, and Account types.
pub trait RecipientProvider: RecipientProviderClone {
    /// Weight of this output for fee estimation
    fn output_weight(&self) -> Weight;

    /// Create output script using finalization context.
    /// - For regular addresses: ignores context
    /// - For SP: left unset here; a signer derives it from the input hash
    /// - Fails when the script cannot be derived
    fn create_script(&mut self, ctx: &FinalizationContext) -> Result<ScriptBuf, TxError>;

    /// PSBT output metadata for signers (BIP32 derivation or BIP375 SP info)
    fn psbt_output_info(&self) -> PsbtOutputInfo;

    /// Whether this recipient is a Silent Payment address.
    fn is_silent_payment(&self) -> bool {
        false
    }

    /// Whether this is a change output (KeyChain::Change in origin)
    fn is_change(&self) -> bool {
        false
    }

    /// The amount for this output
    fn amount(&self) -> Amount;

    /// Set the amount (used for Max output resolution)
    fn set_amount(&mut self, amount: Amount);

    /// Convert to PSBT output metadata
    fn to_psbt_output(&self) -> Result<bitcoin::psbt::Output, Error> {
        Ok(bitcoin::psbt::Output::default())
    }

    /// Network for this recipient
    fn network(&self) -> Network;
}

/// Helper trait for cloning boxed RecipientProvider
pub trait RecipientProviderClone {
    fn clone_box(&self) -> Box<dyn RecipientProvider>;
}

impl<T> RecipientProviderClone for T
where
    T: RecipientProvider + Clone + 'static,
{
    fn clone_box(&self) -> Box<dyn RecipientProvider> {
        Box::new(self.clone())
    }
}

impl Clone for Box<dyn RecipientProvider> {
    fn clone(&self) -> Self {
        self.clone_box()
    }
}

/// PSBT output metadata - needed by signers
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum PsbtOutputInfo {
    /// Descriptor-based wallets (BIP32 derivation paths)
    Bip32 {
        origin: (KeyChain, u32),
        descriptor: WalletDescriptor,
    },
    /// Silent Payment outputs (BIP375)
    /// Contains PSBT_OUT_SP_V0_INFO (scan + spend pubkeys) and optional PSBT_OUT_SP_V0_LABEL
    SilentPayment {
        scan_pubkey: PublicKey,
        spend_pubkey: PublicKey,
        label: Option<u32>,
    },
    /// External address with no special metadata
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Recipient {
    pub address: Address<NetworkUnchecked>,
    pub amount: Amount,
    pub label: Option<String>,
    pub origin: Option<(KeyChain, u32 /* index */)>,
    pub descriptor: Option<WalletDescriptor>,
}

impl From<&Recipient> for TxOut {
    fn from(recip: &Recipient) -> Self {
        let value = match recip.amount {
            Amount::Value(v) => bitcoin::Amount::from_sat(v),
            Amount::Max(value) => {
                match value {
                    Some(v) => bitcoin::Amount::from_sat(v),
                    // NOTE: if value is None, that's mean simulation do
                    // NOT success, thus we put a dummy MAX_MONEY amount
                    // in order to be sure the transaction is not realistically
                    // spendable, but can be used for weight estimation
                    None => bitcoin::Amount::MAX_MONEY,
                }
            }
            Amount::Anchor => bitcoin::Amount::ZERO,
        };
        TxOut {
            value,
            script_pubkey: recip.address.clone().assume_checked().script_pubkey(),
        }
    }
}

impl From<Recipient> for TxOut {
    fn from(value: Recipient) -> Self {
        (&value).into()
    }
}

impl TryFrom<Recipient> for bitcoin::psbt::Output {
    type Error = Error;

    fn try_from(recip: Recipient) -> Result<Self, Self::Error> {
        recip.to_psbt_output()
    }
}

impl Recipient {
    pub fn to_psbt_output(&self) -> Result<bitcoin::psbt::Output, Error> {
        let (Some(descr), Some((kc, index))) = (&self.descriptor, &self.origin) else {
            return Ok(bitcoin::psbt::Output::default());
        };
        descriptor_output(self.clone().into(), &derive_descriptor(descr, *kc, *index)?)
    }
}

/// The PSBT output fields a signer needs to verify that `txout` pays the
/// script of `descr`.
pub fn descriptor_output(
    txout: TxOut,
    descr: &WalletDefiniteDescriptor,
) -> Result<bitcoin::psbt::Output, Error> {
    let dummy_tx = bitcoin::Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![],
        output: vec![txout],
    };

    let mut dummy_psbt = bitcoin::Psbt {
        unsigned_tx: dummy_tx,
        version: 0,
        xpub: Default::default(),
        proprietary: Default::default(),
        unknown: Default::default(),
        inputs: Default::default(),
        outputs: vec![bitcoin::psbt::Output::default()],
    };

    bwk_descriptor::updater::update_output(&mut dummy_psbt, 0, descr).map_err(|_| Error::Update)?;

    Ok(dummy_psbt.outputs[0].clone())
}

impl RecipientProvider for Recipient {
    fn output_weight(&self) -> Weight {
        let script = self.address.clone().assume_checked().script_pubkey();
        TxOut {
            value: bitcoin::Amount::MAX_MONEY,
            script_pubkey: script,
        }
        .weight()
    }

    fn create_script(&mut self, _ctx: &FinalizationContext) -> Result<ScriptBuf, TxError> {
        Ok(self.address.clone().assume_checked().script_pubkey())
    }

    fn psbt_output_info(&self) -> PsbtOutputInfo {
        match (&self.origin, &self.descriptor) {
            (Some(origin), Some(descriptor)) => PsbtOutputInfo::Bip32 {
                origin: *origin,
                descriptor: descriptor.clone(),
            },
            _ => PsbtOutputInfo::None,
        }
    }

    fn amount(&self) -> Amount {
        self.amount.clone()
    }

    fn set_amount(&mut self, amount: Amount) {
        self.amount = amount;
    }

    fn is_change(&self) -> bool {
        matches!(self.origin, Some((KeyChain::Change, _)))
    }

    fn to_psbt_output(&self) -> Result<bitcoin::psbt::Output, Error> {
        Recipient::to_psbt_output(self)
    }

    fn network(&self) -> Network {
        if let Some(descriptor) = &self.descriptor {
            let is_mainnet = descriptor
                .single_paths()
                .ok()
                .and_then(|d| d.first().cloned())
                .map(|d| {
                    d.plain_keys().iter().any(|k| {
                        matches!(k, DescriptorPublicKey::XPub(x) if x.xkey.network.is_mainnet())
                    })
                })
                .unwrap_or(false);
            if is_mainnet {
                Network::Bitcoin
            } else {
                Network::Signet
            }
        } else {
            Network::Signet
        }
    }
}

#[derive(Clone)]
pub struct LocalTipUpdater(u32);

impl LocalTipUpdater {
    pub fn new(tip: u32) -> Self {
        Self(tip)
    }
}

impl ChangeTip for LocalTipUpdater {
    fn next_index(&mut self) -> Result<u32, ChangeTipError> {
        self.0 += 1;
        Ok(self.0)
    }
}

/// RecipientProvider for change outputs in descriptor-based wallets.
///
/// Generic over `T: ChangeTip` to decouple from concrete wallet implementations.
/// The type parameter is erased when boxed into `Box<dyn RecipientProvider>`.
pub struct ChangeRecipientProvider<T: ChangeTip> {
    tip_updater: T,
    descriptor: WalletDescriptor,
    network: Network,
    amount: Amount,
    current_index: Option<u32>,
    #[cfg(feature = "hashcover")]
    shrincs_keys: Option<ShrincsKeys>,
}

impl ChangeRecipientProvider<LocalTipUpdater> {
    pub fn new(descriptor: WalletDescriptor, network: Network) -> Self {
        Self::new_with_updater(LocalTipUpdater::new(0), descriptor, network)
    }

    pub fn tip(mut self, tip: u32) -> Self {
        self.tip_updater = LocalTipUpdater::new(tip);
        self
    }
}

impl<T: ChangeTip> ChangeRecipientProvider<T> {
    pub fn new_with_updater(
        tip_updater: T,
        descriptor: WalletDescriptor,
        network: Network,
    ) -> Self {
        Self {
            tip_updater,
            descriptor,
            network,
            amount: Amount::Value(0),
            current_index: None,
            #[cfg(feature = "hashcover")]
            shrincs_keys: None,
        }
    }

    /// Derives the change scripts of a descriptor with SHRINCS keys through `keys`: a
    /// change index whose keys are missing fails [`RecipientProvider::create_script`]
    /// with [`TxError::MissingShrincsKey`].
    #[cfg(feature = "hashcover")]
    pub fn shrincs_keys(mut self, keys: ShrincsKeys) -> Self {
        self.shrincs_keys = Some(keys);
        self
    }
}

impl<T: ChangeTip> ChangeRecipientProvider<T> {
    #[cfg(not(feature = "hashcover"))]
    fn derive_at(&self, index: u32) -> Result<WalletDefiniteDescriptor, TxError> {
        Ok(derive_descriptor(
            &self.descriptor,
            KeyChain::Change,
            index,
        )?)
    }

    #[cfg(feature = "hashcover")]
    fn derive_at(&self, index: u32) -> Result<WalletDefiniteDescriptor, TxError> {
        Ok(match &self.shrincs_keys {
            Some(keys) => {
                derive_descriptor_with(&self.descriptor, KeyChain::Change, index, keys.as_ref())?
            }
            None => derive_descriptor(&self.descriptor, KeyChain::Change, index)?,
        })
    }

    /// The change script at `index`.
    fn script_at(&self, index: u32) -> Result<ScriptBuf, TxError> {
        Ok(self
            .derive_at(index)?
            .address(self.network)
            .map_err(|_| TxError::Descriptor)?
            .script_pubkey())
    }
}

impl<T: ChangeTip + Clone> Clone for ChangeRecipientProvider<T> {
    fn clone(&self) -> Self {
        Self {
            tip_updater: self.tip_updater.clone(),
            descriptor: self.descriptor.clone(),
            network: self.network,
            amount: self.amount.clone(),
            current_index: self.current_index,
            #[cfg(feature = "hashcover")]
            shrincs_keys: self.shrincs_keys.clone(),
        }
    }
}

impl<T: ChangeTip + Clone + 'static> RecipientProvider for ChangeRecipientProvider<T> {
    fn output_weight(&self) -> Weight {
        let script = match &self.descriptor {
            // The same size at every index, whose SHRINCS keys may not be issued yet.
            Descriptor::Mr(_) => ScriptBuf::new_witness_program(
                &WitnessProgram::new(WitnessVersion::V2, &[0; 32]).expect("a 32-byte v2 program"),
            ),
            _ => self.script_at(0).expect("change script at index 0"),
        };
        TxOut {
            value: bitcoin::Amount::MAX_MONEY,
            script_pubkey: script,
        }
        .weight()
    }

    fn create_script(&mut self, _ctx: &FinalizationContext) -> Result<ScriptBuf, TxError> {
        let index = self.tip_updater.next_index()?;
        self.current_index = Some(index);
        self.script_at(index)
    }

    fn psbt_output_info(&self) -> PsbtOutputInfo {
        let index = self
            .current_index
            .expect("psbt_output_info() called before create_script()");
        PsbtOutputInfo::Bip32 {
            origin: (KeyChain::Change, index),
            descriptor: self.descriptor.clone(),
        }
    }

    fn is_change(&self) -> bool {
        true
    }

    fn amount(&self) -> Amount {
        self.amount.clone()
    }

    fn set_amount(&mut self, amount: Amount) {
        self.amount = amount;
    }

    /// The change output's derivation fields, so a signer can verify the
    /// change pays back to the wallet. Empty before create_script().
    fn to_psbt_output(&self) -> Result<bitcoin::psbt::Output, Error> {
        let Some(index) = self.current_index else {
            return Ok(bitcoin::psbt::Output::default());
        };
        let descr = self.derive_at(index).map_err(|_| Error::Update)?;
        let txout = TxOut {
            value: bitcoin::Amount::ZERO,
            script_pubkey: descr.script_pubkey(),
        };
        descriptor_output(txout, &descr)
    }

    fn network(&self) -> Network {
        self.network
    }
}

#[cfg(all(test, feature = "hashcover"))]
mod tests {
    use bwk_coin::{derive_descriptor_with, KeyChain};
    use bwk_psbt::{p2mr::p2mr_output_tree, shrincs::shrincs_output_derivations};
    use miniscript::bitcoin::{Amount, Network, TxOut, WitnessVersion};

    use crate::{
        recipient::{
            ChangeRecipientProvider, FinalizationContext, PsbtOutputInfo, RecipientProvider,
        },
        test_hashcover::{descriptor, shrincs_key, shrincs_origin, table},
        transaction::Error,
    };

    fn context() -> FinalizationContext<'static> {
        FinalizationContext {
            inputs: &[],
            network: Network::Regtest,
        }
    }

    #[test]
    fn mr_change_derives_through_the_key_table() {
        let keys = table(&[5]);
        let mut change = ChangeRecipientProvider::new(descriptor(), Network::Regtest)
            .tip(4)
            .shrincs_keys(keys.clone());

        let script = change.create_script(&context()).unwrap();
        let expected = derive_descriptor_with(&descriptor(), KeyChain::Change, 5, keys.as_ref())
            .unwrap()
            .script_pubkey();
        assert_eq!(script, expected);
        assert_eq!(script.witness_version(), Some(WitnessVersion::V2));
        // Value (8), script size (1), OP_2 and the 32-byte merkle root (34).
        assert_eq!(change.output_weight().to_wu(), 4 * (8 + 1 + 34));
        assert_eq!(
            change.output_weight(),
            TxOut {
                value: Amount::MAX_MONEY,
                script_pubkey: script,
            }
            .weight()
        );
        let PsbtOutputInfo::Bip32 { origin, .. } = change.psbt_output_info() else {
            panic!("a change output has a BIP32 origin");
        };
        assert_eq!(origin, (KeyChain::Change, 5));

        let output = change.to_psbt_output().unwrap();
        assert_eq!(
            p2mr_output_tree(&output)
                .unwrap()
                .unwrap()
                .script_leaves()
                .count(),
            4
        );
        let derivations = shrincs_output_derivations(&output).unwrap();
        assert_eq!(derivations.len(), 2);
        for seed in [1, 2] {
            let derivation = &derivations[&shrincs_key(seed, 1, 5).to_byte_array()];
            assert_eq!(derivation.key_source, shrincs_origin(seed, 1, 5));
            assert_eq!(derivation.leaf_hashes.len(), 2);
        }
    }

    #[test]
    fn mr_change_index_without_keys_is_an_error() {
        let mut change = ChangeRecipientProvider::new(descriptor(), Network::Regtest)
            .tip(5)
            .shrincs_keys(table(&[5]));
        let (fingerprint, path) = shrincs_origin(1, 1, 6);
        let missing = Error::MissingShrincsKey { fingerprint, path };
        assert_eq!(
            change.create_script(&context()).unwrap_err().to_string(),
            missing.to_string()
        );
        assert_eq!(
            missing.to_string(),
            format!("no SHRINCS key at [{fingerprint}/87'/1'/0'/2/1/6] in the key table")
        );

        let mut without_table = ChangeRecipientProvider::new(descriptor(), Network::Regtest).tip(4);
        let (fingerprint, path) = shrincs_origin(1, 1, 5);
        assert!(matches!(
            without_table.create_script(&context()),
            Err(Error::MissingShrincsKey { fingerprint: f, path: p }) if f == fingerprint && p == path
        ));
    }
}
