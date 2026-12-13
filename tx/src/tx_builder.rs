#[cfg(feature = "hashcover")]
use crate::mr::MrInputs;
use crate::{
    coin_selection::{CoinSelector, DefaultCoinSelector},
    recipient::{Recipient, RecipientProvider, SpUpdater},
    transaction::{
        process_transaction, tx_estimated_weight, Amount, Error, Fees, TransactionResult,
        TxTemplate,
    },
    DUST_AMOUNT,
};
use bitcoin::Psbt;
use bwk_coin::{Coin, CoinSource};
use bwk_psbt::PsbtV2;

#[cfg(feature = "test")]
use {
    crate::{
        recipient::{FinalizationContext, PsbtOutputInfo},
        transaction::Warning,
    },
    bitcoin::bip32::ChildNumber,
    bitcoin::Network,
    bwk_coin::{CoinSpendInfo, CoinStatus, KeyChain},
    bwk_descriptor::{
        derivator::SpkDerivator,
        descriptor::{tr_path, wpkh_path},
        wallet::{to_wallet, WalletDescriptorExt},
    },
    bwk_sign::{hot_signer::HotSigner, signer::Signer},
    bwk_utils::test::{
        corepc_node, generate_blocks, get_tx, get_tx_height, random_input, random_output, txid,
    },
    miniscript::bitcoin::{
        self,
        key::rand::{self, random, Rng},
        OutPoint, ScriptBuf, Sequence, TxOut,
    },
    miniscript::{Descriptor, DescriptorPublicKey},
    std::collections::BTreeMap,
};

pub struct TxBuilder {
    change_provider: Box<dyn RecipientProvider>,
    pub tx_template: TxTemplate,
    coin_source: Option<Box<dyn CoinSource>>,
    sp_updater: Option<Box<dyn SpUpdater>>,
    coin_selector: Box<dyn CoinSelector>,
    max_fee_percent: u8,
    max_fee_amount: u64,
    #[cfg(feature = "hashcover")]
    mr_inputs: Option<MrInputs>,
    #[cfg(feature = "test")]
    derivator: Option<SpkDerivator>,
}

/// The spendable coins of the coin source, weighed by [`MrInputs::weigh`].
#[cfg(feature = "hashcover")]
struct WeighedCoins(Vec<Coin>);

#[cfg(feature = "hashcover")]
impl CoinSource for WeighedCoins {
    fn spendable_coins(&self) -> Vec<Coin> {
        self.0.clone()
    }
}

impl TxBuilder {
    pub fn new(change_provider: Box<dyn RecipientProvider>) -> Self {
        TxBuilder {
            change_provider,
            tx_template: TxTemplate {
                inputs: vec![],
                outputs: vec![],
                fees: Fees::MilliSatsVb(1_000),
                dust_threshold: DUST_AMOUNT,
            },
            coin_source: None,
            sp_updater: None,
            coin_selector: Box::new(DefaultCoinSelector::default()),
            max_fee_percent: 10,
            max_fee_amount: 2_000_000,
            #[cfg(feature = "hashcover")]
            mr_inputs: None,
            #[cfg(feature = "test")]
            derivator: None,
        }
    }

    #[cfg(feature = "test")]
    pub fn new_with_derivator(
        change_provider: Box<dyn RecipientProvider>,
        derivator: SpkDerivator,
    ) -> Self {
        TxBuilder {
            change_provider,
            tx_template: TxTemplate {
                inputs: vec![],
                outputs: vec![],
                fees: Fees::MilliSatsVb(1_000),
                dust_threshold: DUST_AMOUNT,
            },
            coin_source: Some(Box::new(BTreeMap::new())),
            sp_updater: None,
            coin_selector: Box::new(DefaultCoinSelector::default()),
            max_fee_percent: 10,
            max_fee_amount: 2_000_000,
            #[cfg(feature = "hashcover")]
            mr_inputs: None,
            derivator: Some(derivator),
        }
    }
    pub fn network(&self) -> bitcoin::Network {
        self.change_provider.network()
    }
    pub fn coin_source(mut self, coin_source: Box<dyn CoinSource>) -> Self {
        self.coin_source = Some(coin_source);
        self
    }
    pub fn sp_updater(mut self, updater: Box<dyn SpUpdater>) -> Self {
        self.sp_updater = Some(updater);
        self
    }
    pub fn coin_selector(mut self, coin_selector: Box<dyn CoinSelector>) -> Self {
        self.coin_selector = coin_selector;
        self
    }
    /// Spend mr() coins through `mr`: weighed for the leaves it allows, their PSBT
    /// inputs filled from its SHRINCS key table. Without it an mr() coin has the
    /// worst case weight it was scanned with, and its PSBT input fails.
    #[cfg(feature = "hashcover")]
    pub fn mr_inputs(mut self, mr: MrInputs) -> Self {
        self.mr_inputs = Some(mr);
        self
    }
    pub fn max_fee_percent(mut self, pct: u8) -> Self {
        self.max_fee_percent = pct;
        self
    }
    pub fn max_fee_amount(mut self, sats: u64) -> Self {
        self.max_fee_amount = sats;
        self
    }
    /// A change or max drain below `sats` goes to the fee instead of an output.
    pub fn dust_threshold(mut self, sats: u64) -> Self {
        self.tx_template.dust_threshold = sats;
        self
    }
    pub fn fee(mut self, fee: u64) -> Self {
        self.tx_template.fees = Fees::Sats(fee);
        self
    }
    pub fn feerate(mut self, feerate: u64) -> Self {
        self.tx_template.fees = Fees::MilliSatsVb(feerate);
        self
    }
    /// Replace current template inputs by new set of inputs
    pub fn inputs(mut self, inputs: Vec<Coin>) -> Self {
        self.tx_template.inputs = inputs;
        self
    }
    /// Add input to the set of inputs
    pub fn add_input(&mut self, coin: Coin) {
        if !self.tx_template.inputs.contains(&coin) {
            self.tx_template.inputs.push(coin);
        }
    }
    /// Add all spendable coins from the coin source as inputs (for drain)
    pub fn drain_inputs(&mut self) -> Result<(), Error> {
        for coin in self.spendable_coins()? {
            self.add_input(coin);
        }
        Ok(())
    }
    /// Replace current template outputs by new set of outputs
    pub fn outputs(mut self, recipients: Vec<Box<dyn RecipientProvider>>) -> Self {
        self.tx_template.outputs = recipients;
        self
    }
    /// Add output to the set of outputs
    pub fn add_output(&mut self, recipient: impl RecipientProvider + 'static) {
        self.tx_template.outputs.push(Box::new(recipient));
    }
    /// Initialise a new template
    pub fn new_template(&mut self) {
        self.tx_template = TxTemplate {
            inputs: vec![],
            outputs: vec![],
            fees: Fees::MilliSatsVb(1_000),
            dust_threshold: self.tx_template.dust_threshold,
        };
    }
    /// Send <amount> to <address>
    pub fn send_to(&mut self, address: bitcoin::Address, amount: u64) {
        let recipient = Recipient {
            address: address.as_unchecked().clone(),
            amount: Amount::Value(amount),
            label: None,
            origin: None,
            descriptor: None,
        };
        self.tx_template.outputs.push(Box::new(recipient));
    }
    /// Send <amount> to <address> w/ <label>
    pub fn send_to_with_label<T>(&mut self, address: bitcoin::Address, amount: u64, label: T)
    where
        T: Into<String>,
    {
        let label = Some(label.into());
        let recipient = Recipient {
            address: address.as_unchecked().clone(),
            amount: Amount::Value(amount),
            label,
            origin: None,
            descriptor: None,
        };
        self.tx_template.outputs.push(Box::new(recipient));
    }
    /// The `(selector, source)` pair used for auto coin selection,
    /// when this builder has a coin source configured.
    fn selection(&self) -> Option<(&dyn CoinSelector, &dyn CoinSource)> {
        self.coin_source
            .as_deref()
            .map(|src| (self.coin_selector.as_ref(), src))
    }

    /// Try to craft a transaction from the current TxTemplate and output a TransactionResult.
    ///
    /// When the template has no inputs, inputs are auto-selected using the
    /// registered coin selector + coin source (see [`Self::coin_selector`] /
    /// [`Self::coin_source`]). Pre-adding inputs bypasses selection. The mr() coins
    /// of both are weighed by the `MrInputs` set with `mr_inputs` (feature `hashcover`).
    pub fn simulate(&self) -> TransactionResult {
        #[cfg(feature = "hashcover")]
        if let Some(mr) = &self.mr_inputs {
            return self.simulate_mr(mr);
        }
        process_transaction(
            self.tx_template.clone(),
            Some(self.change_provider.as_ref()),
            self.selection(),
        )
    }

    #[cfg(feature = "hashcover")]
    fn simulate_mr(&self, mr: &MrInputs) -> TransactionResult {
        let weighed = self.weigh_template(mr).and_then(|template| {
            let source = self.weigh_source(&template)?;
            Ok((template, source))
        });
        match weighed {
            Ok((template, source)) => process_transaction(
                template,
                Some(self.change_provider.as_ref()),
                source
                    .as_ref()
                    .map(|src| (self.coin_selector.as_ref(), src as &dyn CoinSource)),
            ),
            Err(error) => TransactionResult {
                error: Some(error),
                ..TransactionResult::from_template(&self.tx_template)
            },
        }
    }

    /// The template, its mr() inputs weighed by `mr`.
    #[cfg(feature = "hashcover")]
    fn weigh_template(&self, mr: &MrInputs) -> Result<TxTemplate, Error> {
        let mut template = self.tx_template.clone();
        template.inputs = template
            .inputs
            .into_iter()
            .map(|coin| mr.weigh(coin))
            .collect::<Result<_, _>>()?;
        Ok(template)
    }

    /// The coins to select from when `template` has no inputs, weighed by
    /// [`Self::spendable_coins`].
    #[cfg(feature = "hashcover")]
    fn weigh_source(&self, template: &TxTemplate) -> Result<Option<WeighedCoins>, Error> {
        if self.coin_source.is_none() || !template.inputs.is_empty() {
            return Ok(None);
        }
        Ok(Some(WeighedCoins(self.spendable_coins()?)))
    }

    /// The spendable coins of the coin source, each weighed by [`Self::weigh`].
    fn spendable_coins(&self) -> Result<Vec<Coin>, Error> {
        let Some(source) = &self.coin_source else {
            return Ok(vec![]);
        };
        source
            .spendable_coins()
            .into_iter()
            .map(|coin| self.weigh(coin))
            .collect()
    }

    /// `coin`, weighed by the `MrInputs` set with `mr_inputs` (feature `hashcover`) when
    /// it spends an mr() descriptor.
    fn weigh(&self, coin: Coin) -> Result<Coin, Error> {
        #[cfg(feature = "hashcover")]
        if let Some(mr) = &self.mr_inputs {
            return mr.weigh(coin);
        }
        Ok(coin)
    }

    /// Run `process_transaction` and resolve the change recipient, without
    /// finalizing. Shared by [`Self::generate`] and [`Self::generate_v2`].
    fn final_template(&self) -> Result<(TxTemplate, Option<Box<dyn RecipientProvider>>), Error> {
        let res = self.simulate();

        if let Some(error) = res.error {
            return Err(error);
        }

        let change_recip: Option<Box<dyn RecipientProvider>> =
            if let Some(change_value) = res.change {
                let mut change = self.change_provider.clone_box();
                change.set_amount(Amount::Value(change_value.to_sat()));
                Some(change)
            } else {
                None
            };

        Ok((res.tx_template, change_recip))
    }

    /// Generate a signable PSBT from the current TxTemplate. Fails if any
    /// output is a silent payment: a v0 PSBT has no field to carry the scan
    /// and spend keys a signer would need, use [`Self::generate_v2`] instead.
    pub fn generate(&mut self) -> Result<Psbt, Error> {
        let (template, change_recip) = self.final_template()?;

        #[cfg(feature = "hashcover")]
        if let Some(mr) = &self.mr_inputs {
            return template.finalize_mr(
                change_recip,
                true,
                self.change_provider.network(),
                self.max_fee_percent,
                self.max_fee_amount,
                false,
                mr,
            );
        }

        template.finalize(
            change_recip,
            true,
            self.change_provider.network(),
            self.max_fee_percent,
            self.max_fee_amount,
            false,
        )
    }

    /// Generate a native PSBTv2 from the current TxTemplate. No private key
    /// is involved: silent-payment outputs are left with no script for a
    /// signer to derive, unless a registered [`SpUpdater`] fills them in.
    pub fn generate_v2(&mut self) -> Result<PsbtV2, Error> {
        let (template, change_recip) = self.final_template()?;

        #[cfg(feature = "hashcover")]
        if let Some(mr) = &self.mr_inputs {
            return template.finalize_v2_mr(
                change_recip,
                true,
                self.sp_updater.as_deref(),
                self.change_provider.network(),
                self.max_fee_percent,
                self.max_fee_amount,
                false,
                mr,
            );
        }

        template.finalize_v2(
            change_recip,
            true,
            self.sp_updater.as_deref(),
            self.change_provider.network(),
            self.max_fee_percent,
            self.max_fee_amount,
            false,
        )
    }
    /// Set the feerate from a sat/vB value, converting to the msat/vB unit the
    /// builder uses internally (saturating to avoid overflow on absurd inputs).
    ///
    /// Convenience over [`Self::feerate`] (which expects msat/vB) so callers do
    /// not have to hand-multiply by 1_000.
    pub fn feerate_sat_vb(self, sat_vb: u64) -> Self {
        self.feerate(sat_vb.saturating_mul(1_000))
    }
    pub fn select_coins(
        &self,
        target: u64,
        feerate: u64, /* msats/vb */
    ) -> Result<Vec<Coin>, Error> {
        // NOTE: target must contains fees for base tx + outputs
        if self.coin_source.is_none() {
            return Ok(vec![]);
        }
        Ok(self
            .coin_selector
            .select_coins(self.spendable_coins()?, target, feerate))
    }
    /// Run the configured coin selection for `target` (which must already
    /// include fees for the base tx + outputs) at `feerate` (msat/vB) and add
    /// the selected coins as inputs via [`Self::add_input`].
    pub fn auto_select_coins(
        &mut self,
        target: u64,
        feerate: u64, /* msats/vb */
    ) -> Result<Vec<Coin>, Error> {
        let coins = self.select_coins(target, feerate)?;
        for c in &coins {
            self.add_input(c.clone());
        }
        Ok(coins)
    }
    /// Materialize a single spendable [`Coin`] by its outpoint WITHOUT running
    /// coin selection.
    pub fn coin_by_outpoint(&self, outpoint: bitcoin::OutPoint) -> Result<Option<Coin>, Error> {
        let Some(source) = &self.coin_source else {
            return Ok(None);
        };
        source
            .spendable_coins()
            .into_iter()
            .find(|c| c.outpoint == outpoint)
            .map(|coin| self.weigh(coin))
            .transpose()
    }
    fn pay_with_label(
        &mut self,
        amount: u64,
        address: bitcoin::Address,
        feerate: u64, /* msats/vb */
        label: Option<String>,
    ) -> Result<bitcoin::Psbt, Error> {
        self.new_template();
        self._pay_with_label(Amount::Value(amount), address, feerate, label)
    }
    pub fn pay(
        &mut self,
        amount: u64,
        address: bitcoin::Address,
        feerate: u64, /* msats/vb */
    ) -> Result<bitcoin::Psbt, Error> {
        self.pay_with_label(amount, address, feerate, None)
    }
    pub fn sweep_with_label(
        &mut self,
        address: bitcoin::Address,
        feerate: u64, /* msats/vb */
        label: Option<String>,
    ) -> Result<bitcoin::Psbt, Error> {
        self._pay_with_label(Amount::Max(None), address, feerate, label)
    }
    pub fn sweep(
        &mut self,
        address: bitcoin::Address,
        feerate: u64, /* msats/vb */
    ) -> Result<bitcoin::Psbt, Error> {
        self._pay_with_label(Amount::Max(None), address, feerate, None)
    }
    fn _pay_with_label(
        &mut self,
        amount: Amount,
        address: bitcoin::Address,
        feerate: u64, /* msats/vb */
        label: Option<String>,
    ) -> Result<bitcoin::Psbt, Error> {
        let recipient = Recipient {
            address: address.as_unchecked().clone(),
            amount: amount.clone(),
            label,
            origin: None,
            descriptor: None,
        };
        self.add_output(recipient);
        let base_fee = tx_estimated_weight(&self.tx_template).to_vbytes_ceil() * feerate / 1000;
        let coins = if !self.tx_template.inputs.is_empty() {
            self.tx_template.inputs.clone()
        } else {
            match amount {
                Amount::Value(a) => self.select_coins(a + base_fee, feerate)?,
                Amount::Max(_) => self.spendable_coins()?,
                Amount::Anchor => return Err(Error::PayToAnchor),
            }
        };
        if coins.is_empty() {
            return Err(Error::CoinSelection);
        }
        for c in coins {
            self.add_input(c);
        }
        let res = self.simulate();
        let psbt = self.generate()?;
        let tx_weight = psbt.unsigned_tx.weight().to_vbytes_ceil();
        let min_fee = tx_weight * feerate / 1000;
        if let Some(fees) = res.fees {
            if min_fee > fees.to_sat() {
                Err(Error::CoinSelectionFee)
            } else {
                Ok(psbt)
            }
        } else {
            Err(Error::CoinSelectionFee)
        }
    }
}

#[cfg(feature = "test")]
impl TxBuilder {
    fn derivator(&self) -> &SpkDerivator {
        self.derivator
            .as_ref()
            .expect("derivator required for this test method")
    }

    pub fn mark_tx_mined(&mut self) {
        use bwk_coin::max_input_satisfaction_size;

        let this_descriptor = self.derivator().descriptor();

        if let Some(source) = self.coin_source.as_mut() {
            for coin in &self.tx_template.inputs {
                source.remove_coin(coin);
            }
        }
        if let Some(source) = self.coin_source.as_mut() {
            let txid = self.tx_template.tx().unwrap().compute_txid();
            for (pos, recipient) in self.tx_template.outputs.iter_mut().enumerate() {
                // Check if this output is a BIP32 change output belonging to this wallet
                if let PsbtOutputInfo::Bip32 { origin, descriptor } = recipient.psbt_output_info() {
                    if descriptor == this_descriptor {
                        // Create TxOut from recipient
                        let value = match recipient.amount() {
                            Amount::Value(v) => bitcoin::Amount::from_sat(v),
                            Amount::Max(Some(v)) => bitcoin::Amount::from_sat(v),
                            Amount::Max(None) | Amount::Anchor => continue,
                        };
                        let txout = bitcoin::TxOut {
                            value,
                            script_pubkey: recipient
                                .create_script(&FinalizationContext {
                                    inputs: &self.tx_template.inputs,
                                    network: bitcoin::Network::Bitcoin,
                                })
                                .unwrap(),
                        };
                        let coin = Coin {
                            txout,
                            outpoint: OutPoint {
                                txid,
                                vout: pos as u32,
                            },
                            height: Some(0),
                            sequence: Sequence::ZERO,
                            status: CoinStatus::Confirmed,
                            label: None,
                            satisfaction_size: max_input_satisfaction_size(&descriptor) as u64,
                            spend_info: CoinSpendInfo::Bip32 {
                                coin_path: origin,
                                descriptor,
                            },
                        };
                        source.add_coin(coin);
                    }
                }
            }
        }
    }
    pub fn receive_coin(&mut self, coin: Coin) {
        let this_descriptor = self.derivator().descriptor();
        let matches = match &coin.spend_info {
            CoinSpendInfo::Bip32 { descriptor, .. } => *descriptor == this_descriptor,
            CoinSpendInfo::Sp { .. } => false,
        };
        if !matches {
            return;
        }
        if let Some(source) = self.coin_source.as_mut() {
            source.add_coin(coin);
        }
    }
    pub fn funding_input(&mut self, amount: u64) {
        let index: u8 = random();
        let coin = test::receive_coin(amount, self.derivator(), index as u32);
        self.tx_template.inputs.push(coin);
    }
    pub fn self_recipient(&mut self, amount: u64) -> Recipient {
        let index: u8 = random();
        test::self_recipient(amount, self.derivator(), index as u32)
    }
    pub fn dummy_external_output(&mut self, amount: u64) {
        let recipient = test::external_recipient(amount);
        self.tx_template.outputs.push(Box::new(recipient));
    }
    pub fn dummy_external_output_max(&mut self) {
        let recipient = test::external_recipient_max();
        self.tx_template.outputs.push(Box::new(recipient));
    }
    pub fn self_output(&mut self, amount: u64) {
        let index: u8 = random();
        let addr = self.derivator().receive_at(index as u32);
        let recipient = Recipient {
            address: addr.as_unchecked().clone(),
            amount: Amount::Value(amount),
            label: None,
            origin: Some((KeyChain::Receive, index as u32)),
            descriptor: Some(self.derivator().descriptor()),
        };
        self.tx_template.outputs.push(Box::new(recipient));
    }
    pub fn receive_address_at(&self, index: u32) -> bitcoin::Address {
        self.derivator().receive_at(index)
    }
    pub fn fund_with_bitcoind(&mut self, bitcoind: &mut corepc_node::Client, amount: u64) -> Coin {
        use bwk_coin::max_input_satisfaction_size;

        let index: u8 = random();
        let addr = self.receive_address_at(index as u32);
        let txid = bitcoind
            .send_to_address(&addr, bitcoin::Amount::from_sat(amount))
            .unwrap()
            .txid()
            .unwrap();
        generate_blocks(bitcoind, 3);
        let height = get_tx_height(bitcoind, txid).unwrap();
        let tx = get_tx(bitcoind, txid).unwrap();
        let mut vout = None;
        for (pos, txout) in tx.output.iter().enumerate() {
            if txout.script_pubkey == addr.script_pubkey() {
                vout = Some((pos, txout.clone()));
                break;
            }
        }
        let (vout, txout) = vout.unwrap();
        let descriptor = self.derivator().descriptor();
        let satisfaction = max_input_satisfaction_size(&descriptor);
        let coin = Coin {
            txout,
            outpoint: OutPoint {
                txid,
                vout: vout as u32,
            },
            height: Some(height),
            sequence: Sequence::ZERO,
            status: CoinStatus::Confirmed,
            label: None,
            satisfaction_size: satisfaction as u64,
            spend_info: CoinSpendInfo::Bip32 {
                coin_path: (KeyChain::Receive, index as u32),
                descriptor: self.derivator().descriptor(),
            },
        };
        self.receive_coin(coin.clone());
        coin
    }
}

#[cfg(feature = "test")]
pub mod test {
    use super::*;
    use crate::transaction::Amount;

    /// Create a TxBuilder from a derivator (for tests)
    pub fn builder_from_derivator(derivator: SpkDerivator) -> TxBuilder {
        let descriptor = derivator.descriptor();
        let network = {
            let is_mainnet = descriptor
                .single_paths()
                .expect("multipath")
                .get(1)
                .expect("multipath")
                .plain_keys()
                .iter()
                .any(|k| matches!(k, DescriptorPublicKey::XPub(x) if x.xkey.network.is_mainnet()));
            if is_mainnet {
                Network::Bitcoin
            } else {
                Network::Regtest
            }
        };
        let address = descriptor
            .single_paths()
            .expect("multipath")
            .get(1)
            .expect("multipath")
            .derive_at(0)
            .expect("derivation")
            .address(network)
            .expect("address");
        let change_provider = Box::new(Recipient {
            address: address.as_unchecked().clone(),
            amount: Amount::Value(0),
            label: None,
            origin: Some((KeyChain::Change, 0)),
            descriptor: Some(descriptor),
        });
        TxBuilder::new_with_derivator(change_provider, derivator)
    }

    pub fn receive_coin(amount: u64, derivator: &SpkDerivator, index: u32) -> Coin {
        use bwk_coin::{max_input_satisfaction_size, CoinSpendInfo, CoinStatus, KeyChain};

        let spk = derivator.receive_at(index).script_pubkey();
        let txout = TxOut {
            value: bitcoin::Amount::from_sat(amount),
            script_pubkey: spk.clone(),
        };
        let vout: u8 = random();
        let outpoint = OutPoint {
            txid: txid(),
            vout: vout as u32,
        };
        let descriptor = derivator.descriptor();
        let satisfaction = max_input_satisfaction_size(&descriptor);
        Coin {
            txout,
            outpoint,
            height: None,
            sequence: Sequence::ZERO,
            status: CoinStatus::Unconfirmed,
            label: None,
            satisfaction_size: satisfaction as u64,
            spend_info: CoinSpendInfo::Bip32 {
                coin_path: (KeyChain::Receive, index),
                descriptor,
            },
        }
    }

    pub fn tr_signer() -> (HotSigner, SpkDerivator) {
        let nw = Network::Regtest;
        let mut signer = HotSigner::new(nw).unwrap();
        let path = tr_path(nw, ChildNumber::from_hardened_idx(0).unwrap()).unwrap();
        let xpub = signer.xpub(&path);
        let derivator = SpkDerivator::new_tr(xpub, nw).unwrap();
        signer.register_descriptor(derivator.descriptor().into());
        (signer, derivator)
    }

    pub fn taptree_signer() -> (HotSigner, SpkDerivator) {
        use std::str::FromStr;

        let nw = Network::Regtest;
        let not_signer = HotSigner::new(nw).unwrap();
        let mut signer = HotSigner::new(nw).unwrap();
        let path = tr_path(nw, ChildNumber::from_hardened_idx(0).unwrap()).unwrap();
        let xpub = signer.xpub(&path);
        let not_xpub = not_signer.xpub(&path);

        let descr_str = format!(
            "tr([{}/{}]{}/<0;1>/*,pk([{}/{}]{}/<0;1>/*))",
            not_xpub.origin.0,
            not_xpub.origin.1,
            not_xpub.xkey,
            xpub.origin.0,
            xpub.origin.1,
            xpub.xkey
        );
        let desccriptor =
            Descriptor::<DescriptorPublicKey>::from_str(&descr_str).expect("hardcoded descriptor");
        let derivator = SpkDerivator::new(to_wallet(desccriptor), nw).unwrap();
        signer.register_descriptor(derivator.descriptor().into());
        (signer, derivator)
    }

    pub fn wpkh_signer() -> (HotSigner, SpkDerivator) {
        let nw = Network::Regtest;
        let mut signer = HotSigner::new(nw).unwrap();
        let path = wpkh_path(nw, ChildNumber::from_hardened_idx(0).unwrap()).unwrap();
        let xpub = signer.xpub(&path);
        let derivator = SpkDerivator::new_wpkh(xpub, nw).unwrap();
        signer.register_descriptor(derivator.descriptor().into());
        (signer, derivator)
    }

    pub fn sum_inputs(psbt: &Psbt) -> u64 {
        psbt.inputs.iter().enumerate().fold(0, |sum, (pos, i)| {
            if let Some(txout) = &i.witness_utxo {
                sum + txout.value.to_sat()
            } else if let Some(tx) = &i.non_witness_utxo {
                sum + tx.output[pos].value.to_sat()
            } else {
                panic!("missing amount")
            }
        })
    }

    pub fn sum_outputs(psbt: &Psbt) -> u64 {
        psbt.unsigned_tx
            .output
            .iter()
            .fold(0, |sum, o| sum + o.value.to_sat())
    }

    pub fn self_recipient(amount: u64, derivator: &SpkDerivator, index: u32) -> Recipient {
        use bwk_coin::KeyChain;

        let address = derivator.receive_at(index).as_unchecked().clone();
        Recipient {
            address,
            amount: Amount::Value(amount),
            label: None,
            origin: Some((KeyChain::Receive, index)),
            descriptor: Some(derivator.descriptor()),
        }
    }

    pub fn external_recipient(amount: u64) -> Recipient {
        let (_signer, derivator) = tr_signer();
        let index: u16 = random();

        let address = derivator.receive_at(index as u32).as_unchecked().clone();
        Recipient {
            address,
            amount: Amount::Value(amount),
            label: None,
            origin: None,
            descriptor: None,
        }
    }

    pub fn external_recipient_max() -> Recipient {
        let (_signer, derivator) = tr_signer();
        let index: u16 = random();
        let address = derivator.receive_at(index as u32).as_unchecked().clone();
        Recipient {
            address,
            amount: Amount::Max(None),
            label: None,
            origin: None,
            descriptor: None,
        }
    }

    pub fn funding_coin(amount: u64, derivator: &SpkDerivator, index: u32) -> Coin {
        use bwk_coin::{max_input_satisfaction_size, CoinSpendInfo, CoinStatus, KeyChain};

        let spk = derivator.receive_at(index).script_pubkey();
        let descriptor = derivator.descriptor();
        let (tx, pos) = funding_tx(spk, (amount as f64) / 100_000_000.0);
        let txid = tx.compute_txid();

        let txout = tx.output[pos].clone();
        let outpoint = OutPoint {
            txid,
            vout: (pos as u32),
        };

        let satisfaction = max_input_satisfaction_size(&descriptor);

        Coin {
            txout,
            outpoint,
            height: None,
            sequence: Sequence::ZERO,
            status: CoinStatus::Unconfirmed,
            label: None,
            satisfaction_size: satisfaction as u64,
            spend_info: CoinSpendInfo::Bip32 {
                coin_path: (KeyChain::Receive, index),
                descriptor,
            },
        }
    }

    pub fn funding_tx(spk: ScriptBuf, amount: f64) -> (bitcoin::Transaction, usize /* position */) {
        let num_inputs = rand::thread_rng().gen_range(1..10);
        let num_outputs: usize = rand::thread_rng().gen_range(1..5);

        let mut inserted = false;
        let mut pos = 0;
        let mut input = vec![];
        let mut output = vec![];

        for _ in 0..num_inputs {
            input.push(random_input());
        }

        for p in 0..num_outputs {
            let r = rand::thread_rng().gen_range(1..5);
            if (r == 0 || p == (num_outputs.saturating_sub(1))) && !inserted {
                output.push(TxOut {
                    value: bitcoin::Amount::from_btc(amount).unwrap(),
                    script_pubkey: spk.clone(),
                });
                pos = p;
                inserted = true;
            } else {
                output.push(random_output());
            }
        }

        (
            bitcoin::Transaction {
                version: bitcoin::transaction::Version(2),
                lock_time: bitcoin::absolute::LockTime::Blocks(bitcoin::absolute::Height::ZERO),
                input,
                output,
            },
            pos,
        )
    }

    pub fn generate_sign_broadcast(
        builder: &mut TxBuilder,
        signer: &HotSigner,
        bitcoind: &mut corepc_node::Client,
        fee: u64,
        change: u64,
        warnings: &[Warning],
        tx_size: u64,
    ) {
        let change = (change > 0).then_some(bitcoin::Amount::from_sat(change));
        let res = builder.simulate();
        assert_eq!(res.fees, Some(bitcoin::Amount::from_sat(fee)));
        assert_eq!(res.change, change);
        assert_eq!(res.warnings, warnings.to_vec());
        assert!(res.error.is_none());
        let mut psbt = builder.generate().unwrap();
        signer.sign(&mut psbt);
        let tx = signer.finalize(&mut psbt).unwrap();
        let size = tx.weight().to_vbytes_ceil();
        assert_eq!(size, tx_size);
        let _txid = bitcoind.send_raw_transaction(&tx).unwrap().txid().unwrap();
    }
}

#[cfg(all(test, feature = "test"))]
mod tests {
    use super::*;
    use crate::tx_builder::test::generate_sign_broadcast;
    use crate::tx_builder::test::taptree_signer;
    use crate::tx_builder::test::tr_signer;
    use crate::tx_builder::test::wpkh_signer;
    use bwk_utils::test::bitcoind_with_txindex;
    use test::sum_inputs;
    use test::sum_outputs;

    #[test]
    fn test_feerate_sat_vb_converts_to_msat() {
        let (_signer, derivator) = wpkh_signer();
        let builder = test::builder_from_derivator(derivator).feerate_sat_vb(7);
        assert!(matches!(builder.tx_template.fees, Fees::MilliSatsVb(7_000)));
    }

    #[test]
    fn test_feerate_sat_vb_saturates() {
        let (_signer, derivator) = wpkh_signer();
        let builder = test::builder_from_derivator(derivator).feerate_sat_vb(u64::MAX);
        assert!(matches!(
            builder.tx_template.fees,
            Fees::MilliSatsVb(u64::MAX)
        ));
    }

    #[test]
    fn test_auto_select_coins_adds_inputs() {
        let (_signer, derivator) = wpkh_signer();
        let mut builder = test::builder_from_derivator(derivator.clone());
        // Put two spendable coins into the coin source.
        builder.receive_coin(test::receive_coin(100_000, &derivator, 0));
        builder.receive_coin(test::receive_coin(200_000, &derivator, 1));

        assert!(builder.tx_template.inputs.is_empty());
        let selected = builder.auto_select_coins(50_000, 1_000).unwrap();
        assert!(!selected.is_empty(), "selection should find coins");
        // The selected coins must now be present as builder inputs.
        assert_eq!(builder.tx_template.inputs.len(), selected.len());
        for c in &selected {
            assert!(builder.tx_template.inputs.contains(c));
        }
    }

    #[test]
    fn process_transaction_auto_selects_when_no_inputs() {
        let (_signer, derivator) = wpkh_signer();
        let mut builder = test::builder_from_derivator(derivator.clone());
        builder.receive_coin(test::receive_coin(100_000, &derivator, 0));
        builder.receive_coin(test::receive_coin(200_000, &derivator, 1));
        builder.dummy_external_output(50_000); // Amount::Value output

        assert!(builder.tx_template.inputs.is_empty());
        // Default feerate is MilliSatsVb(1_000): the engine selects at the TODO.
        let res = builder.simulate();
        assert!(res.error.is_none(), "expected success, got {:?}", res.error);
        assert!(
            !res.tx_template.inputs.is_empty(),
            "engine should have auto-selected inputs"
        );
    }

    fn assert_generate_v2_adds_change(mut builder: TxBuilder, derivator: &SpkDerivator) {
        builder.receive_coin(test::receive_coin(100_000, derivator, 0));
        builder.receive_coin(test::receive_coin(200_000, derivator, 1));
        builder.dummy_external_output(50_000);

        let psbt = builder.generate_v2().unwrap();
        assert!(!psbt.inputs.is_empty());
        assert_eq!(psbt.outputs.len(), 2);
    }

    #[test]
    fn generate_v2_adds_change_output() {
        let (_signer, derivator) = wpkh_signer();
        let builder = test::builder_from_derivator(derivator.clone());
        assert_generate_v2_adds_change(builder, &derivator);
    }

    #[test]
    fn generate_v2_with_change_recipient_provider_does_not_panic() {
        let (_signer, derivator) = wpkh_signer();
        let change_provider = Box::new(crate::recipient::ChangeRecipientProvider::new(
            derivator.descriptor(),
            Network::Regtest,
        ));
        let builder = TxBuilder::new_with_derivator(change_provider, derivator.clone());
        assert_generate_v2_adds_change(builder, &derivator);
    }

    #[test]
    fn change_output_carries_its_derivation() {
        let (_signer, derivator) = wpkh_signer();
        let change_provider = Box::new(
            crate::recipient::ChangeRecipientProvider::new(
                derivator.descriptor(),
                Network::Regtest,
            )
            .tip(4),
        );
        let mut builder = TxBuilder::new_with_derivator(change_provider, derivator.clone());
        builder.receive_coin(test::receive_coin(100_000, &derivator, 0));
        builder.dummy_external_output(50_000);

        let change_spk = derivator.change_at(5).script_pubkey();
        let v0 = builder.generate().unwrap();
        let v2 = builder.generate_v2().unwrap();
        let in_v0 = v0
            .unsigned_tx
            .output
            .iter()
            .zip(&v0.outputs)
            .find(|(txout, _)| txout.script_pubkey == change_spk)
            .map(|(_, output)| output.clone());
        let in_v2 = v2
            .outputs
            .iter()
            .find(|output| output.script_pubkey.as_ref() == Some(&change_spk))
            .map(|output| output.psbt.clone());
        for output in [in_v0, in_v2] {
            let output = output.expect("change at the next index");
            let origins: Vec<_> = output.bip32_derivation.values().collect();
            assert_eq!(origins.len(), 1, "the change key's origin is set");
            let path: Vec<u32> = origins[0].1.into_iter().map(|c| u32::from(*c)).collect();
            assert_eq!(
                &path[path.len() - 2..],
                &[1, 5],
                "on the change keychain at 5"
            );
        }
    }

    #[test]
    fn process_transaction_no_selector_keeps_no_inputs_error() {
        // The engine, called directly with no selector, keeps the manual-inputs
        // contract: empty inputs is an error. (Via the builder, simulate() would
        // auto-select from the registered source, so we exercise the engine.)
        let (_signer, derivator) = wpkh_signer();
        let mut builder = test::builder_from_derivator(derivator.clone());
        builder.dummy_external_output(50_000);

        let res = process_transaction(
            builder.tx_template.clone(),
            Some(builder.change_provider.as_ref()),
            None,
        );
        assert!(matches!(res.error, Some(Error::NoInputs)));
    }

    #[test]
    fn process_transaction_absolute_fee_rejects_auto_select() {
        let (_signer, derivator) = wpkh_signer();
        let mut builder = test::builder_from_derivator(derivator.clone()).fee(500); // Fees::Sats
        builder.receive_coin(test::receive_coin(100_000, &derivator, 0));
        builder.dummy_external_output(50_000); // Value output -> reaches the feerate check

        let res = builder.simulate();
        assert!(matches!(
            res.error,
            Some(Error::CoinSelectionRequiresFeerate)
        ));
    }

    #[test]
    fn process_transaction_sweep_selects_all_spendable() {
        let (_signer, derivator) = wpkh_signer();
        let mut builder = test::builder_from_derivator(derivator.clone());
        builder.receive_coin(test::receive_coin(100_000, &derivator, 0));
        builder.receive_coin(test::receive_coin(200_000, &derivator, 1));
        builder.dummy_external_output_max(); // Amount::Max -> sweep

        let res = builder.simulate();
        assert!(res.error.is_none(), "expected success, got {:?}", res.error);
        assert_eq!(
            res.tx_template.inputs.len(),
            2,
            "sweep must spend all spendable coins"
        );
    }

    #[test]
    fn test_dust_threshold_default_drops_change() {
        let (_signer, derivator) = tr_signer();
        let mut builder = test::builder_from_derivator(derivator);
        builder.funding_input(9_889);
        builder.dummy_external_output(5_000);

        let res = builder.simulate();
        assert!(res.error.is_none());
        assert_eq!(res.change, None);
        assert_eq!(res.fees, Some(bitcoin::Amount::from_sat(4_889)));

        let psbt = builder.generate().unwrap();
        assert_eq!(psbt.unsigned_tx.output.len(), 1);
        assert_eq!(sum_outputs(&psbt), 5_000);
    }

    #[test]
    fn test_dust_threshold_low_keeps_change() {
        let (_signer, derivator) = tr_signer();
        let mut builder = test::builder_from_derivator(derivator).dust_threshold(546);
        builder.funding_input(9_889);
        builder.dummy_external_output(5_000);

        let res = builder.simulate();
        assert!(res.error.is_none());
        assert_eq!(res.change, Some(bitcoin::Amount::from_sat(4_735)));
        assert_eq!(res.fees, Some(bitcoin::Amount::from_sat(154)));

        let psbt = builder.generate().unwrap();
        assert_eq!(psbt.unsigned_tx.output.len(), 2);
        assert_eq!(sum_outputs(&psbt), 9_889 - 154);

        builder.new_template();
        assert_eq!(builder.tx_template.dust_threshold, 546);
    }

    #[test]
    fn test_coin_by_outpoint_bypasses_selection() {
        let (_signer, derivator) = wpkh_signer();
        let mut builder = test::builder_from_derivator(derivator.clone());
        // 25 coins: more than the >20 short-circuit in all_coins_combinations,
        // so select_coins(u64::MAX/2, ..) would return nothing, but
        // coin_by_outpoint must still find the specific coin.
        let mut target_outpoint = None;
        for i in 0..25u32 {
            let coin = test::receive_coin(10_000 + i as u64, &derivator, i);
            if i == 12 {
                target_outpoint = Some(coin.outpoint);
            }
            builder.receive_coin(coin);
        }
        let outpoint = target_outpoint.expect("set");

        // Selection short-circuits with >20 coins.
        assert!(builder
            .select_coins(u64::MAX / 2, 1_000)
            .unwrap()
            .is_empty());

        // Direct lookup succeeds.
        let got = builder
            .coin_by_outpoint(outpoint)
            .unwrap()
            .expect("coin found");
        assert_eq!(got.outpoint, outpoint);

        // Unknown outpoint yields None.
        let bogus = bitcoin::OutPoint {
            txid: got.outpoint.txid,
            vout: 9999,
        };
        assert!(builder.coin_by_outpoint(bogus).unwrap().is_none());
    }

    #[test]
    fn test_segwit_offline() {
        let (_signer, derivator) = wpkh_signer();
        let mut builder = test::builder_from_derivator(derivator);

        builder.funding_input(30_000);
        builder.funding_input(50_000);
        builder.self_output(45_000);
        builder.dummy_external_output(10_000);
        let res = builder.simulate();

        assert!(res.error.is_none());
        assert!(res.warnings.is_empty());
        assert_eq!(res.change, Some(bitcoin::Amount::from_sat(24_749)));
        assert_eq!(res.fees, Some(bitcoin::Amount::from_sat(251)));
        let tx = builder.simulate().tx_template;
        assert_eq!(tx.inputs.len(), 2);
        assert_eq!(tx.outputs.len(), 2);
    }

    #[test]
    fn test_segwit_online() {
        let mut node = bitcoind_with_txindex();
        let bitcoind = &mut node.client;
        let (signer, derivator) = wpkh_signer();
        let mut builder = test::builder_from_derivator(derivator);

        // 2 owned input + external input + change
        let c1 = builder.fund_with_bitcoind(bitcoind, 30_000);
        let c2 = builder.fund_with_bitcoind(bitcoind, 50_000);

        builder.add_input(c1);
        builder.add_input(c2);
        builder.dummy_external_output(35_000);

        generate_sign_broadcast(
            &mut builder,
            &signer,
            bitcoind,
            220,
            80_000 - 35_000 - 220,
            &[],
            220,
        );

        // 1 owned input + external input + change
        builder.new_template();
        let c1 = builder.fund_with_bitcoind(bitcoind, 200_000);

        builder.add_input(c1);
        builder.dummy_external_output(100_000);

        generate_sign_broadcast(
            &mut builder,
            &signer,
            bitcoind,
            153,
            200_000 - 100_000 - 153,
            &[],
            153,
        );

        // 3 owned input + 1 to self + external (MAX)
        builder.new_template();
        let c1 = builder.fund_with_bitcoind(bitcoind, 200_000);
        let c2 = builder.fund_with_bitcoind(bitcoind, 10_000);
        let c3 = builder.fund_with_bitcoind(bitcoind, 83_000);

        builder.add_input(c1);
        builder.add_input(c2);
        builder.add_input(c3);
        builder.self_output(125_000);
        builder.dummy_external_output_max();

        generate_sign_broadcast(&mut builder, &signer, bitcoind, 288, 0, &[], 288);

        // 1 owned input + 1 change
        builder.new_template();
        let c1 = builder.fund_with_bitcoind(bitcoind, 1_000_000);

        builder.add_input(c1);

        generate_sign_broadcast(
            &mut builder,
            &signer,
            bitcoind,
            110,
            1_000_000 - 110,
            &[],
            110,
        );

        // 1 owned input + 1 external max
        builder.new_template();
        let c1 = builder.fund_with_bitcoind(bitcoind, 123_000);

        builder.add_input(c1);
        builder.dummy_external_output_max();

        generate_sign_broadcast(&mut builder, &signer, bitcoind, 122, 0, &[], 122);
    }

    #[test]
    fn test_tapkey_online() {
        let mut node = bitcoind_with_txindex();
        let bitcoind = &mut node.client;
        let (signer, derivator) = tr_signer();
        let mut builder = test::builder_from_derivator(derivator);

        // 2 owned input + external input + change
        let c1 = builder.fund_with_bitcoind(bitcoind, 30_000);
        let c2 = builder.fund_with_bitcoind(bitcoind, 50_000);

        builder.add_input(c1);
        builder.add_input(c2);
        builder.dummy_external_output(35_000);

        generate_sign_broadcast(
            &mut builder,
            &signer,
            bitcoind,
            212,
            80_000 - 35_000 - 212,
            &[],
            212,
        );

        // 1 owned input + external input + change
        builder.new_template();
        let c1 = builder.fund_with_bitcoind(bitcoind, 200_000);

        builder.add_input(c1);
        builder.dummy_external_output(100_000);

        generate_sign_broadcast(
            &mut builder,
            &signer,
            bitcoind,
            154,
            200_000 - 100_000 - 154,
            &[],
            154,
        );

        // 3 owned input + 1 to self + external (MAX)
        builder.new_template();
        let c1 = builder.fund_with_bitcoind(bitcoind, 200_000);
        let c2 = builder.fund_with_bitcoind(bitcoind, 10_000);
        let c3 = builder.fund_with_bitcoind(bitcoind, 83_000);

        builder.add_input(c1);
        builder.add_input(c2);
        builder.add_input(c3);
        builder.self_output(125_000);
        builder.dummy_external_output_max();

        generate_sign_broadcast(&mut builder, &signer, bitcoind, 269, 0, &[], 269);

        // 1 owned input + 1 change
        builder.new_template();
        let c1 = builder.fund_with_bitcoind(bitcoind, 1_000_000);

        builder.add_input(c1);

        generate_sign_broadcast(
            &mut builder,
            &signer,
            bitcoind,
            111,
            1_000_000 - 111,
            &[],
            111,
        );

        // 1 owned input + 1 external max
        builder.new_template();
        let c1 = builder.fund_with_bitcoind(bitcoind, 123_000);

        builder.add_input(c1);
        builder.dummy_external_output_max();

        generate_sign_broadcast(&mut builder, &signer, bitcoind, 111, 0, &[], 111);
    }

    #[test]
    fn test_taptree_online() {
        let mut node = bitcoind_with_txindex();
        let bitcoind = &mut node.client;
        let (signer, derivator) = taptree_signer();
        let mut builder = test::builder_from_derivator(derivator);

        // 2 owned input + external input + change
        let c1 = builder.fund_with_bitcoind(bitcoind, 30_000);
        let c2 = builder.fund_with_bitcoind(bitcoind, 50_000);

        builder.add_input(c1);
        builder.add_input(c2);
        builder.dummy_external_output(35_000);

        generate_sign_broadcast(
            &mut builder,
            &signer,
            bitcoind,
            246,
            80_000 - 35_000 - 246,
            &[],
            246,
        );

        // 1 owned input + external input + change
        builder.new_template();
        let c1 = builder.fund_with_bitcoind(bitcoind, 200_000);

        builder.add_input(c1);
        builder.dummy_external_output(100_000);

        generate_sign_broadcast(
            &mut builder,
            &signer,
            bitcoind,
            172,
            200_000 - 100_000 - 172,
            &[],
            172,
        );

        // 3 owned input + 1 to self + external (MAX)
        builder.new_template();
        let c1 = builder.fund_with_bitcoind(bitcoind, 200_000);
        let c2 = builder.fund_with_bitcoind(bitcoind, 10_000);
        let c3 = builder.fund_with_bitcoind(bitcoind, 83_000);

        builder.add_input(c1);
        builder.add_input(c2);
        builder.add_input(c3);
        builder.self_output(125_000);
        builder.dummy_external_output_max();

        generate_sign_broadcast(&mut builder, &signer, bitcoind, 321, 0, &[], 321);

        // 1 owned input + 1 change
        builder.new_template();
        let c1 = builder.fund_with_bitcoind(bitcoind, 1_000_000);

        builder.add_input(c1);

        generate_sign_broadcast(
            &mut builder,
            &signer,
            bitcoind,
            129,
            1_000_000 - 129,
            &[],
            129,
        );

        // 1 owned input + 1 external max
        builder.new_template();
        let c1 = builder.fund_with_bitcoind(bitcoind, 123_000);

        builder.add_input(c1);
        builder.dummy_external_output_max();

        generate_sign_broadcast(&mut builder, &signer, bitcoind, 129, 0, &[], 129);
    }

    #[test]
    fn test_tx_multiparty() {
        let mut node = bitcoind_with_txindex();
        let bitcoind = &mut node.client;
        let (signer_a, derivator_a) = tr_signer();
        let (signer_b, derivator_b) = taptree_signer();
        let mut builder_a = test::builder_from_derivator(derivator_a);
        let mut builder_b = test::builder_from_derivator(derivator_b);

        let c1 = builder_a.fund_with_bitcoind(bitcoind, 30_000);
        let c2 = builder_b.fund_with_bitcoind(bitcoind, 30_000);

        let r1 = builder_a.self_recipient(29_850);
        let r2 = builder_b.self_recipient(29_850);

        builder_a.add_input(c1);
        builder_a.add_input(c2);
        builder_a.add_output(r1);
        builder_a.add_output(r2);

        let res = builder_a.simulate();
        assert_eq!(res.fees, Some(bitcoin::Amount::from_sat(300)));
        assert_eq!(res.change, None);
        assert_eq!(res.warnings, vec![Warning::ChangeUnderDust(71)]);
        assert!(res.error.is_none());
        let mut psbt = builder_a.generate().unwrap();
        signer_a.sign(&mut psbt);
        signer_b.sign(&mut psbt);
        let tx = signer_a.finalize(&mut psbt).unwrap();
        let size = tx.weight().to_vbytes_ceil();
        assert_eq!(size, 229);
        let _txid = bitcoind.send_raw_transaction(&tx).unwrap().txid().unwrap();
    }

    #[test]
    fn test_sweep_online() {
        let mut node = bitcoind_with_txindex();
        let bitcoind = &mut node.client;
        let (signer, derivator) = tr_signer();
        let mut builder = test::builder_from_derivator(derivator);

        // receive coins and add as inputs
        let c1 = builder.fund_with_bitcoind(bitcoind, 1_000_000);
        let c2 = builder.fund_with_bitcoind(bitcoind, 2_000_000);
        let c3 = builder.fund_with_bitcoind(bitcoind, 3_000_000);
        builder.add_input(c1);
        builder.add_input(c2);
        builder.add_input(c3);

        let address = bitcoind
            .get_new_address(None, None)
            .unwrap()
            .address()
            .unwrap()
            .assume_checked();

        // sweep all coins to external address
        let mut psbt = builder.sweep(address, 1000).unwrap();
        // All 3 coins should be used as inputs
        assert_eq!(psbt.inputs.len(), 3);
        assert_eq!(sum_inputs(&psbt), 6_000_000);
        // Single output, no change
        assert_eq!(psbt.unsigned_tx.output.len(), 1);
        let total_out = sum_outputs(&psbt);
        assert!(total_out < 6_000_000);

        signer.sign(&mut psbt);
        let tx = signer.finalize(&mut psbt).unwrap();
        let _txid = bitcoind.send_raw_transaction(&tx).unwrap().txid().unwrap();
    }

    #[test]
    fn test_sweep_drain_online() {
        let mut node = bitcoind_with_txindex();
        let bitcoind = &mut node.client;
        let (signer, derivator) = tr_signer();
        let mut builder = test::builder_from_derivator(derivator);

        // receive coins, use drain_inputs to add all from coin_source
        builder.fund_with_bitcoind(bitcoind, 500_000);
        builder.fund_with_bitcoind(bitcoind, 1_500_000);
        builder.drain_inputs().unwrap();

        let address = bitcoind
            .get_new_address(None, None)
            .unwrap()
            .address()
            .unwrap()
            .assume_checked();

        let mut psbt = builder.sweep(address, 1000).unwrap();
        assert_eq!(psbt.inputs.len(), 2);
        assert_eq!(sum_inputs(&psbt), 2_000_000);
        assert_eq!(psbt.unsigned_tx.output.len(), 1);

        signer.sign(&mut psbt);
        let tx = signer.finalize(&mut psbt).unwrap();
        let _txid = bitcoind.send_raw_transaction(&tx).unwrap().txid().unwrap();
    }

    #[test]
    fn test_sweep_with_label_online() {
        let mut node = bitcoind_with_txindex();
        let bitcoind = &mut node.client;
        let (signer, derivator) = tr_signer();
        let mut builder = test::builder_from_derivator(derivator);

        let c1 = builder.fund_with_bitcoind(bitcoind, 500_000);
        let c2 = builder.fund_with_bitcoind(bitcoind, 1_500_000);
        builder.add_input(c1);
        builder.add_input(c2);

        let address = bitcoind
            .get_new_address(None, None)
            .unwrap()
            .address()
            .unwrap()
            .assume_checked();

        let mut psbt = builder
            .sweep_with_label(address, 1000, Some("sweep label".to_string()))
            .unwrap();
        assert_eq!(psbt.inputs.len(), 2);
        assert_eq!(sum_inputs(&psbt), 2_000_000);
        assert_eq!(psbt.unsigned_tx.output.len(), 1);

        signer.sign(&mut psbt);
        let tx = signer.finalize(&mut psbt).unwrap();
        let _txid = bitcoind.send_raw_transaction(&tx).unwrap().txid().unwrap();
    }

    #[test]
    fn test_sweep_with_inputs_online() {
        let mut node = bitcoind_with_txindex();
        let bitcoind = &mut node.client;
        let (signer, derivator) = tr_signer();
        let mut builder = test::builder_from_derivator(derivator);

        // supply coins via .inputs() before sweep
        let c1 = builder.fund_with_bitcoind(bitcoind, 400_000);
        let c2 = builder.fund_with_bitcoind(bitcoind, 600_000);
        builder = builder.inputs(vec![c1, c2]);

        let address = bitcoind
            .get_new_address(None, None)
            .unwrap()
            .address()
            .unwrap()
            .assume_checked();

        let mut psbt = builder.sweep(address, 1000).unwrap();
        assert_eq!(psbt.inputs.len(), 2);
        assert_eq!(sum_inputs(&psbt), 1_000_000);
        assert_eq!(psbt.unsigned_tx.output.len(), 1);

        signer.sign(&mut psbt);
        let tx = signer.finalize(&mut psbt).unwrap();
        let _txid = bitcoind.send_raw_transaction(&tx).unwrap().txid().unwrap();
    }

    #[test]
    fn test_sweep_all_online() {
        let mut node = bitcoind_with_txindex();
        let bitcoind = &mut node.client;
        let (signer, derivator) = tr_signer();
        let mut builder = test::builder_from_derivator(derivator);

        // receive coins but don't add as inputs
        builder.fund_with_bitcoind(bitcoind, 300_000);
        builder.fund_with_bitcoind(bitcoind, 700_000);

        let address = bitcoind
            .get_new_address(None, None)
            .unwrap()
            .address()
            .unwrap()
            .assume_checked();

        // sweep with empty template inputs: should drain all from coin_source
        let mut psbt = builder.sweep(address, 1000).unwrap();
        assert_eq!(psbt.inputs.len(), 2);
        assert_eq!(sum_inputs(&psbt), 1_000_000);
        assert_eq!(psbt.unsigned_tx.output.len(), 1);

        signer.sign(&mut psbt);
        let tx = signer.finalize(&mut psbt).unwrap();
        let _txid = bitcoind.send_raw_transaction(&tx).unwrap().txid().unwrap();
    }

    #[test]
    fn test_sweep_no_coins() {
        let (_signer, derivator) = tr_signer();
        let mut builder = test::builder_from_derivator(derivator);

        let address = builder.receive_address_at(0);

        let result = builder.sweep(address, 1000);
        assert!(matches!(result, Err(Error::CoinSelection)));
    }

    #[test]
    fn test_pay_to_anchor_fails() {
        let (_signer, derivator) = tr_signer();
        let mut builder = test::builder_from_derivator(derivator);
        let address = builder.receive_address_at(0);

        let result = builder._pay_with_label(Amount::Anchor, address, 1000, None);
        assert!(matches!(result, Err(Error::PayToAnchor)));
    }

    #[test]
    fn test_pay_online() {
        let mut node = bitcoind_with_txindex();
        let bitcoind = &mut node.client;
        let (signer, derivator) = tr_signer();
        let mut builder = test::builder_from_derivator(derivator);

        // receive few coins
        builder.fund_with_bitcoind(bitcoind, 1_000_000);
        builder.fund_with_bitcoind(bitcoind, 2_000_000);
        builder.fund_with_bitcoind(bitcoind, 3_000_000);
        builder.fund_with_bitcoind(bitcoind, 7_000_000);
        builder.fund_with_bitcoind(bitcoind, 10_000_000);

        let address = bitcoind
            .get_new_address(None, None)
            .unwrap()
            .address()
            .unwrap()
            .assume_checked();

        let psbt = builder.pay(5_300_000, address, 1000).unwrap();
        // NOTE: Coin selection avoids consolidation, a "dumb" choice should be coins 1 + 2 + 3
        // as it's sufficient for macth selection criteria, but it's bad privacy wise, so we give
        // priority to selection w/ less inputs, it's also better fee wise
        assert_eq!(psbt.inputs.len(), 1);
        assert_eq!(sum_inputs(&psbt), 7_000_000);
        assert_eq!(sum_outputs(&psbt), 7_000_000 - 142);

        generate_sign_broadcast(
            &mut builder,
            &signer,
            bitcoind,
            142,
            7_000_000 - 5_300_000 - 142,
            &[],
            142,
        );
    }
}
