use bwk_descriptor::{spend::Error as SpendError, wallet::Error as WalletError};
use miniscript::bitcoin::{
    self, absolute,
    bip32::{DerivationPath, Fingerprint},
    psbt::{Input as PsbtInput, Output as PsbtOutput},
    Network, OutPoint, Psbt, TxOut, Weight,
};
use serde::{Deserialize, Serialize};

use bwk_coin::{shuffle_coins, ChangeTipError, Coin, CoinSource};
use bwk_psbt::{Input as PsbtV2Input, Output as PsbtV2Output, PsbtV2};

#[cfg(feature = "hashcover")]
use crate::mr::MrInputs;
use crate::{
    coin_selection::CoinSelector,
    recipient::{FinalizationContext, PsbtOutputInfo, RecipientProvider, SpUpdater},
};

#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    #[error("failed to satisfy an input")]
    Satisfaction,
    #[error("fee is zero")]
    FeesNull,
    #[error("transaction has no inputs")]
    NoInputs,
    #[error("transaction has no outputs")]
    NoOutputs,
    #[error("only one output can drain the wallet")]
    SingleMax,
    #[error("address network mismatch")]
    AddressNetwork,
    #[error("failed to add an input")]
    AddInput,
    #[error("not enough funds to pay the fee")]
    NotEnoughForFee,
    #[error("derivator error")]
    Derivator,
    #[error("descriptor error")]
    Descriptor,
    #[error("invalid input")]
    Input,
    #[error("invalid output")]
    Output,
    #[error("coin selection failed")]
    CoinSelection,
    #[error("coin selection failed to cover the fee")]
    CoinSelectionFee,
    // Auto coin selection was requested (no inputs + a selector supplied) but
    // the fee is absolute (`Fees::Sats`); selection needs a per-vB feerate.
    #[error("auto coin selection requires a per-vB feerate")]
    CoinSelectionRequiresFeerate,
    #[error("silent payment outputs require psbt v2")]
    SpRequiresPsbtV2,
    #[error("silent payments do not support segwit v2 or later inputs")]
    UnsupportedSegwitVersion,
    #[error("change output already added")]
    ChangeAlreadyAdded,
    #[error("pay to anchor is not supported")]
    PayToAnchor,
    #[error("psbtv2 error")]
    PsbtV2,
    #[error("recipient passed as change is not a change output")]
    NotChange,
    #[error("change tip: {0}")]
    ChangeTip(#[from] ChangeTipError),
    #[error("no SHRINCS key at [{fingerprint}/{path}] in the key table")]
    MissingShrincsKey {
        fingerprint: Fingerprint,
        path: DerivationPath,
    },
    #[error("spend variant: {0}")]
    SpendVariant(SpendError),
    #[error("no spend variant of the mr() coin {0} is allowed")]
    NoMrVariant(OutPoint),
    #[error("missing change output, {excess} sats would be lost to fees")]
    MissingChange { excess: u64 },
    #[error(
        "disproportionate fee: {fee} sats for {paid_outputs} sats of outputs \
         exceeds both {max_percent}% and {max_amount} sats"
    )]
    DisproportionateFees {
        fee: u64,
        paid_outputs: u64,
        max_percent: u8,
        max_amount: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum Warning {
    ChangeUnderDust(u64),
    MaxUnderDust(u64),
    ChangeCreateDust(u64),
    MaxCreateDust(u64),
    DisproportionateFees { fee: u64, paid_outputs: u64 },
}

impl From<bwk_coin::Error> for Error {
    fn from(error: bwk_coin::Error) -> Self {
        match error {
            bwk_coin::Error::Derivation(WalletError::MissingShrincsKey { fingerprint, path }) => {
                Error::MissingShrincsKey { fingerprint, path }
            }
            _ => Error::Derivator,
        }
    }
}

impl From<SpendError> for Error {
    fn from(error: SpendError) -> Self {
        match error {
            #[cfg(feature = "hashcover")]
            SpendError::Derivation(WalletError::MissingShrincsKey { fingerprint, path }) => {
                Error::MissingShrincsKey { fingerprint, path }
            }
            error => Error::SpendVariant(error),
        }
    }
}

impl Error {
    pub fn to_warning(&self) -> Option<Warning> {
        match self {
            Error::DisproportionateFees {
                fee, paid_outputs, ..
            } => Some(Warning::DisproportionateFees {
                fee: *fee,
                paid_outputs: *paid_outputs,
            }),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Fees {
    Sats(u64),
    MilliSatsVb(u64),
}

impl Fees {
    pub fn is_null(&self) -> bool {
        match self {
            Fees::Sats(f) => *f == 0,
            Fees::MilliSatsVb(f) => *f == 0,
        }
    }
}

/// The inputs and outputs of a PSBT, in their final order.
struct Parts {
    inputs: Vec<Coin>,
    outputs: Vec<Box<dyn RecipientProvider>>,
}

pub struct TxTemplate {
    pub inputs: Vec<Coin>,
    pub outputs: Vec<Box<dyn RecipientProvider>>,
    pub fees: Fees,
    pub dust_threshold: u64,
}

impl Clone for TxTemplate {
    fn clone(&self) -> Self {
        Self {
            inputs: self.inputs.clone(),
            outputs: self.outputs.iter().map(|o| o.clone_box()).collect(),
            fees: self.fees.clone(),
            dust_threshold: self.dust_threshold,
        }
    }
}

impl std::fmt::Debug for TxTemplate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxTemplate")
            .field("inputs", &self.inputs)
            .field("outputs", &format!("[{} outputs]", self.outputs.len()))
            .field("fees", &self.fees)
            .field("dust_threshold", &self.dust_threshold)
            .finish()
    }
}

impl TxTemplate {
    /// Build an unsigned transaction for weight estimation.
    /// For SP outputs, uses a dummy P2TR script of correct size.
    /// For actual signing, use finalize().
    pub fn tx(&mut self) -> Result<bitcoin::Transaction, Error> {
        use bitcoin::XOnlyPublicKey;

        let input = self.inputs.iter().cloned().map(Into::into).collect();
        let output = self
            .outputs
            .iter_mut()
            .map(|r| {
                let value = match r.amount() {
                    Amount::Value(v) => bitcoin::Amount::from_sat(v),
                    Amount::Max(Some(v)) => bitcoin::Amount::from_sat(v),
                    Amount::Max(None) => bitcoin::Amount::MAX_MONEY,
                    Amount::Anchor => bitcoin::Amount::ZERO,
                };
                let script = if r.is_silent_payment() {
                    // Dummy P2TR script for weight estimation (correct size)
                    let dummy_key = XOnlyPublicKey::from_slice(&[0x02; 32]).unwrap();
                    bitcoin::ScriptBuf::new_p2tr_tweaked(
                        bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(dummy_key),
                    )
                } else {
                    r.create_script(&FinalizationContext {
                        inputs: &[],
                        network: Network::Bitcoin,
                    })?
                };
                Ok(TxOut {
                    value,
                    script_pubkey: script,
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok(bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input,
            output,
        })
    }

    fn prepare_outputs(
        &self,
        change: Option<Box<dyn RecipientProvider>>,
    ) -> Result<Vec<Box<dyn RecipientProvider>>, Error> {
        let mut outputs: Vec<Box<dyn RecipientProvider>> =
            self.outputs.iter().map(|o| o.clone_box()).collect();

        if let Some(change_output) = change {
            if !change_output.is_change() {
                return Err(Error::NotChange);
            }
            if outputs.iter().any(|o| o.is_change()) {
                return Err(Error::ChangeAlreadyAdded);
            }
            outputs.push(change_output);
        }

        Ok(outputs)
    }

    fn shuffle_maybe(
        &self,
        shuffle: bool,
        mut outputs: Vec<Box<dyn RecipientProvider>>,
    ) -> (Vec<Coin>, Vec<Box<dyn RecipientProvider>>) {
        use rand::seq::SliceRandom;

        let inputs = if shuffle {
            shuffle_coins(self.inputs.clone())
        } else {
            self.inputs.clone()
        };

        if shuffle {
            outputs.shuffle(&mut rand::rng());
        }

        (inputs, outputs)
    }

    // BIP352 receivers skip a transaction spending a segwit v2 or later
    // output, so a silent payment cannot be sent from one. Other inputs BIP352
    // does not sum (P2WSH, P2SH multisig) are only left out of the input hash.
    fn check_sp_input_versions(
        inputs: &[Coin],
        outputs: &[Box<dyn RecipientProvider>],
    ) -> Result<(), Error> {
        if !outputs.iter().any(|r| r.is_silent_payment()) {
            return Ok(());
        }

        if inputs.iter().any(|input| {
            input
                .txout
                .script_pubkey
                .witness_version()
                .is_some_and(|version| version.to_num() > 1)
        }) {
            return Err(Error::UnsupportedSegwitVersion);
        }

        Ok(())
    }

    /// `output_fields` gives the PSBT fields of each output, once its script is created.
    fn build_psbt(
        inputs: &[Coin],
        psbt_inputs: Vec<PsbtInput>,
        outputs: &mut [Box<dyn RecipientProvider>],
        ctx: &FinalizationContext,
        output_fields: impl Fn(&dyn RecipientProvider) -> Result<PsbtOutput, Error>,
    ) -> Result<Psbt, Error> {
        let tx_outputs: Vec<TxOut> = outputs
            .iter_mut()
            .map(|r| {
                Ok(TxOut {
                    value: output_bitcoin_amount(r.as_ref()),
                    script_pubkey: r.create_script(ctx)?,
                })
            })
            .collect::<Result<_, Error>>()?;

        let tx_inputs: Vec<bitcoin::TxIn> = inputs.iter().cloned().map(Into::into).collect();

        let unsigned_tx = bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: tx_inputs,
            output: tx_outputs,
        };

        let mut psbt = Psbt {
            unsigned_tx,
            version: 0,
            xpub: Default::default(),
            proprietary: Default::default(),
            unknown: Default::default(),
            inputs: psbt_inputs,
            outputs: vec![],
        };

        for o in outputs {
            let mut psbt_output = output_fields(o.as_ref())?;
            if let PsbtOutputInfo::SilentPayment {
                scan_pubkey,
                spend_pubkey,
                label,
            } = o.psbt_output_info()
            {
                bwk_psbt::sp::set_sp_v0_output(&mut psbt_output, scan_pubkey, spend_pubkey, label);
            }
            psbt.outputs.push(psbt_output);
        }

        Ok(psbt)
    }

    /// [`Self::build_psbt`] for a PSBTv2.
    fn build_psbt_v2(
        inputs: &[Coin],
        psbt_inputs: Vec<PsbtInput>,
        outputs: &mut [Box<dyn RecipientProvider>],
        ctx: &FinalizationContext,
        output_fields: impl Fn(&dyn RecipientProvider) -> Result<PsbtOutput, Error>,
    ) -> Result<PsbtV2, Error> {
        let psbt_inputs = inputs
            .iter()
            .zip(psbt_inputs)
            .map(|(i, psbt)| PsbtV2Input {
                previous_output: i.outpoint,
                sequence: i.sequence,
                required_time_lock_time: None,
                required_height_lock_time: None,
                psbt,
            })
            .collect();

        let mut psbt_outputs = Vec::with_capacity(outputs.len());
        for o in outputs.iter_mut() {
            // A silent-payment output's script is derived from the ECDH shared
            // secret and the input hash, which only a signer holding a private
            // key can compute, so it is left unset here.
            let script_pubkey = (!o.is_silent_payment())
                .then(|| o.create_script(ctx))
                .transpose()?;
            let mut psbt = output_fields(o.as_ref())?;
            if let PsbtOutputInfo::SilentPayment {
                scan_pubkey,
                spend_pubkey,
                label,
            } = o.psbt_output_info()
            {
                bwk_psbt::sp::set_sp_v0_output(&mut psbt, scan_pubkey, spend_pubkey, label);
            }
            psbt_outputs.push(PsbtV2Output {
                amount: output_bitcoin_amount(o.as_ref()),
                script_pubkey,
                psbt,
            });
        }

        Ok(PsbtV2 {
            tx_version: bitcoin::transaction::Version::TWO,
            fallback_lock_time: Some(absolute::LockTime::ZERO),
            // Nothing has been frozen yet: a signer sets this once it derives
            // the silent-payment scripts.
            tx_modifiable: None,
            xpub: Default::default(),
            proprietary: Default::default(),
            unknown: Default::default(),
            inputs: psbt_inputs,
            outputs: psbt_outputs,
        })
    }

    /// Builds a v0 PSBT. Refuses any silent-payment output: a v0 PSBT has no
    /// field to carry the scan/spend keys a signer would need to derive its
    /// script, so such a template must go through [`Self::finalize_v2`].
    pub fn finalize(
        &self,
        change: Option<Box<dyn RecipientProvider>>,
        shuffle: bool,
        network: Network,
        max_fee_percent: u8,
        max_fee_amount: u64,
        skip_checks: bool,
    ) -> Result<Psbt, Error> {
        let Parts {
            inputs,
            mut outputs,
        } = self.v0_parts(
            change,
            shuffle,
            max_fee_percent,
            max_fee_amount,
            skip_checks,
        )?;
        let psbt_inputs = inputs
            .iter()
            .map(|i| i.to_psbt_input().map_err(|_| Error::Input))
            .collect::<Result<_, _>>()?;
        let ctx = FinalizationContext {
            inputs: &inputs,
            network,
        };
        Self::build_psbt(&inputs, psbt_inputs, &mut outputs, &ctx, |o| {
            o.to_psbt_output().map_err(|_| Error::Output)
        })
    }

    /// [`Self::finalize`] for a template spending mr() coins: their PSBT inputs read
    /// the SHRINCS keys from the table of `mr`, then [`MrInputs::restrict`] applies.
    #[cfg(feature = "hashcover")]
    #[allow(clippy::too_many_arguments)]
    pub fn finalize_mr(
        &self,
        change: Option<Box<dyn RecipientProvider>>,
        shuffle: bool,
        network: Network,
        max_fee_percent: u8,
        max_fee_amount: u64,
        skip_checks: bool,
        mr: &MrInputs,
    ) -> Result<Psbt, Error> {
        let Parts {
            inputs,
            mut outputs,
        } = self.v0_parts(
            change,
            shuffle,
            max_fee_percent,
            max_fee_amount,
            skip_checks,
        )?;
        let psbt_inputs = inputs
            .iter()
            .map(|i| mr.psbt_input(i))
            .collect::<Result<_, _>>()?;
        let ctx = FinalizationContext {
            inputs: &inputs,
            network,
        };
        let mut psbt = Self::build_psbt(&inputs, psbt_inputs, &mut outputs, &ctx, |o| {
            mr.psbt_output(o)
        })?;
        mr.restrict(&mut psbt, &inputs)?;
        Ok(psbt)
    }

    /// [`Self::parts`], refusing any silent-payment output.
    fn v0_parts(
        &self,
        change: Option<Box<dyn RecipientProvider>>,
        shuffle: bool,
        max_fee_percent: u8,
        max_fee_amount: u64,
        skip_checks: bool,
    ) -> Result<Parts, Error> {
        let parts = self.parts(
            change,
            shuffle,
            max_fee_percent,
            max_fee_amount,
            skip_checks,
        )?;
        if parts.outputs.iter().any(|r| r.is_silent_payment()) {
            return Err(Error::SpRequiresPsbtV2);
        }
        Ok(parts)
    }

    /// Shuffled when `shuffle`, checked unless `skip_checks`.
    fn parts(
        &self,
        change: Option<Box<dyn RecipientProvider>>,
        shuffle: bool,
        max_fee_percent: u8,
        max_fee_amount: u64,
        skip_checks: bool,
    ) -> Result<Parts, Error> {
        let outputs = self.prepare_outputs(change)?;
        let (inputs, outputs) = self.shuffle_maybe(shuffle, outputs);

        if !skip_checks {
            check_missing_change(&inputs, &outputs, &self.fees, self.dust_threshold)?;
            check_disproportionate_fee(&inputs, &outputs, max_fee_percent, max_fee_amount)?;
        }

        Self::check_sp_input_versions(&inputs, &outputs)?;

        Ok(Parts { inputs, outputs })
    }

    /// Native PSBTv2 path: no private key involved. A silent-payment output
    /// carries no script yet, only the recipient's scan and spend keys, for a
    /// signer to derive later.
    #[allow(clippy::too_many_arguments)]
    pub fn finalize_v2(
        &self,
        change: Option<Box<dyn RecipientProvider>>,
        shuffle: bool,
        sp_updater: Option<&dyn SpUpdater>,
        network: Network,
        max_fee_percent: u8,
        max_fee_amount: u64,
        skip_checks: bool,
    ) -> Result<PsbtV2, Error> {
        let Parts {
            inputs,
            mut outputs,
        } = self.parts(
            change,
            shuffle,
            max_fee_percent,
            max_fee_amount,
            skip_checks,
        )?;
        let psbt_inputs = inputs
            .iter()
            .map(|i| i.to_psbt_input().map_err(|_| Error::Input))
            .collect::<Result<_, _>>()?;
        let ctx = FinalizationContext {
            inputs: &inputs,
            network,
        };
        let psbt = Self::build_psbt_v2(&inputs, psbt_inputs, &mut outputs, &ctx, |o| {
            o.to_psbt_output().map_err(|_| Error::Output)
        })?;
        Self::update_v2(psbt, &inputs, sp_updater)
    }

    /// [`Self::finalize_v2`] for a template spending mr() coins: their PSBT inputs read
    /// the SHRINCS keys from the table of `mr`, then [`MrInputs::restrict_v2`] applies.
    #[cfg(feature = "hashcover")]
    #[allow(clippy::too_many_arguments)]
    pub fn finalize_v2_mr(
        &self,
        change: Option<Box<dyn RecipientProvider>>,
        shuffle: bool,
        sp_updater: Option<&dyn SpUpdater>,
        network: Network,
        max_fee_percent: u8,
        max_fee_amount: u64,
        skip_checks: bool,
        mr: &MrInputs,
    ) -> Result<PsbtV2, Error> {
        let Parts {
            inputs,
            mut outputs,
        } = self.parts(
            change,
            shuffle,
            max_fee_percent,
            max_fee_amount,
            skip_checks,
        )?;
        let psbt_inputs = inputs
            .iter()
            .map(|i| mr.psbt_input(i))
            .collect::<Result<_, _>>()?;
        let ctx = FinalizationContext {
            inputs: &inputs,
            network,
        };
        let mut psbt = Self::build_psbt_v2(&inputs, psbt_inputs, &mut outputs, &ctx, |o| {
            mr.psbt_output(o)
        })?;
        mr.restrict_v2(&mut psbt, &inputs)?;
        Self::update_v2(psbt, &inputs, sp_updater)
    }

    /// `psbt` with its silent-payment inputs filled by `sp_updater`, validated.
    fn update_v2(
        mut psbt: PsbtV2,
        inputs: &[Coin],
        sp_updater: Option<&dyn SpUpdater>,
    ) -> Result<PsbtV2, Error> {
        if let Some(updater) = sp_updater {
            updater
                .update_sp_inputs(&mut psbt, inputs)
                .map_err(|_| Error::PsbtV2)?;
        }
        psbt.validate().map_err(|_| Error::PsbtV2)?;
        Ok(psbt)
    }
}

fn output_amount(r: &dyn RecipientProvider) -> u64 {
    match r.amount() {
        Amount::Value(v) => v,
        Amount::Max(Some(v)) => v,
        Amount::Max(None) | Amount::Anchor => 0,
    }
}

fn output_bitcoin_amount(r: &dyn RecipientProvider) -> bitcoin::Amount {
    match r.amount() {
        Amount::Value(v) => bitcoin::Amount::from_sat(v),
        Amount::Max(Some(v)) => bitcoin::Amount::from_sat(v),
        Amount::Max(None) => bitcoin::Amount::MAX_MONEY,
        Amount::Anchor => bitcoin::Amount::ZERO,
    }
}

fn sum_output_amounts(outputs: &[Box<dyn RecipientProvider>]) -> u64 {
    outputs.iter().map(|r| output_amount(r.as_ref())).sum()
}

fn check_disproportionate_fee(
    inputs: &[Coin],
    outputs: &[Box<dyn RecipientProvider>],
    max_fee_percent: u8,
    max_fee_amount: u64,
) -> Result<(), Error> {
    let sum_inputs: u64 = inputs.iter().map(|c| c.txout.value.to_sat()).sum();
    let sum_outputs: u64 = sum_output_amounts(outputs);
    let fee = sum_inputs.saturating_sub(sum_outputs);

    let paid_outputs: u64 = outputs
        .iter()
        .filter(|r| !r.is_change())
        .map(|r| output_amount(r.as_ref()))
        .sum();

    if paid_outputs == 0 {
        return Ok(());
    }

    let pct_threshold = paid_outputs * max_fee_percent as u64 / 100;
    if fee > pct_threshold && fee > max_fee_amount {
        Err(Error::DisproportionateFees {
            fee,
            paid_outputs,
            max_percent: max_fee_percent,
            max_amount: max_fee_amount,
        })
    } else {
        Ok(())
    }
}

fn check_missing_change(
    inputs: &[Coin],
    outputs: &[Box<dyn RecipientProvider>],
    fees: &Fees,
    dust_threshold: u64,
) -> Result<(), Error> {
    if outputs.iter().any(|o| o.is_change()) {
        return Ok(());
    }

    let sum_inputs: u64 = inputs.iter().map(|c| c.txout.value.to_sat()).sum();
    let sum_outputs: u64 = sum_output_amounts(outputs);
    let fee = sum_inputs.saturating_sub(sum_outputs);

    if fee <= dust_threshold {
        return Ok(());
    }

    let estimated_fee = match fees {
        Fees::Sats(f) => *f,
        Fees::MilliSatsVb(rate) => {
            let temp = TxTemplate {
                inputs: inputs.to_vec(),
                outputs: outputs.iter().map(|o| o.clone_box()).collect(),
                fees: fees.clone(),
                dust_threshold,
            };
            let weight = tx_estimated_weight(&temp);
            weight.to_vbytes_ceil() * rate / 1_000
        }
    };

    let excess = fee.saturating_sub(estimated_fee);
    if excess > dust_threshold {
        Err(Error::MissingChange { excess })
    } else {
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Amount {
    Value(u64),
    Max(Option<u64>),
    Anchor,
}

/// Estimates the maximum possible weight of an unsigned transaction
pub fn tx_estimated_weight(tx_template: &TxTemplate) -> Weight {
    let input_weights: Vec<u64> = tx_template
        .inputs
        .iter()
        .map(|inp| inp.satisfaction_size)
        .collect();
    let output_weights: Vec<u64> = tx_template
        .outputs
        .iter()
        .map(|o| o.output_weight().to_wu())
        .collect();
    estimated_weight_raw(&input_weights, &output_weights)
}

/// Estimate transaction weight from raw input/output weights.
/// Does not require TxTemplate or descriptors.
///
/// * `input_satisfaction_weights` - satisfaction weight in WU for each input
/// * `output_weights` - weight in WU for each output
pub fn estimated_weight_raw(input_satisfaction_weights: &[u64], output_weights: &[u64]) -> Weight {
    // Fixed overhead: version(4) + locktime(4) + input_count(1) + output_count(1) = 10 bytes
    // In weight units (non-witness): 10 * 4 = 40 WU
    // Plus segwit marker+flag: 2 WU
    let mut weight = 40u64 + 2;

    for &input_sat in input_satisfaction_weights {
        // Each input has: prevout(36) + script_sig_length(1) + sequence(4) = 41 bytes = 164 WU
        weight += 164 + input_sat;
    }

    for &output_w in output_weights {
        weight += output_w;
    }

    // varint adjustment for input/output counts > 252
    if input_satisfaction_weights.len() >= 253 {
        weight += 2 * 4; // 2 extra bytes for varint, non-witness
    }
    if output_weights.len() >= 253 {
        weight += 2 * 4;
    }

    Weight::from_wu(weight)
}

#[derive(Debug, Clone)]
pub struct TransactionResult {
    pub tx_template: TxTemplate,
    pub change: Option<bitcoin::Amount>,
    pub fees: Option<bitcoin::Amount>,
    pub warnings: Vec<Warning>,
    pub error: Option<Error>,
}

impl TransactionResult {
    pub fn from_template(tx_template: &TxTemplate) -> Self {
        TransactionResult {
            tx_template: tx_template.clone(),
            change: None,
            fees: None,
            warnings: vec![],
            error: None,
        }
    }
}

pub struct FeeResult {
    pub fees: Option<u64>,
    pub max: Option<u64>,
    pub change: Option<u64>,
    pub warnings: Vec<Warning>,
    pub error: Option<Error>,
}

pub enum Drain {
    Change,
    Max,
    None,
}

pub fn process_fees(
    fees: Fees,
    weight_wo_change: Weight,
    weight_with_change: Weight,
    sum_inputs: u64,
    sum_outputs: u64,
    drain: Drain,
    dust_threshold: u64,
) -> FeeResult {
    let mut result = FeeResult {
        fees: None,
        max: None,
        change: None,
        warnings: vec![],
        error: None,
    };
    if sum_outputs > sum_inputs {
        result.error = Some(Error::AddInput);
        return result;
    }
    let fee_allowance = sum_inputs - sum_outputs;
    #[allow(unused_parens)]
    let (fee_wo_change, fee_with_change) = match fees {
        Fees::Sats(fee) => (fee, fee),
        Fees::MilliSatsVb(fee) => {
            let wo_change = (weight_wo_change.to_vbytes_ceil() * fee / 1_000);
            let with_change = (weight_with_change.to_vbytes_ceil() * fee / 1_000);
            (wo_change, with_change)
        }
    };

    // Not enough for pay fees
    if fee_wo_change > fee_allowance {
        result.error = Some(Error::NotEnoughForFee);
        return result;
    }

    let fee = if (fee_allowance - fee_wo_change) < dust_threshold {
        // Enough for fee but not for drain
        let lost = fee_allowance - fee_wo_change;
        match drain {
            Drain::Change => {
                result.warnings.push(Warning::ChangeUnderDust(lost));
            }
            Drain::Max => {
                result.warnings.push(Warning::MaxUnderDust(lost));
            }
            Drain::None => {}
        }
        fee_allowance
    } else if (fee_allowance - fee_with_change) < dust_threshold {
        // Create a drain < DUST, so we dont
        let lost = fee_allowance - fee_wo_change;
        match drain {
            Drain::Change => {
                result.warnings.push(Warning::ChangeCreateDust(lost));
            }
            Drain::Max => {
                result.warnings.push(Warning::MaxCreateDust(lost));
            }
            Drain::None => {}
        }
        fee_allowance
    } else {
        // Enough for drain
        match drain {
            Drain::None => {
                // TODO: warning
                fee_wo_change
            }
            Drain::Change => {
                result.change = Some(fee_allowance - fee_with_change);
                fee_with_change
            }
            Drain::Max => {
                result.max = Some(fee_allowance - fee_wo_change);
                fee_wo_change
            }
        }
    };
    result.fees = Some(fee);

    result
}

fn select_inputs(
    tx_template: &TxTemplate,
    outputs_total: u64,
    maxed_output: Option<usize>,
    coin_selection: Option<(&dyn CoinSelector, &dyn CoinSource)>,
) -> Result<Vec<Coin>, Error> {
    let (selector, source) = coin_selection.ok_or(Error::NoInputs)?;
    let selected = if maxed_output.is_some() {
        source.spendable_coins()
    } else {
        let rate = match tx_template.fees {
            Fees::MilliSatsVb(rate) => rate,
            Fees::Sats(_) => return Err(Error::CoinSelectionRequiresFeerate),
        };
        let base_weight_vb = tx_estimated_weight(tx_template).to_vbytes_ceil();
        let base_fee = base_weight_vb * rate / 1000;
        let target = outputs_total + base_fee;
        selector.select_coins(source.spendable_coins(), target, rate)
    };
    if selected.is_empty() {
        return Err(Error::CoinSelection);
    }
    Ok(selected)
}

/// Preprocesses a transaction based on the provided `TransactionTemplate`.
#[allow(clippy::type_complexity)]
pub fn process_transaction(
    tx_template: TxTemplate,
    change_recipient: Option<&dyn RecipientProvider>,
    coin_selection: Option<(&dyn CoinSelector, &dyn CoinSource)>,
) -> TransactionResult {
    let mut tx_template = tx_template;
    let mut result = TransactionResult::from_template(&tx_template);

    if tx_template.fees.is_null() {
        result.error = Some(Error::FeesNull);
        return result;
    }

    // Sum the outputs before coin selection: the target is
    // outputs_total + base_fee. Only the inputs are unknown before
    // selection; the target already includes the base tx and outputs.
    let mut outputs_total = 0;
    let mut maxed_output = None;
    for (pos, o) in tx_template.outputs.iter().enumerate() {
        match o.amount() {
            Amount::Value(sat) => outputs_total += sat,
            Amount::Max(_) => {
                if maxed_output.is_some() {
                    result.error = Some(Error::SingleMax);
                    return result;
                }
                maxed_output = Some(pos);
                // NOTE: we do not add the value of the MAX output as it's expected
                // to be re-processed
            }
            Amount::Anchor => { /* anchor has 0 sats outputs */ }
        }
    }

    // Coin selection: when no inputs were provided, trigger auto coin selection
    if tx_template.inputs.is_empty() {
        match select_inputs(&tx_template, outputs_total, maxed_output, coin_selection) {
            Ok(selected) => {
                tx_template.inputs = selected.clone();
                result.tx_template.inputs = selected;
            }
            Err(e) => {
                result.error = Some(e);
                return result;
            }
        }
    }

    let inputs_total = tx_template
        .inputs
        .iter()
        .fold(0u64, |sum, coin| sum + coin.txout.value.to_sat());

    let tx_weight_wo_change = tx_estimated_weight(&tx_template);
    let tx_weight_with_change = match change_recipient {
        Some(r) => tx_weight_wo_change + r.output_weight(),
        None => tx_weight_wo_change,
    };

    let drain = match maxed_output {
        Some(_) => Drain::Max,
        None => Drain::Change,
    };

    let FeeResult {
        fees,
        max,
        change,
        warnings: mut warning,
        error,
    } = process_fees(
        tx_template.fees,
        tx_weight_wo_change,
        tx_weight_with_change,
        inputs_total,
        outputs_total,
        drain,
        tx_template.dust_threshold,
    );

    result.warnings.append(&mut warning);
    if let Some(error) = error {
        result.error = Some(error);
        return result;
    }

    result.fees = fees.map(bitcoin::Amount::from_sat);

    // Default thresholds: 10% and 2M sats (~$600)
    if let Err(e) =
        check_disproportionate_fee(&tx_template.inputs, &tx_template.outputs, 10, 2_000_000)
    {
        if let Some(w) = e.to_warning() {
            result.warnings.push(w);
        }
    }

    match (maxed_output, max, change) {
        (Some(pos), Some(value), None) => {
            result
                .tx_template
                .outputs
                .get_mut(pos)
                .expect("max output missing")
                .set_amount(Amount::Max(Some(value)));
        }
        (None, None, Some(change)) => result.change = Some(bitcoin::Amount::from_sat(change)),
        (None, None, None) => {}
        (_, _, _) => unreachable!(),
    }

    result
}

#[cfg(all(test, feature = "test"))]
mod test {
    use super::*;
    use crate::{
        tx_builder::test::{external_recipient, funding_coin, sum_inputs, sum_outputs, tr_signer},
        DUST_AMOUNT,
    };
    use bwk_coin::KeyChain;
    use bwk_descriptor::wallet::WalletDescriptorExt;
    use miniscript::bitcoin;

    #[test]
    fn test_tr_tx() {
        let (_signer, derivator) = tr_signer();
        let descriptor = derivator.descriptor();

        let c1 = funding_coin(30_000, &derivator, 1);
        let c2 = funding_coin(50_000, &derivator, 2);

        let r1 = external_recipient(35_000);

        let template = TxTemplate {
            inputs: vec![c1, c2],
            outputs: vec![Box::new(r1)],
            fees: Fees::MilliSatsVb(1000),
            dust_threshold: DUST_AMOUNT,
        };

        // Create change recipient prototype for fee estimation
        let change_proto = crate::recipient::Recipient {
            address: descriptor
                .single_paths()
                .unwrap()
                .get(1)
                .unwrap()
                .derive_at(0)
                .unwrap()
                .address(Network::Signet)
                .unwrap()
                .as_unchecked()
                .clone(),
            amount: Amount::Value(0),
            label: None,
            origin: Some((KeyChain::Change, 0)),
            descriptor: Some(descriptor.clone()),
        };

        let res = process_transaction(template.clone(), Some(&change_proto), None);

        assert!(res.error.is_none());
        assert_eq!(res.change, Some(bitcoin::Amount::from_sat(44_788)));
        assert_eq!(res.fees, Some(bitcoin::Amount::from_sat(212)));

        // Test finalize without change - should fail with MissingChange
        let result = res
            .tx_template
            .finalize(None, false, Network::Signet, 10, 2_000_000, false);
        assert!(matches!(result, Err(Error::MissingChange { .. })));

        // Test finalize with change
        let change_index = 1u32;
        let change_addr = descriptor
            .single_paths()
            .unwrap()
            .get(1)
            .unwrap()
            .derive_at(change_index)
            .unwrap()
            .address(Network::Signet)
            .unwrap();
        let change_amount = Amount::Value(res.change.unwrap().to_sat());
        let change_recip = crate::recipient::Recipient {
            address: change_addr.as_unchecked().clone(),
            amount: change_amount.clone(),
            label: None,
            origin: Some((KeyChain::Change, change_index)),
            descriptor: Some(descriptor.clone()),
        };
        let psbt = res
            .tx_template
            .finalize(
                Some(Box::new(change_recip.clone())),
                false,
                Network::Signet,
                10,
                2_000_000,
                false,
            )
            .unwrap();
        assert_eq!(sum_inputs(&psbt), 80_000);
        assert_eq!(sum_outputs(&psbt), 80_000 - 212);

        // Test finalize returns error if change already exists in outputs
        let mut template_with_existing_change = res.tx_template.clone();
        template_with_existing_change
            .outputs
            .push(Box::new(change_recip.clone()));
        let result = template_with_existing_change.finalize(
            Some(Box::new(change_recip)),
            false,
            Network::Signet,
            10,
            2_000_000,
            false,
        );
        assert!(matches!(result, Err(Error::ChangeAlreadyAdded)));
    }

    #[test]
    fn test_disproportionate_fees() {
        let (_signer, derivator) = tr_signer();

        // 100k input, 10k output -> 90k fees
        let c1 = funding_coin(100_000, &derivator, 1);
        let r1 = external_recipient(10_000);

        let template = TxTemplate {
            inputs: vec![c1],
            outputs: vec![Box::new(r1)],
            fees: Fees::Sats(89_000),
            dust_threshold: DUST_AMOUNT,
        };

        let res = process_transaction(template.clone(), None, None);
        assert!(res.error.is_none());

        // Should fail: actual fee (90k) > 10% of paid_outputs (1k) AND > max_amount (50k)
        let result = res
            .tx_template
            .finalize(None, false, Network::Signet, 10, 50_000, false);
        assert!(matches!(
            result,
            Err(Error::DisproportionateFees { fee: 90000, .. })
        ));

        // Should succeed with skip_checks
        let result = res
            .tx_template
            .finalize(None, false, Network::Signet, 10, 50_000, true);
        assert!(result.is_ok());

        // Should succeed if only one threshold is exceeded
        let result = res
            .tx_template
            .finalize(None, false, Network::Signet, 10, 100_000, false);
        assert!(result.is_ok());
    }

    #[test]
    fn test_process_fees_dust_threshold() {
        let weight_wo_change = Weight::from_vb_unchecked(154);
        let weight_with_change = Weight::from_vb_unchecked(197);
        let fees = |threshold| {
            process_fees(
                Fees::MilliSatsVb(1_000),
                weight_wo_change,
                weight_with_change,
                9_889,
                5_000,
                Drain::Change,
                threshold,
            )
        };

        let default = fees(DUST_AMOUNT);
        assert!(default.error.is_none());
        assert_eq!(default.change, None);
        assert_eq!(default.fees, Some(4_889));
        assert_eq!(default.warnings, vec![Warning::ChangeUnderDust(4_735)]);

        let low = fees(546);
        assert!(low.error.is_none());
        assert_eq!(low.change, Some(4_692));
        assert_eq!(low.fees, Some(197));
        assert!(low.warnings.is_empty());
    }

    #[test]
    fn test_process_fees_raised_dust_threshold() {
        let fees = |threshold| {
            process_fees(
                Fees::Sats(1_000),
                Weight::ZERO,
                Weight::ZERO,
                30_000,
                10_000,
                Drain::Change,
                threshold,
            )
        };

        let default = fees(DUST_AMOUNT);
        assert_eq!(default.change, Some(19_000));
        assert_eq!(default.fees, Some(1_000));

        let raised = fees(25_000);
        assert!(raised.error.is_none());
        assert_eq!(raised.change, None);
        assert_eq!(raised.fees, Some(20_000));
        assert_eq!(raised.warnings, vec![Warning::ChangeUnderDust(19_000)]);
    }

    #[test]
    fn test_check_missing_change_dust_threshold() {
        let (_signer, derivator) = tr_signer();
        let inputs = vec![funding_coin(9_889, &derivator, 1)];
        let outputs: Vec<Box<dyn RecipientProvider>> = vec![Box::new(external_recipient(5_000))];
        let fees = Fees::Sats(200);

        assert!(check_missing_change(&inputs, &outputs, &fees, DUST_AMOUNT).is_ok());
        assert!(matches!(
            check_missing_change(&inputs, &outputs, &fees, 546),
            Err(Error::MissingChange { excess: 4_689 })
        ));
    }

    #[derive(Clone)]
    struct SpTestRecipient {
        scan: bitcoin::secp256k1::PublicKey,
        spend: bitcoin::secp256k1::PublicKey,
        label: Option<u32>,
        amount: u64,
    }

    impl RecipientProvider for SpTestRecipient {
        fn output_weight(&self) -> Weight {
            Weight::from_wu(0)
        }

        fn create_script(
            &mut self,
            _ctx: &FinalizationContext,
        ) -> Result<bitcoin::ScriptBuf, Error> {
            let dummy_key = bitcoin::XOnlyPublicKey::from_slice(&[0x02; 32]).unwrap();
            Ok(bitcoin::ScriptBuf::new_p2tr_tweaked(
                bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(dummy_key),
            ))
        }

        fn psbt_output_info(&self) -> PsbtOutputInfo {
            PsbtOutputInfo::SilentPayment {
                scan_pubkey: self.scan,
                spend_pubkey: self.spend,
                label: self.label,
            }
        }

        fn is_silent_payment(&self) -> bool {
            true
        }

        fn amount(&self) -> Amount {
            Amount::Value(self.amount)
        }

        fn set_amount(&mut self, amount: Amount) {
            if let Amount::Value(v) = amount {
                self.amount = v;
            }
        }

        fn network(&self) -> Network {
            Network::Bitcoin
        }
    }

    fn sp_key(b: u8) -> bitcoin::secp256k1::PublicKey {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        bitcoin::secp256k1::PublicKey::from_secret_key(
            &secp,
            &bitcoin::secp256k1::SecretKey::from_slice(&[b; 32]).unwrap(),
        )
    }

    #[test]
    fn build_psbt_writes_sp_v0_output() {
        let scan = sp_key(1);
        let spend = sp_key(2);
        let recipient = SpTestRecipient {
            scan,
            spend,
            label: Some(7),
            amount: 1_000,
        };
        let ctx = FinalizationContext {
            inputs: &[],
            network: Network::Bitcoin,
        };

        let mut outputs: Vec<Box<dyn RecipientProvider>> = vec![Box::new(recipient)];
        let psbt = TxTemplate::build_psbt(&[], vec![], &mut outputs, &ctx, |o| {
            o.to_psbt_output().map_err(|_| Error::Output)
        })
        .unwrap();

        let info = bwk_psbt::sp::sp_v0_output(&psbt.outputs[0])
            .unwrap()
            .unwrap();
        assert_eq!(info.scan_key, scan);
        assert_eq!(info.spend_key, spend);
        assert_eq!(info.label, Some(7));
    }

    fn sp_output() -> SpTestRecipient {
        SpTestRecipient {
            scan: sp_key(3),
            spend: sp_key(4),
            label: None,
            amount: 10_000,
        }
    }

    #[test]
    fn finalize_v2_leaves_sp_output_unscripted() {
        let (_signer, derivator) = tr_signer();
        let coin = funding_coin(20_000, &derivator, 1);
        let output = sp_output();
        let scan = output.scan;
        let spend = output.spend;

        let template = TxTemplate {
            inputs: vec![coin],
            outputs: vec![Box::new(output)],
            fees: Fees::Sats(10_000),
            dust_threshold: DUST_AMOUNT,
        };

        let psbt = template
            .finalize_v2(None, false, None, Network::Bitcoin, 10, 2_000_000, true)
            .unwrap();

        assert_eq!(psbt.outputs.len(), 1);
        assert_eq!(psbt.outputs[0].script_pubkey, None);
        let info = bwk_psbt::sp::sp_v0_output(&psbt.outputs[0].psbt)
            .unwrap()
            .unwrap();
        assert_eq!(info.scan_key, scan);
        assert_eq!(info.spend_key, spend);
        assert_eq!(psbt.tx_modifiable, None);
        psbt.validate().unwrap();
    }

    #[test]
    fn finalize_v2_needs_no_secret() {
        let (_signer, derivator) = tr_signer();
        let coin = funding_coin(20_000, &derivator, 1);
        let output = sp_output();

        let template = TxTemplate {
            inputs: vec![coin],
            outputs: vec![Box::new(output)],
            fees: Fees::Sats(10_000),
            dust_threshold: DUST_AMOUNT,
        };

        let result = template.finalize_v2(None, false, None, Network::Bitcoin, 10, 2_000_000, true);

        assert!(result.is_ok());
    }

    #[test]
    fn finalize_v2_sets_scripts_on_ordinary_outputs() {
        let (_signer, derivator) = tr_signer();
        let coin = funding_coin(20_000, &derivator, 1);
        let output = external_recipient(10_000);

        let template = TxTemplate {
            inputs: vec![coin],
            outputs: vec![Box::new(output)],
            fees: Fees::Sats(1_000),
            dust_threshold: DUST_AMOUNT,
        };

        let psbt = template
            .finalize_v2(None, false, None, Network::Bitcoin, 10, 2_000_000, true)
            .unwrap();

        assert!(psbt.outputs[0].script_pubkey.is_some());
        assert_eq!(
            bwk_psbt::sp::sp_v0_output(&psbt.outputs[0].psbt).unwrap(),
            None
        );
    }

    #[test]
    fn finalize_v2_carries_the_input_outpoint_and_sequence() {
        let (_signer, derivator) = tr_signer();
        let coin = funding_coin(20_000, &derivator, 1);
        let outpoint = coin.outpoint;
        let sequence = coin.sequence;
        let output = external_recipient(10_000);

        let template = TxTemplate {
            inputs: vec![coin],
            outputs: vec![Box::new(output)],
            fees: Fees::Sats(1_000),
            dust_threshold: DUST_AMOUNT,
        };

        let psbt = template
            .finalize_v2(None, false, None, Network::Bitcoin, 10, 2_000_000, true)
            .unwrap();

        assert_eq!(psbt.inputs[0].previous_output, outpoint);
        assert_eq!(psbt.inputs[0].sequence, sequence);
    }

    #[test]
    fn finalize_v2_rejects_segwit_v2_input() {
        let (_signer, derivator) = tr_signer();
        let mut coin = funding_coin(20_000, &derivator, 1);
        coin.txout.script_pubkey =
            bitcoin::ScriptBuf::from_bytes([vec![0x52, 0x20], vec![0; 32]].concat());
        let output = sp_output();

        let template = TxTemplate {
            inputs: vec![coin],
            outputs: vec![Box::new(output)],
            fees: Fees::Sats(1_000),
            dust_threshold: DUST_AMOUNT,
        };

        let result = template.finalize_v2(None, false, None, Network::Bitcoin, 10, 2_000_000, true);
        assert!(matches!(result, Err(Error::UnsupportedSegwitVersion)));
    }

    #[test]
    fn finalize_rejects_sp_output() {
        let (_signer, derivator) = tr_signer();
        let coin = funding_coin(20_000, &derivator, 1);
        let output = sp_output();

        let template = TxTemplate {
            inputs: vec![coin],
            outputs: vec![Box::new(output)],
            fees: Fees::Sats(1_000),
            dust_threshold: DUST_AMOUNT,
        };

        let result = template.finalize(None, false, Network::Bitcoin, 10, 2_000_000, true);
        assert!(matches!(result, Err(Error::SpRequiresPsbtV2)));
    }
}
