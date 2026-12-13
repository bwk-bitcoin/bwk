//! mr() (P2MR) inputs: weighed for the leaves a transaction spends them through, and
//! filled with the SHRINCS keys of the wallet's key table.

use bwk_coin::{derive_descriptor_with, Coin, CoinSpendInfo};
use bwk_descriptor::{
    spend::{restrict_variant_with, spend_variants_with, PathId},
    wallet::WalletDescriptor,
};
use bwk_psbt::PsbtV2;
use miniscript::{
    bitcoin::{
        psbt::{Input, Output},
        Amount, Psbt, TxOut,
    },
    Descriptor,
};

use crate::{
    recipient::{descriptor_output, PsbtOutputInfo, RecipientProvider},
    transaction::Error,
    ShrincsKeys,
};

/// The leaves of its mr() inputs a transaction is weighed and filled for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum MrSpend {
    /// The cheapest variant of each input, its musig() leaf in a bup wallet. The PSBT
    /// input keeps every leaf, for a signer to fall back on a backup.
    #[default]
    Cheapest,
    /// Only these variants, from [`spend_variants_with`]: each input is weighed for the
    /// worst of them. A single variant also restricts the PSBT input to its leaf and
    /// applies its locks, several leave every leaf in it.
    Variants(Vec<PathId>),
}

/// How a transaction spends its mr() inputs, see
/// [`crate::tx_builder::TxBuilder::mr_inputs`].
#[derive(Clone)]
pub struct MrInputs {
    keys: ShrincsKeys,
    spend: MrSpend,
}

impl MrInputs {
    pub fn new(keys: ShrincsKeys) -> Self {
        Self {
            keys,
            spend: MrSpend::default(),
        }
    }

    pub fn spend(mut self, spend: MrSpend) -> Self {
        self.spend = spend;
        self
    }

    /// `coin` with the satisfaction weight of the variants [`MrSpend`] allows, when it
    /// spends an mr() descriptor.
    pub fn weigh(&self, mut coin: Coin) -> Result<Coin, Error> {
        let Some((descriptor, keychain, index)) = mr_path(&coin) else {
            return Ok(coin);
        };
        let variants =
            spend_variants_with(descriptor, keychain, index, self.keys.as_ref())?.variants;
        let weight = match &self.spend {
            MrSpend::Cheapest => variants.iter().map(|v| v.satisfaction_wu).min(),
            MrSpend::Variants(ids) => variants
                .iter()
                .filter(|v| ids.contains(&v.id))
                .map(|v| v.satisfaction_wu)
                .max(),
        };
        coin.satisfaction_size = weight.ok_or(Error::NoMrVariant(coin.outpoint))?;
        Ok(coin)
    }

    /// The PSBT input spending `coin`, the SHRINCS keys of an mr() one read from the key
    /// table.
    pub fn psbt_input(&self, coin: &Coin) -> Result<Input, Error> {
        Ok(coin.to_psbt_input_with(self.keys.as_ref())?)
    }

    /// The PSBT fields of `recipient`, an mr() output of the wallet, change or self-send,
    /// derived through the key table.
    pub fn psbt_output(&self, recipient: &dyn RecipientProvider) -> Result<Output, Error> {
        let PsbtOutputInfo::Bip32 {
            origin: (keychain, index),
            descriptor: descriptor @ Descriptor::Mr(_),
        } = recipient.psbt_output_info()
        else {
            return recipient.to_psbt_output().map_err(|_| Error::Output);
        };
        let definite = derive_descriptor_with(&descriptor, keychain, index, self.keys.as_ref())?;
        let txout = TxOut {
            value: Amount::ZERO,
            script_pubkey: definite.script_pubkey(),
        };
        descriptor_output(txout, &definite).map_err(|_| Error::Output)
    }

    /// Restricts every mr() input of `psbt`, spending `coins` in input order, to the
    /// variant of [`MrSpend::Variants`] when it names a single one.
    pub fn restrict(&self, psbt: &mut Psbt, coins: &[Coin]) -> Result<(), Error> {
        let Some(id) = self.single_variant() else {
            return Ok(());
        };
        for (input_index, coin) in coins.iter().enumerate() {
            if let Some((descriptor, keychain, index)) = mr_path(coin) {
                restrict_variant_with(
                    descriptor,
                    keychain,
                    index,
                    self.keys.as_ref(),
                    id,
                    psbt,
                    input_index,
                )?;
            }
        }
        Ok(())
    }

    /// [`Self::restrict`] on a PSBTv2, through its v0 form. Only one spending an mr() coin
    /// is converted: a silent-payment output, which has no script yet, cannot be in it.
    pub fn restrict_v2(&self, psbt: &mut PsbtV2, coins: &[Coin]) -> Result<(), Error> {
        if self.single_variant().is_none() || !coins.iter().any(|coin| mr_path(coin).is_some()) {
            return Ok(());
        }
        let mut v0 = psbt
            .clone()
            .into_bitcoin_psbt()
            .map_err(|_| Error::PsbtV2)?;
        self.restrict(&mut v0, coins)?;
        let tx_modifiable = psbt.tx_modifiable;
        *psbt = PsbtV2::from_bitcoin_psbt(v0).map_err(|_| Error::PsbtV2)?;
        psbt.tx_modifiable = tx_modifiable;
        Ok(())
    }

    /// The variant of [`MrSpend::Variants`] when it names a single one.
    fn single_variant(&self) -> Option<&PathId> {
        match &self.spend {
            MrSpend::Variants(ids) if ids.len() == 1 => ids.first(),
            _ => None,
        }
    }
}

/// The mr() descriptor `coin` spends, and the multipath element and index it derives at.
fn mr_path(coin: &Coin) -> Option<(&WalletDescriptor, usize, u32)> {
    match &coin.spend_info {
        CoinSpendInfo::Bip32 {
            coin_path: (keychain, index),
            descriptor: descriptor @ Descriptor::Mr(_),
        } => Some((descriptor, u32::from(*keychain) as usize, *index)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use bwk_coin::{
        derive_descriptor_with, max_input_satisfaction_size, Coin, CoinSource, CoinSpendInfo,
        CoinStatus, KeyChain,
    };
    use bwk_descriptor::spend::{spend_variants_with, Path, SpendVariant};
    use bwk_psbt::{
        musig::musig_input_participants_all,
        p2mr::{p2mr_input_leaf_scripts, p2mr_output_tree, P2mrLeafScript},
        shrincs::{shrincs_input_derivations, shrincs_output_derivations},
    };
    use miniscript::{
        bitcoin::{
            hashes::{sha256, Hash},
            taproot::{LeafVersion, TapLeafHash},
            Address, Amount, Network, OutPoint, Psbt, Sequence, TxOut, Txid,
        },
        Descriptor,
    };

    use crate::{
        mr::{MrInputs, MrSpend},
        recipient::{ChangeRecipientProvider, Recipient},
        test_hashcover::{descriptor, shrincs_origin, table},
        transaction::{Amount as TxAmount, Error},
        tx_builder::TxBuilder,
        ShrincsKeys,
    };

    /// The satisfaction weight of each leaf, in leaf order: the witness count (1), the
    /// signatures with their sizes, the script and the control block with their sizes.
    const LEAF_WEIGHTS: [u64; 4] = [
        // A 66-byte signature, the 34-byte pk(musig()) script, a 33-byte control block.
        1 + 66 + (1 + 34) + (1 + 33),
        // Two signatures, the 70-byte multi_a script, a 65-byte control block.
        1 + 2 * 66 + (1 + 70) + (1 + 65),
        // Two 5778-byte SHRINCS signatures with their 3-byte sizes and a signature, the
        // 136-byte script, a 97-byte control block.
        1 + 2 * (3 + 5778) + 66 + (1 + 136) + (1 + 97),
        // Two SHRINCS signatures and two signatures, the 172-byte script.
        1 + 2 * (3 + 5778) + 2 * 66 + (1 + 172) + (1 + 97),
    ];

    struct Coins(Vec<Coin>);

    impl CoinSource for Coins {
        fn spendable_coins(&self) -> Vec<Coin> {
            self.0.clone()
        }
    }

    /// A coin of `value` sats paying receive index `index`, weighed as a scanner does.
    fn coin(index: u32, value: u64) -> Coin {
        let descriptor = descriptor();
        let script_pubkey = derive_descriptor_with(
            &descriptor,
            KeyChain::Receive,
            index,
            table(&[index]).as_ref(),
        )
        .unwrap()
        .script_pubkey();
        Coin {
            txout: TxOut {
                value: Amount::from_sat(value),
                script_pubkey,
            },
            outpoint: OutPoint {
                txid: Txid::from_byte_array([index as u8; 32]),
                vout: 0,
            },
            height: Some(1),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            status: CoinStatus::Confirmed,
            label: None,
            satisfaction_size: max_input_satisfaction_size(&descriptor) as u64,
            spend_info: CoinSpendInfo::Bip32 {
                coin_path: (KeyChain::Receive, index),
                descriptor,
            },
        }
    }

    fn variants() -> Vec<SpendVariant> {
        spend_variants_with(&descriptor(), 0, 3, table(&[3]).as_ref())
            .unwrap()
            .variants
    }

    /// A builder paying 50_000 sats at 2 sat/vB, its change at index 5.
    fn builder(keys: ShrincsKeys, spend: MrSpend) -> TxBuilder {
        let change = ChangeRecipientProvider::new(descriptor(), Network::Regtest)
            .tip(4)
            .shrincs_keys(keys.clone());
        let mut builder = TxBuilder::new(Box::new(change))
            .feerate(2_000)
            .mr_inputs(MrInputs::new(keys).spend(spend));
        let external = Address::from_str("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080")
            .unwrap()
            .assume_checked();
        builder.send_to(external, 50_000);
        builder
    }

    /// The hash of the last leaf, `and_v(v:multi_shrincs(..),multi_a(..))`, at receive
    /// index `index`.
    fn backup_leaf_hash(index: u32) -> TapLeafHash {
        let definite = derive_descriptor_with(
            &descriptor(),
            KeyChain::Receive,
            index,
            table(&[index]).as_ref(),
        )
        .unwrap();
        let Descriptor::Mr(mr) = definite else {
            panic!("not an mr() descriptor");
        };
        let (_, ms) = mr.iter_scripts().nth(3).unwrap();
        TapLeafHash::from_script(&ms.encode(), LeafVersion::TapScript)
    }

    fn fee(psbt: &Psbt) -> u64 {
        let inputs: u64 = psbt
            .inputs
            .iter()
            .map(|input| input.witness_utxo.as_ref().unwrap().value.to_sat())
            .sum();
        let outputs: u64 = psbt
            .unsigned_tx
            .output
            .iter()
            .map(|output| output.value.to_sat())
            .sum();
        inputs - outputs
    }

    /// The fee at 2 sat/vB of one input of `weight` and the two outputs: the fixed 42
    /// WU, the input's 164 WU, the 31-byte P2WPKH and the 43-byte P2MR outputs.
    fn expected_fee(weight: u64) -> u64 {
        (42 + 164 + weight + 4 * 31 + 4 * 43).div_ceil(4) * 2
    }

    #[test]
    fn weights_per_leaf_kind() {
        let variants = variants();
        let paths: Vec<Path> = variants.iter().map(|v| v.id.path).collect();
        assert_eq!(
            paths,
            vec![Path::Leaf(0), Path::Leaf(1), Path::Leaf(2), Path::Leaf(3)]
        );
        let mr = MrInputs::new(table(&[3]));

        let cheapest = mr.weigh(coin(3, 100_000)).unwrap();
        assert_eq!(cheapest.satisfaction_size, LEAF_WEIGHTS[0]);
        assert_eq!(cheapest.satisfaction_size, 136);
        for (variant, weight) in variants.iter().zip(LEAF_WEIGHTS) {
            let only = mr
                .clone()
                .spend(MrSpend::Variants(vec![variant.id.clone()]));
            assert_eq!(
                only.weigh(coin(3, 100_000)).unwrap().satisfaction_size,
                weight
            );
        }
        let all = mr.spend(MrSpend::Variants(
            variants.iter().map(|v| v.id.clone()).collect(),
        ));
        assert_eq!(
            all.weigh(coin(3, 100_000)).unwrap().satisfaction_size,
            LEAF_WEIGHTS[3]
        );
        assert_eq!(LEAF_WEIGHTS, [136, 270, 11864, 11966]);
    }

    #[test]
    fn psbt_fills_every_leaf_by_default() {
        let mut builder = builder(table(&[3, 5]), MrSpend::Cheapest);
        builder.add_input(coin(3, 100_000));
        let psbt = builder.generate().unwrap();
        assert_eq!(fee(&psbt), expected_fee(LEAF_WEIGHTS[0]));
        assert_eq!(fee(&psbt), 320);

        let input = &psbt.inputs[0];
        assert_eq!(p2mr_input_leaf_scripts(input).unwrap().len(), 4);
        let derivations = shrincs_input_derivations(input).unwrap();
        assert_eq!(derivations.len(), 2);
        for seed in [1, 2] {
            let derivation = derivations
                .values()
                .find(|d| d.key_source == shrincs_origin(seed, 0, 3))
                .unwrap();
            assert_eq!(derivation.leaf_hashes.len(), 2);
        }
        // The musig() aggregate, A and B as its cosigners, A and B at /0/3.
        assert_eq!(input.tap_key_origins.len(), 5);
        assert_eq!(musig_input_participants_all(input).unwrap().len(), 1);

        let change = psbt
            .outputs
            .iter()
            .find(|output| p2mr_output_tree(output).unwrap().is_some())
            .unwrap();
        let derivations = shrincs_output_derivations(change).unwrap();
        assert_eq!(derivations.len(), 2);
        assert!(derivations
            .values()
            .any(|d| d.key_source == shrincs_origin(1, 1, 5)));
    }

    #[test]
    fn psbt_v2_fills_and_restricts_like_v0() {
        let backup = variants()[3].id.clone();
        for (spend, leaves) in [(MrSpend::Cheapest, 4), (MrSpend::Variants(vec![backup]), 1)] {
            let v0 = {
                let mut builder = builder(table(&[3, 5]), spend.clone());
                builder.add_input(coin(3, 100_000));
                builder.generate().unwrap()
            };
            let mut builder = builder(table(&[3, 5]), spend);
            builder.add_input(coin(3, 100_000));
            let v2 = builder.generate_v2().unwrap();

            let input = &v2.inputs[0];
            assert_eq!(p2mr_input_leaf_scripts(&input.psbt).unwrap().len(), leaves);
            assert_eq!(input.psbt, v0.inputs[0]);
            assert_eq!(input.sequence, v0.unsigned_tx.input[0].sequence);
            assert!(v2.tx_modifiable.is_none());
            assert_eq!(fee(&v2.into_bitcoin_psbt().unwrap()), fee(&v0));
        }
    }

    #[test]
    fn a_single_variant_restricts_the_input_to_its_leaf() {
        let variants = variants();
        let backup = &variants[3];
        let mut builder = builder(table(&[3, 5]), MrSpend::Variants(vec![backup.id.clone()]));
        builder.add_input(coin(3, 100_000));
        let psbt = builder.generate().unwrap();
        assert_eq!(fee(&psbt), expected_fee(LEAF_WEIGHTS[3]));
        assert_eq!(fee(&psbt), 6234);

        let input = &psbt.inputs[0];
        let leaves = p2mr_input_leaf_scripts(input).unwrap();
        let hash = backup_leaf_hash(3);
        assert_eq!(
            leaves
                .iter()
                .map(P2mrLeafScript::leaf_hash)
                .collect::<Vec<_>>(),
            vec![hash]
        );
        let derivations = shrincs_input_derivations(input).unwrap();
        assert_eq!(derivations.len(), 2);
        assert!(derivations.values().all(|d| d.leaf_hashes == vec![hash]));
        assert!(musig_input_participants_all(input).unwrap().is_empty());
    }

    #[test]
    fn coin_selection_weighs_the_candidates() {
        let candidates = || Box::new(Coins(vec![coin(3, 100_000)]));
        let cheapest = builder(table(&[3, 5]), MrSpend::Cheapest).coin_source(candidates());
        let result = cheapest.simulate();
        assert!(result.error.is_none());
        assert_eq!(result.tx_template.inputs.len(), 1);
        assert_eq!(result.fees, Some(Amount::from_sat(320)));

        let backup = variants()[3].id.clone();
        let restricted =
            builder(table(&[3, 5]), MrSpend::Variants(vec![backup])).coin_source(candidates());
        assert_eq!(
            restricted.simulate().fees,
            Some(Amount::from_sat(expected_fee(LEAF_WEIGHTS[3])))
        );
    }

    #[test]
    fn a_coin_without_its_keys_is_an_error() {
        let mut builder = builder(table(&[5]), MrSpend::Cheapest);
        builder.add_input(coin(3, 100_000));
        let (fingerprint, path) = shrincs_origin(1, 0, 3);
        assert!(matches!(
            builder.generate(),
            Err(Error::MissingShrincsKey { fingerprint: f, path: p }) if f == fingerprint && p == path
        ));
    }

    /// A builder spending receive index 3 with a self-send of 20_000 sats to receive
    /// index 4.
    fn self_send_builder(keys: ShrincsKeys) -> TxBuilder {
        let address =
            derive_descriptor_with(&descriptor(), KeyChain::Receive, 4, table(&[4]).as_ref())
                .unwrap()
                .address(Network::Regtest)
                .unwrap();
        let mut builder = builder(keys, MrSpend::Cheapest);
        builder.add_input(coin(3, 100_000));
        builder.add_output(Recipient {
            address: address.as_unchecked().clone(),
            amount: TxAmount::Value(20_000),
            label: None,
            origin: Some((KeyChain::Receive, 4)),
            descriptor: Some(descriptor()),
        });
        builder
    }

    #[test]
    fn a_self_send_derives_through_the_key_table() {
        let v0 = self_send_builder(table(&[3, 4, 5])).generate().unwrap();
        let v2 = self_send_builder(table(&[3, 4, 5])).generate_v2().unwrap();

        let outputs = v0.outputs.iter().chain(v2.outputs.iter().map(|o| &o.psbt));
        let self_sends: Vec<_> = outputs
            .filter(|output| {
                shrincs_output_derivations(output)
                    .unwrap()
                    .values()
                    .any(|d| d.key_source == shrincs_origin(1, 0, 4))
            })
            .collect();
        assert_eq!(self_sends.len(), 2);
        for output in self_sends {
            assert_eq!(shrincs_output_derivations(output).unwrap().len(), 2);
            assert!(p2mr_output_tree(output).unwrap().is_some());
        }
    }

    #[test]
    fn a_self_send_without_its_keys_is_an_error() {
        let (fingerprint, path) = shrincs_origin(1, 0, 4);
        assert!(matches!(
            self_send_builder(table(&[3, 5])).generate(),
            Err(Error::MissingShrincsKey { fingerprint: f, path: p }) if f == fingerprint && p == path
        ));
        assert!(matches!(
            self_send_builder(table(&[3, 5])).generate_v2(),
            Err(Error::MissingShrincsKey { fingerprint: f, path: p }) if f == fingerprint && p == path
        ));
    }

    #[test]
    fn a_change_index_without_its_keys_is_an_error() {
        let mut builder = builder(table(&[3]), MrSpend::Cheapest);
        builder.add_input(coin(3, 100_000));
        let (fingerprint, path) = shrincs_origin(1, 1, 5);
        assert!(matches!(
            builder.generate(),
            Err(Error::MissingShrincsKey { fingerprint: f, path: p }) if f == fingerprint && p == path
        ));
    }

    #[test]
    fn a_variant_of_another_policy_is_refused() {
        let mut other = variants()[0].id.clone();
        other.policy = sha256::Hash::hash(b"another policy");
        let mut builder = builder(table(&[3, 5]), MrSpend::Variants(vec![other]));
        let coin = coin(3, 100_000);
        let outpoint = coin.outpoint;
        builder.add_input(coin);
        assert!(matches!(
            builder.simulate().error,
            Some(Error::NoMrVariant(o)) if o == outpoint
        ));
    }

    #[test]
    fn coin_lookups_weigh_the_coins() {
        let candidates = || Box::new(Coins(vec![coin(3, 100_000)]));
        let outpoint = coin(3, 100_000).outpoint;
        let mut weighed = builder(table(&[3, 5]), MrSpend::Cheapest).coin_source(candidates());
        let selected = weighed.select_coins(20_000, 2_000).unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].satisfaction_size, LEAF_WEIGHTS[0]);
        assert_eq!(
            weighed
                .coin_by_outpoint(outpoint)
                .unwrap()
                .unwrap()
                .satisfaction_size,
            LEAF_WEIGHTS[0]
        );
        weighed.drain_inputs().unwrap();

        let mut missing = builder(table(&[5]), MrSpend::Cheapest).coin_source(candidates());
        let (fingerprint, path) = shrincs_origin(1, 0, 3);
        let is_missing_key = |error: Error| {
            matches!(error, Error::MissingShrincsKey { fingerprint: f, path: p }
                if f == fingerprint && p == path)
        };
        assert!(is_missing_key(
            missing.select_coins(20_000, 2_000).unwrap_err()
        ));
        assert!(is_missing_key(
            missing.coin_by_outpoint(outpoint).unwrap_err()
        ));
        assert!(is_missing_key(missing.drain_inputs().unwrap_err()));
    }
}
