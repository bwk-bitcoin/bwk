//! mr() (P2MR) inputs: weighed for the leaves a transaction spends them through.

use bwk_coin::{Coin, CoinSpendInfo};
use bwk_descriptor::{
    spend::{spend_variants_with, PathId},
    wallet::WalletDescriptor,
};
use miniscript::Descriptor;

use crate::{transaction::Error, ShrincsKeys};

/// The leaves of its mr() inputs a transaction is weighed for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum MrSpend {
    /// The cheapest variant of each input, its musig() leaf in a bup wallet.
    #[default]
    Cheapest,
    /// Only these variants, from [`spend_variants_with`]: each input is weighed for the
    /// worst of them.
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
    use miniscript::bitcoin::{
        hashes::{sha256, Hash},
        Address, Amount, Network, OutPoint, Sequence, TxOut, Txid,
    };

    use crate::{
        mr::{MrInputs, MrSpend},
        recipient::ChangeRecipientProvider,
        test_hashcover::{descriptor, table},
        transaction::Error,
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
        let (fingerprint, path) = crate::test_hashcover::shrincs_origin(1, 0, 3);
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
