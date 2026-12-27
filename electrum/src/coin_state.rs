//! The aggregate view of what the scanner has found.

use std::collections::BTreeMap;

use bwk_coin::Coin;
use miniscript::bitcoin::OutPoint;

#[derive(Debug, Clone, PartialEq, Eq)]
/// `unverified_*` counts the `ConfirmedUnverified` coins: reported in a block by
/// the server, merkle proof still pending. They are spendable like the others.
pub struct CoinState {
    pub coins: BTreeMap<OutPoint, Coin>,
    pub confirmed_coins: usize,
    pub confirmed_balance: u64,
    pub unverified_coins: usize,
    pub unverified_balance: u64,
    pub unconfirmed_coins: usize,
    pub unconfirmed_balance: u64,
}
