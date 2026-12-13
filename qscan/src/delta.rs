use bitcoin::{Block, BlockHash, OutPoint, Transaction, TxIn, TxOut};

use crate::{
    db::{self, by_script_outpoint, outpoint_key, Coin, Db, OutpointKey, Prefetch},
    script::{self, OutputType, ScriptKey},
};

/// What a block changes, computed off the apply thread: apply only does map
/// operations on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockDelta {
    pub hash: BlockHash,
    pub txs: Vec<TxDelta>,
    /// The disk rows apply will read, when `prefetch` filled them.
    pub prefetch: Prefetch,
}

/// One transaction, applied spends first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxDelta {
    pub spends: Vec<Spend>,
    pub creates: Vec<Create>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spend {
    pub outpoint: OutpointKey,
    /// Keys of the public keys the input shows.
    pub revealed: Vec<ScriptKey>,
}

/// A spendable output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Create {
    pub outpoint: OutpointKey,
    pub script_key: ScriptKey,
    pub coin: Coin,
    /// Keys of the public keys the output script shows.
    pub shown: Vec<ScriptKey>,
}

impl BlockDelta {
    pub fn from_block(block: &Block) -> Self {
        Self {
            hash: block.block_hash(),
            txs: block
                .txdata
                .iter()
                .map(|tx| TxDelta::from_tx(tx, block.header.time))
                .collect(),
            prefetch: Prefetch::default(),
        }
    }

    /// Reads from `db` the rows apply will look up for this block: the spent
    /// coins, whether the keys it touches are revealed, and the hidden coins
    /// of the keys it may reveal. Keys of coins not in the db yet are left to
    /// apply.
    pub fn prefetch(&mut self, db: &Db) -> Result<(), db::Error> {
        let mut prefetch = Prefetch::default();
        let mut may_reveal = Vec::new();
        for tx in &self.txs {
            for spend in &tx.spends {
                let exposed = db.exposed(&spend.outpoint)?;
                if exposed.is_none() {
                    let hidden = db.hidden(&spend.outpoint)?;
                    may_reveal.extend(hidden.map(|(key, _)| key));
                    prefetch.hidden.insert(spend.outpoint, hidden);
                }
                prefetch.exposed.insert(spend.outpoint, exposed);
                may_reveal.extend(&spend.revealed);
            }
            for create in &tx.creates {
                may_reveal.extend(&create.shown);
                if !create.coin.output_type.is_key_exposed() {
                    prefetch
                        .revealed
                        .insert(create.script_key, db.is_revealed(&create.script_key)?);
                }
            }
        }
        may_reveal.sort_unstable();
        may_reveal.dedup();
        for key in may_reveal {
            let revealed = match prefetch.revealed.get(&key) {
                Some(revealed) => *revealed,
                None => db.is_revealed(&key)?,
            };
            prefetch.revealed.insert(key, revealed);
            if revealed {
                continue;
            }
            let rows = db.by_script(&key)?;
            for row in &rows {
                let outpoint = by_script_outpoint(row);
                prefetch.hidden.insert(outpoint, db.hidden(&outpoint)?);
            }
            prefetch.by_script.insert(key, rows);
        }
        self.prefetch = prefetch;
        Ok(())
    }

    pub fn tx_count(&self) -> usize {
        self.txs.len()
    }
}

impl TxDelta {
    fn from_tx(tx: &Transaction, time: u32) -> Self {
        let spends = if tx.is_coinbase() {
            Vec::new()
        } else {
            tx.input.iter().map(Spend::from_input).collect()
        };
        let txid = tx.compute_txid();
        let creates = (0u32..)
            .zip(&tx.output)
            .filter(|(_, txout)| !script::is_unspendable(&txout.script_pubkey))
            .map(|(vout, txout)| Create::from_output(OutPoint::new(txid, vout), txout, time))
            .collect();
        Self { spends, creates }
    }
}

impl Spend {
    fn from_input(txin: &TxIn) -> Self {
        Self {
            outpoint: outpoint_key(&txin.previous_output),
            revealed: script::revealed_keys(txin),
        }
    }
}

impl Create {
    fn from_output(outpoint: OutPoint, txout: &TxOut, time: u32) -> Self {
        let spk = &txout.script_pubkey;
        let output_type = OutputType::of(spk);
        let shown = if output_type.is_key_exposed() {
            script::output_keys(spk)
        } else {
            Vec::new()
        };
        Self {
            outpoint: outpoint_key(&outpoint),
            script_key: script::script_key(spk),
            coin: Coin {
                amount: txout.value,
                output_type,
                time,
            },
            shown,
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::ScriptBuf;

    use crate::{
        db::{outpoint_key, Prefetch},
        delta::{BlockDelta, Create, Spend, TxDelta},
        script::{script_key, OutputType},
        test_utils::{
            block, coin, coinbase, hash, key, outpoint, output, p2pkh, p2wpkh, spend_witness, tx,
        },
    };

    #[test]
    fn delta_from_block() {
        let p2pk = ScriptBuf::new_p2pk(&key(1));
        let cb = coinbase(
            7,
            vec![
                output(p2pk.clone(), 1_000),
                output(ScriptBuf::new_op_return([0u8; 4]), 0),
                output(p2wpkh(&key(2)), 2_000),
            ],
        );
        let spend = tx(
            vec![spend_witness(outpoint(&cb, 2), &key(2))],
            vec![output(p2pkh(&key(3)), 1_900)],
        );
        let block = block(7, vec![cb.clone(), spend.clone()]);

        let expected = BlockDelta {
            hash: block.block_hash(),
            txs: vec![
                TxDelta {
                    spends: vec![],
                    creates: vec![
                        Create {
                            outpoint: outpoint_key(&outpoint(&cb, 0)),
                            script_key: script_key(&p2pk),
                            coin: coin(1_000, OutputType::P2pk, 7),
                            shown: vec![hash(&key(1))],
                        },
                        Create {
                            outpoint: outpoint_key(&outpoint(&cb, 2)),
                            script_key: hash(&key(2)),
                            coin: coin(2_000, OutputType::P2wpkh, 7),
                            shown: vec![],
                        },
                    ],
                },
                TxDelta {
                    spends: vec![Spend {
                        outpoint: outpoint_key(&outpoint(&cb, 2)),
                        revealed: vec![hash(&key(2))],
                    }],
                    creates: vec![Create {
                        outpoint: outpoint_key(&outpoint(&spend, 0)),
                        script_key: hash(&key(3)),
                        coin: coin(1_900, OutputType::P2pkh, 7),
                        shown: vec![],
                    }],
                },
            ],
            prefetch: Prefetch::default(),
        };
        assert_eq!(BlockDelta::from_block(&block), expected);
        assert_eq!(expected.tx_count(), 2);
    }
}
