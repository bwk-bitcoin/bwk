use crate::{
    db::{Error, Tip},
    delta::{BlockDelta, Create, Spend},
    script::ScriptKey,
    store::Store,
};

/// Applies the block at `height` and moves the tip to it. Must be called in
/// chain order.
pub fn apply_block(store: &mut Store, delta: BlockDelta, height: u32) -> Result<(), Error> {
    let BlockDelta {
        hash,
        txs,
        prefetch,
    } = delta;
    store.set_prefetch(prefetch);
    for tx in &txs {
        for spend in &tx.spends {
            apply_spend(store, spend)?;
        }
        for create in &tx.creates {
            apply_create(store, create)?;
        }
    }
    store.set_tip(Tip { height, hash });
    Ok(())
}

fn apply_spend(store: &mut Store, spend: &Spend) -> Result<(), Error> {
    if store.take_exposed(&spend.outpoint)?.is_none() {
        if let Some((key, _)) = store.take_hidden(&spend.outpoint)? {
            reveal(store, &key)?;
        }
    }
    for key in &spend.revealed {
        reveal(store, key)?;
    }
    Ok(())
}

fn apply_create(store: &mut Store, create: &Create) -> Result<(), Error> {
    if create.coin.output_type.is_key_exposed() {
        store.put_exposed(create.outpoint, create.coin);
        for key in &create.shown {
            reveal(store, key)?;
        }
    } else if store.is_revealed(&create.script_key)? {
        store.put_exposed(create.outpoint, create.coin);
    } else {
        store.put_hidden(create.outpoint, create.script_key, create.coin);
    }
    Ok(())
}

/// Marks `key` revealed and exposes every hidden coin paying it.
fn reveal(store: &mut Store, key: &ScriptKey) -> Result<(), Error> {
    if store.insert_revealed(key)? {
        for (outpoint, coin) in store.take_hidden_on_script(key)? {
            store.put_exposed(outpoint, coin);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, fs};

    use bitcoin::{Block, ScriptBuf};

    use crate::{
        db::Tip,
        revealed,
        script::OutputType,
        test_utils::{
            block, coin, coinbase, hash, key, multisig, outpoint, output, p2pkh, p2tr, p2wpkh,
            spend_bare, spend_witness, tx, Harness,
        },
    };

    fn apply(h: &mut Harness, height: u32, block: &Block) {
        h.apply(height, block);
        h.flush();
    }

    #[test]
    fn key_in_output_is_exposed() {
        let mut h = Harness::new();
        let cb = coinbase(
            1,
            vec![
                output(ScriptBuf::new_p2pk(&key(1)), 1_000),
                output(p2tr(&key(2)), 2_000),
                output(multisig(&[key(3), key(4)]), 3_000),
                output(p2wpkh(&key(5)), 4_000),
                output(p2pkh(&key(6)), 5_000),
                output(ScriptBuf::new_op_return([0u8; 4]), 0),
            ],
        );
        apply(&mut h, 1, &block(1, vec![cb.clone()]));

        let expected = BTreeMap::from([
            (outpoint(&cb, 0), coin(1_000, OutputType::P2pk, 1)),
            (outpoint(&cb, 1), coin(2_000, OutputType::P2tr, 1)),
            (outpoint(&cb, 2), coin(3_000, OutputType::BareMultisig, 1)),
        ]);
        assert_eq!(h.exposed(), expected);
    }

    #[test]
    fn spend_reveals_sibling_coins() {
        let mut h = Harness::new();
        let cb = coinbase(
            1,
            vec![
                output(p2wpkh(&key(1)), 1_000),
                output(p2wpkh(&key(1)), 2_000),
                output(p2pkh(&key(1)), 3_000),
                output(p2wpkh(&key(2)), 4_000),
            ],
        );
        apply(&mut h, 1, &block(1, vec![cb.clone()]));
        assert!(h.exposed().is_empty());

        let spend = tx(
            vec![spend_witness(outpoint(&cb, 0), &key(1))],
            vec![output(p2wpkh(&key(9)), 900)],
        );
        apply(&mut h, 2, &block(2, vec![coinbase(2, vec![]), spend]));

        let expected = BTreeMap::from([
            (outpoint(&cb, 1), coin(2_000, OutputType::P2wpkh, 1)),
            (outpoint(&cb, 2), coin(3_000, OutputType::P2pkh, 1)),
        ]);
        assert_eq!(h.exposed(), expected);
    }

    #[test]
    fn receipt_to_revealed_key_is_exposed() {
        let mut h = Harness::new();
        let cb = coinbase(1, vec![output(p2wpkh(&key(1)), 1_000)]);
        let spend = tx(
            vec![spend_witness(outpoint(&cb, 0), &key(1))],
            vec![output(p2wpkh(&key(9)), 900)],
        );
        apply(&mut h, 1, &block(1, vec![cb, spend]));
        assert!(h.exposed().is_empty());

        let later = coinbase(
            2,
            vec![
                output(p2wpkh(&key(1)), 2_000),
                output(p2pkh(&key(1)), 3_000),
                output(p2wpkh(&key(2)), 4_000),
            ],
        );
        apply(&mut h, 2, &block(2, vec![later.clone()]));

        let expected = BTreeMap::from([
            (outpoint(&later, 0), coin(2_000, OutputType::P2wpkh, 2)),
            (outpoint(&later, 1), coin(3_000, OutputType::P2pkh, 2)),
        ]);
        assert_eq!(h.exposed(), expected);
    }

    #[test]
    fn key_in_output_reveals_hashed_coins() {
        let mut h = Harness::new();
        let cb = coinbase(1, vec![output(p2pkh(&key(1)), 1_000)]);
        apply(&mut h, 1, &block(1, vec![cb.clone()]));
        assert!(h.exposed().is_empty());

        let p2pk = coinbase(2, vec![output(ScriptBuf::new_p2pk(&key(1)), 2_000)]);
        apply(&mut h, 2, &block(2, vec![p2pk.clone()]));

        let expected = BTreeMap::from([
            (outpoint(&cb, 0), coin(1_000, OutputType::P2pkh, 1)),
            (outpoint(&p2pk, 0), coin(2_000, OutputType::P2pk, 2)),
        ]);
        assert_eq!(h.exposed(), expected);
    }

    #[test]
    fn spends_drop_coins() {
        let mut h = Harness::new();
        let cb = coinbase(
            1,
            vec![
                output(ScriptBuf::new_p2pk(&key(1)), 1_000),
                output(p2wpkh(&key(2)), 2_000),
                output(p2wpkh(&key(2)), 3_000),
            ],
        );
        apply(&mut h, 1, &block(1, vec![cb.clone()]));

        let reveal = tx(
            vec![spend_witness(outpoint(&cb, 1), &key(2))],
            vec![output(p2wpkh(&key(9)), 1_900)],
        );
        apply(&mut h, 2, &block(2, vec![coinbase(2, vec![]), reveal]));
        let expected = BTreeMap::from([
            (outpoint(&cb, 0), coin(1_000, OutputType::P2pk, 1)),
            (outpoint(&cb, 2), coin(3_000, OutputType::P2wpkh, 1)),
        ]);
        assert_eq!(h.exposed(), expected);

        let spend = tx(
            vec![
                spend_bare(outpoint(&cb, 0)),
                spend_witness(outpoint(&cb, 2), &key(2)),
            ],
            vec![output(p2wpkh(&key(9)), 3_900)],
        );
        apply(&mut h, 3, &block(3, vec![coinbase(3, vec![]), spend]));
        assert!(h.exposed().is_empty());
    }

    #[test]
    fn create_and_spend_in_one_block() {
        let mut h = Harness::new();
        let cb = coinbase(
            1,
            vec![
                output(p2wpkh(&key(1)), 1_000),
                output(p2wpkh(&key(1)), 2_000),
            ],
        );
        let spend = tx(
            vec![spend_witness(outpoint(&cb, 0), &key(1))],
            vec![output(p2wpkh(&key(9)), 900)],
        );
        let spend_change = tx(
            vec![spend_witness(outpoint(&spend, 0), &key(9))],
            vec![output(p2wpkh(&key(1)), 800)],
        );
        apply(
            &mut h,
            1,
            &block(1, vec![cb.clone(), spend, spend_change.clone()]),
        );

        let expected = BTreeMap::from([
            (outpoint(&cb, 1), coin(2_000, OutputType::P2wpkh, 1)),
            (outpoint(&spend_change, 0), coin(800, OutputType::P2wpkh, 1)),
        ]);
        assert_eq!(h.exposed(), expected);
    }

    #[test]
    fn resume_from_committed_tip() {
        let first = block(
            1,
            vec![coinbase(
                1,
                vec![output(ScriptBuf::new_p2pk(&key(1)), 1_000)],
            )],
        );
        let second = block(
            2,
            vec![coinbase(
                2,
                vec![output(ScriptBuf::new_p2pk(&key(2)), 2_000)],
            )],
        );

        let mut h = Harness::new();
        assert_eq!(h.store.committed_tip().unwrap(), None);
        apply(&mut h, 1, &first);
        h.apply(2, &second);
        let h = h.reopen();

        let tip = Tip {
            height: 1,
            hash: first.block_hash(),
        };
        assert_eq!(h.store.committed_tip().unwrap(), Some(tip));
        let expected = BTreeMap::from([(
            outpoint(&first.txdata[0], 0),
            coin(1_000, OutputType::P2pk, 1),
        )]);
        assert_eq!(h.exposed(), expected);
    }

    #[test]
    fn keys_revealed_before_the_bootstrap_expose_receipts() {
        let h = Harness::new();
        let mut keys = [hash(&key(1)), hash(&key(3))];
        keys.sort();
        fs::write(revealed::path(&h.path()), keys.concat()).unwrap();
        let mut h = h.reopen();
        let cb = coinbase(
            1,
            vec![
                output(p2wpkh(&key(1)), 1_000),
                output(p2wpkh(&key(2)), 2_000),
                output(p2pkh(&key(3)), 3_000),
            ],
        );
        apply(&mut h, 1, &block(1, vec![cb.clone()]));

        let expected = BTreeMap::from([
            (outpoint(&cb, 0), coin(1_000, OutputType::P2wpkh, 1)),
            (outpoint(&cb, 2), coin(3_000, OutputType::P2pkh, 1)),
        ]);
        assert_eq!(h.exposed(), expected);
        assert!(h.store.is_revealed(&hash(&key(1))).unwrap());
        assert!(!h.store.is_revealed(&hash(&key(2))).unwrap());
    }
}
