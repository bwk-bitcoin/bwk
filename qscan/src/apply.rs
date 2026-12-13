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
