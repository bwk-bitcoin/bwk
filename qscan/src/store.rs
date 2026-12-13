use std::{
    collections::{BTreeMap, VecDeque},
    mem,
    sync::Arc,
};

use crate::{
    cache::{Cache, Table},
    db::{
        by_script_key, by_script_outpoint, by_script_range, Coin, Db, Error, OutpointKey, Prefetch,
        Tip, HIDDEN,
    },
    script::ScriptKey,
};

/// The scan state as apply sees it. A read takes the newest of: the fresh
/// cache, the frozen cache being written, the written caches still kept, the
/// rows prefetched for the current block, and last the db.
///
/// Prefetched rows were read by a fetch worker some time before apply, and a
/// write may have landed in between. That is safe because every change made
/// after the read is still in a cache layer when apply reads: the fresh and
/// frozen caches hold it, and a written cache is kept until apply passes the
/// last block that could have been prefetched before its write (see
/// `release`). So a row the worker missed, a coin it saw that was spent since,
/// a key revealed since and a `by_script` row added or removed since are all
/// found in a newer layer. A prefetched row is only wrong without a newer
/// layer if the chain spends a coin twice, which a valid chain never does.
pub struct Store {
    db: Db,
    fresh: Cache,
    frozen: Option<Arc<Cache>>,
    /// Caches already in the db, oldest first, each with the last height
    /// that may still need it.
    written: VecDeque<(u32, Arc<Cache>)>,
    prefetch: Prefetch,
}

impl Store {
    pub fn new(db: Db) -> Self {
        Self {
            db,
            fresh: Cache::default(),
            frozen: None,
            written: VecDeque::new(),
            prefetch: Prefetch::default(),
        }
    }

    /// The tip the db holds.
    pub fn committed_tip(&self) -> Result<Option<Tip>, Error> {
        self.db.tip()
    }

    pub fn cache_bytes(&self) -> usize {
        self.fresh.estimated_bytes()
    }

    /// The disk rows read ahead for the block about to be applied.
    pub fn set_prefetch(&mut self, prefetch: Prefetch) {
        self.prefetch = prefetch;
    }

    pub fn set_tip(&mut self, tip: Tip) {
        self.fresh.tip = Some(tip);
    }

    pub fn put_exposed(&mut self, outpoint: OutpointKey, coin: Coin) {
        self.fresh.exposed.insert(outpoint, coin);
    }

    pub fn take_exposed(&mut self, outpoint: &OutpointKey) -> Result<Option<Coin>, Error> {
        let coin = match self.cached(|cache| &cache.exposed, outpoint) {
            Some(coin) => coin,
            None => match self.prefetch.exposed.get(outpoint) {
                Some(coin) => *coin,
                None => self.db.exposed(outpoint)?,
            },
        };
        if coin.is_some() {
            self.fresh.exposed.remove(*outpoint);
        }
        Ok(coin)
    }

    pub fn put_hidden(&mut self, outpoint: OutpointKey, key: ScriptKey, coin: Coin) {
        self.fresh.hidden.insert(outpoint, (key, coin));
        self.fresh
            .by_script
            .insert(by_script_key(&key, &outpoint), ());
    }

    pub fn take_hidden(
        &mut self,
        outpoint: &OutpointKey,
    ) -> Result<Option<(ScriptKey, Coin)>, Error> {
        let hidden = match self.cached(|cache| &cache.hidden, outpoint) {
            Some(hidden) => hidden,
            None => match self.prefetch.hidden.get(outpoint) {
                Some(hidden) => *hidden,
                None => self.db.hidden(outpoint)?,
            },
        };
        if let Some((key, _)) = hidden {
            self.fresh.hidden.remove(*outpoint);
            self.fresh.by_script.remove(by_script_key(&key, outpoint));
        }
        Ok(hidden)
    }

    /// Removes every hidden coin paying `key` and returns them.
    pub fn take_hidden_on_script(
        &mut self,
        key: &ScriptKey,
    ) -> Result<Vec<(OutpointKey, Coin)>, Error> {
        // A key is revealed at most once, so its prefetched rows are used once.
        let on_disk = match self.prefetch.by_script.remove(key) {
            Some(rows) => rows,
            None => self.db.by_script(key)?,
        };
        let mut rows: BTreeMap<_, bool> = on_disk.into_iter().map(|row| (row, true)).collect();
        let (first, last) = by_script_range(key);
        for layer in self.layers().rev() {
            for (row, value) in layer.by_script.range(first..=last) {
                rows.insert(*row, value.is_some());
            }
        }
        rows.into_iter()
            .filter(|(_, live)| *live)
            .map(|(row, _)| {
                let outpoint = by_script_outpoint(&row);
                let (_, coin) = self.take_hidden(&outpoint)?.ok_or(Error::Corrupt(HIDDEN))?;
                Ok((outpoint, coin))
            })
            .collect()
    }

    pub fn is_revealed(&self, key: &ScriptKey) -> Result<bool, Error> {
        match self.cached(|cache| &cache.revealed, key) {
            Some(revealed) => Ok(revealed.is_some()),
            None => match self.prefetch.revealed.get(key) {
                Some(revealed) => Ok(*revealed),
                None => self.db.is_revealed(key),
            },
        }
    }

    /// Returns false when `key` was already revealed.
    pub fn insert_revealed(&mut self, key: &ScriptKey) -> Result<bool, Error> {
        if self.is_revealed(key)? {
            return Ok(false);
        }
        self.fresh.revealed.insert(*key, ());
        Ok(true)
    }

    /// Hands the fresh cache over for writing; reads keep seeing it until
    /// `release`. The previous frozen cache must have been released.
    pub fn freeze(&mut self) -> Arc<Cache> {
        assert!(
            self.frozen.is_none(),
            "a frozen cache is still being written"
        );
        let frozen = Arc::new(mem::take(&mut self.fresh));
        self.frozen = Some(frozen.clone());
        frozen
    }

    /// Marks the frozen cache as in the db. Reads keep seeing it until apply
    /// passes `keep_until`: the last height a fetch worker may have
    /// prefetched before the write.
    pub fn release(&mut self, keep_until: u32) {
        if let Some(frozen) = self.frozen.take() {
            self.written.push_back((keep_until, frozen));
        }
    }

    /// Drops the written caches no block after `height` needs.
    pub fn forget_written(&mut self, height: u32) {
        while let Some((keep_until, _)) = self.written.front() {
            if *keep_until > height {
                return;
            }
            self.written.pop_front();
        }
    }

    /// Drops every change not in the db.
    pub fn discard(&mut self) {
        self.fresh = Cache::default();
        self.frozen = None;
        self.written.clear();
        self.prefetch = Prefetch::default();
    }

    /// The cache layers, newest first.
    fn layers(&self) -> impl DoubleEndedIterator<Item = &Cache> {
        [&self.fresh]
            .into_iter()
            .chain(self.frozen.as_deref())
            .chain(self.written.iter().rev().map(|(_, cache)| &**cache))
    }

    fn cached<K: Ord, V: Copy>(
        &self,
        table: impl Fn(&Cache) -> &Table<K, V>,
        key: &K,
    ) -> Option<Option<V>> {
        self.layers()
            .find_map(|layer| table(layer).get(key))
            .map(|value| value.copied())
    }
}
