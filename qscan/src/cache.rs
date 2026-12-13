use std::{collections::BTreeMap, mem::size_of, ops::RangeInclusive};

use crate::{
    db::{ByScriptKey, Coin, OutpointKey, Tip},
    script::ScriptKey,
};

/// A pending change to one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Slot<V> {
    /// Absent from every layer below: deleting it just forgets it.
    New(V),
    /// Overwrites a row of a layer below.
    Replaced(V),
    /// Deletes a row of a layer below.
    Deleted,
}

/// The pending changes of one table, sorted by key as SQLite sorts them.
#[derive(Debug)]
pub struct Table<K, V> {
    slots: BTreeMap<K, Slot<V>>,
}

impl<K, V> Default for Table<K, V> {
    fn default() -> Self {
        Self {
            slots: BTreeMap::new(),
        }
    }
}

impl<K: Ord, V> Table<K, V> {
    /// `None` when the key has no pending change, `Some(None)` when it is
    /// deleted.
    pub fn get(&self, key: &K) -> Option<Option<&V>> {
        self.slots.get(key).map(Slot::value)
    }

    /// A key with no pending change is taken as absent below: outpoints are
    /// created once and revealed keys are checked before insert. The two
    /// pre-BIP30 duplicate coinbases still overwrite their row on write.
    pub fn insert(&mut self, key: K, value: V) {
        let slot = match self.slots.get(&key) {
            None | Some(Slot::New(_)) => Slot::New(value),
            Some(Slot::Replaced(_) | Slot::Deleted) => Slot::Replaced(value),
        };
        self.slots.insert(key, slot);
    }

    /// Deletes `key`, which must exist in this layer or below.
    pub fn remove(&mut self, key: K) {
        if let Some(Slot::New(_)) = self.slots.get(&key) {
            self.slots.remove(&key);
        } else {
            self.slots.insert(key, Slot::Deleted);
        }
    }

    pub fn range(&self, range: RangeInclusive<K>) -> impl Iterator<Item = (&K, Option<&V>)> {
        self.slots
            .range(range)
            .map(|(key, slot)| (key, slot.value()))
    }

    /// Every pending change in key order, `None` for a deletion.
    pub fn iter(&self) -> impl Iterator<Item = (&K, Option<&V>)> {
        self.slots.iter().map(|(key, slot)| (key, slot.value()))
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    // B-tree nodes run about two thirds full.
    fn estimated_bytes(&self) -> usize {
        self.slots.len() * size_of::<(K, Slot<V>)>() * 3 / 2
    }
}

impl<V> Slot<V> {
    fn value(&self) -> Option<&V> {
        match self {
            Slot::New(value) | Slot::Replaced(value) => Some(value),
            Slot::Deleted => None,
        }
    }
}

/// Changes not written to the db yet, and the tip they lead to.
#[derive(Debug, Default)]
pub struct Cache {
    pub exposed: Table<OutpointKey, Coin>,
    pub hidden: Table<OutpointKey, (ScriptKey, Coin)>,
    pub by_script: Table<ByScriptKey, ()>,
    pub revealed: Table<ScriptKey, ()>,
    pub tip: Option<Tip>,
}

impl Cache {
    pub fn estimated_bytes(&self) -> usize {
        self.exposed.estimated_bytes()
            + self.hidden.estimated_bytes()
            + self.by_script.estimated_bytes()
            + self.revealed.estimated_bytes()
    }
}
