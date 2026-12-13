//! Hashcover backup paths: passed by the caller of [`crate::Policy::new`], checked by
//! [`crate::Policy::sanitize`], compiled into `mr()` leaves and read back from them.

use std::{str::FromStr, sync::Arc};

use bwk_descriptor::wallet::WalletKey;
use miniscript::{
    descriptor::{DescriptorShrincsKey, Wildcard},
    Miniscript, P2mr, Tap, Terminal, Threshold,
};

use crate::{
    compile::{abs_locktime, base_leaf, leaf_key_sets, rel_locktime},
    multipath::{deriv_paths_starting_at, wallet_key, LeafEntry},
    parse::{group_to_path, leaf_key_set, leaves_position, oxpub_to_key},
    path::{is_backup_index, Locktime, OXpub, Path, Semantic, MULTIPATH_SEMANTIC_FACTOR},
    policy::{PolicyError, PolicyType},
};

/// Every backup path is a valid backup of a base path under its locktime, and no base path
/// carries a backup twice. A base path may carry any of its backups, or none.
pub fn check_backups(paths: &[Path]) -> Result<(), PolicyError> {
    let mut slots: Vec<(Semantic, &Locktime)> = paths
        .iter()
        .filter(|p| p.semantic().backed().is_none())
        .flat_map(|base| {
            base.semantic()
                .backups()
                .into_iter()
                .map(|semantic| (semantic, base.locktime()))
        })
        .collect();
    for backup in paths.iter().filter(|p| p.semantic().backed().is_some()) {
        backup.semantic().validate()?;
        let found = slots
            .iter()
            .position(|(semantic, locktime)| {
                semantic == backup.semantic() && *locktime == backup.locktime()
            })
            .ok_or(PolicyError::UnexpectedBackup)?;
        slots.swap_remove(found);
    }
    Ok(())
}

/// The paths that back no other path.
pub fn bases(paths: &[Path]) -> Vec<Path> {
    paths
        .iter()
        .filter(|p| p.semantic().backed().is_none())
        .cloned()
        .collect()
}

/// The paths of the leaf groups of an `mr()` tree. A group outside the backup zones lifts as
/// in `tr()`. A group in a backup zone is the backup of the base path whose backup leaves it
/// holds, of the kind its zone names, under the base's locktime: `UnpairedBackup` if no
/// base path has it. The paths are then checked by [`check_backups`].
pub fn read_paths(groups: Vec<Vec<LeafEntry<P2mr>>>) -> Result<Vec<Path>, PolicyError> {
    let mut bases: Vec<(Path, Option<Vec<Vec<OXpub>>>)> = Vec::new();
    let mut backup_groups = Vec::new();
    for group in groups {
        if group_index(&group)?.is_some_and(is_backup_index) {
            backup_groups.push(group);
        } else {
            bases.push((group_to_path(&group)?, base_leaf_key_sets(&group)?));
        }
    }
    let mut paths: Vec<Path> = Vec::new();
    for group in &backup_groups {
        paths.push(backup_path(&bases, group)?);
    }
    paths.splice(0..0, bases.into_iter().map(|(path, _)| path));
    check_backups(&paths)?;
    Ok(paths)
}

/// The multipath group of the first leaf of `group`.
fn group_index(group: &[LeafEntry<P2mr>]) -> Result<Option<u32>, PolicyError> {
    match group.first() {
        Some(entry) => Ok(entry.get_index()?),
        None => Ok(None),
    }
}

/// The key set of every leaf of a base group, in leaf order (see
/// [`crate::parse::leaf_key_set`]). `None` if a leaf is not a `pk(K)` leaf.
fn base_leaf_key_sets(group: &[LeafEntry<P2mr>]) -> Result<Option<Vec<Vec<OXpub>>>, PolicyError> {
    let mut sets = Vec::with_capacity(group.len());
    for entry in group {
        let Some((set, _)) = leaf_key_set(entry.ms)? else {
            return Ok(None);
        };
        sets.push(set);
    }
    Ok(Some(sets))
}

/// The backup path a backup `group` is, from the first of `bases` it backs.
fn backup_path(
    bases: &[(Path, Option<Vec<Vec<OXpub>>>)],
    group: &[LeafEntry<P2mr>],
) -> Result<Path, PolicyError> {
    for (base, sets) in bases {
        let Some(sets) = sets else {
            continue;
        };
        for backup in base.semantic().backups() {
            if holds_backup_leaves(&backup, sets, base.locktime(), group)? {
                return Ok(Path::new(
                    backup,
                    base.locktime().clone(),
                    leaves_position(group),
                ));
            }
        }
    }
    Err(PolicyError::UnpairedBackup)
}

/// Whether `group` holds, in order, the `backup` leaves of the base leaves over `sets`
/// under `locktime`, in the zone of `backup`.
fn holds_backup_leaves(
    backup: &Semantic,
    sets: &[Vec<OXpub>],
    locktime: &Locktime,
    group: &[LeafEntry<P2mr>],
) -> Result<bool, PolicyError> {
    let Some(zone) = backup.starting_index(locktime) else {
        return Ok(false);
    };
    if sets.len() != group.len() {
        return Ok(false);
    }
    for (set, entry) in sets.iter().zip(group) {
        let Some(start) = entry.get_index()? else {
            return Ok(false);
        };
        if start - start % MULTIPATH_SEMANTIC_FACTOR != zone {
            return Ok(false);
        }
        // A base key without origin has no SHRINCS key, so no PQ leaf can back it.
        match backup_leaf(backup, set, start, locktime) {
            Ok(leaf) if leaf == *entry.ms => {}
            _ => return Ok(false),
        }
    }
    Ok(true)
}

/// The SHRINCS key of a signer key: its origin, then `<0;1>/*`.
pub fn shrincs_key(key: &OXpub) -> Result<DescriptorShrincsKey, PolicyError> {
    let origin = key
        .origin
        .clone()
        .ok_or(PolicyError::ShrincsKeyWithoutOrigin)?;
    Ok(DescriptorShrincsKey {
        origin,
        derivation_paths: deriv_paths_starting_at(0),
        wildcard: Wildcard::Unhardened,
    })
}

/// The `tr()` leaf `ms` of a `Custom` path as an `mr()` leaf: the same script.
pub fn mr_leaf(
    ms: &Miniscript<WalletKey, Tap>,
) -> Result<Miniscript<WalletKey, P2mr>, PolicyError> {
    Ok(Miniscript::from_str(&ms.to_string())?)
}

/// The leaves of the `backup` path under `locktime`, leaf `j` backing leaf `j` of its base,
/// each on its own group from `cursor`; `cursor` ends past them.
pub fn backup_leaves(
    backup: &Semantic,
    locktime: &Locktime,
    cursor: &mut u32,
) -> Result<Vec<Miniscript<WalletKey, P2mr>>, PolicyError> {
    let base = backup
        .backed()
        .ok_or(PolicyError::InconsistentPathsForType(PolicyType::Unknown))?;
    leaf_key_sets(base)?
        .iter()
        .map(|set| {
            let start = *cursor;
            *cursor += 2;
            backup_leaf(backup, set, start, locktime)
        })
        .collect()
}

/// The leaf of the `backup` path for the base leaf over `set` under `locktime`, on the
/// group at `start`.
pub fn backup_leaf(
    backup: &Semantic,
    set: &[OXpub],
    start: u32,
    locktime: &Locktime,
) -> Result<Miniscript<WalletKey, P2mr>, PolicyError> {
    match backup {
        Semantic::MultisigBackup(_) => multisig_leaf(set, start, locktime),
        Semantic::PqBackup(_) => and_v(shrincs_check(set)?, base_leaf(set, start, locktime)?),
        Semantic::PqMultisigBackup(_) => {
            and_v(shrincs_check(set)?, multisig_leaf(set, start, locktime)?)
        }
        _ => Err(PolicyError::InconsistentPathsForType(PolicyType::Unknown)),
    }
}

/// `multi_a(n, S)` over `set` on the group at `start`, ANDed with `locktime` as a base
/// leaf is: `and_v(v:multi_a(n, S), older(..))`.
fn multisig_leaf(
    set: &[OXpub],
    start: u32,
    locktime: &Locktime,
) -> Result<Miniscript<WalletKey, P2mr>, PolicyError> {
    let keys: Vec<WalletKey> = set
        .iter()
        .map(|key| wallet_key(oxpub_to_key(key, deriv_paths_starting_at(start))))
        .collect();
    let multi = Miniscript::from_ast(Terminal::MultiA(threshold(keys)?))?;
    let lt = match locktime {
        Locktime::None => return Ok(multi),
        Locktime::Relative(rl) => Terminal::Older(rel_locktime(rl)?),
        Locktime::AbsoluteRenewable(al) | Locktime::Absolute(al) => {
            Terminal::After(abs_locktime(al)?)
        }
    };
    and_v(verify(multi)?, Miniscript::from_ast(lt)?)
}

/// `v:shrincs(Q)` for one key, `v:multi_shrincs(n, Q_S)` for more, keys in `set` order.
fn shrincs_check(set: &[OXpub]) -> Result<Miniscript<WalletKey, P2mr>, PolicyError> {
    let mut keys: Vec<DescriptorShrincsKey> =
        set.iter().map(shrincs_key).collect::<Result<_, _>>()?;
    let check = match keys.len() {
        1 => Terminal::Shrincs(keys.remove(0)),
        _ => Terminal::MultiShrincs(threshold(keys)?),
    };
    verify(Miniscript::from_ast(check)?)
}

/// Every one of `keys`.
fn threshold<T, const MAX: usize>(keys: Vec<T>) -> Result<Threshold<T, MAX>, PolicyError> {
    Threshold::new(keys.len(), keys)
        .map_err(|e| PolicyError::Miniscript(miniscript::Error::Threshold(e)))
}

fn verify(ms: Miniscript<WalletKey, P2mr>) -> Result<Miniscript<WalletKey, P2mr>, PolicyError> {
    Ok(Miniscript::from_ast(Terminal::Verify(Arc::new(ms)))?)
}

fn and_v(
    left: Miniscript<WalletKey, P2mr>,
    right: Miniscript<WalletKey, P2mr>,
) -> Result<Miniscript<WalletKey, P2mr>, PolicyError> {
    Ok(Miniscript::from_ast(Terminal::AndV(
        Arc::new(left),
        Arc::new(right),
    ))?)
}
