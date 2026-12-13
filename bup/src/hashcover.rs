//! Hashcover backup paths: passed by the caller of [`crate::Policy::new`], checked by
//! [`crate::Policy::sanitize`], compiled into `mr()` leaves.

use std::{str::FromStr, sync::Arc};

use bwk_descriptor::wallet::WalletKey;
use miniscript::{
    descriptor::{DescriptorShrincsKey, Wildcard},
    Miniscript, P2mr, Tap, Terminal, Threshold,
};

use crate::{
    compile::{abs_locktime, base_leaf, leaf_key_sets, rel_locktime},
    multipath::{deriv_paths_starting_at, wallet_key},
    parse::oxpub_to_key,
    path::{Locktime, OXpub, Path, Semantic},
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
