//! Hashcover backup paths: passed by the caller of [`crate::Policy::new`], checked by
//! [`crate::Policy::sanitize`].

use crate::{
    path::{Locktime, Path, Semantic},
    policy::PolicyError,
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
