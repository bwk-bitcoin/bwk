//! The spend paths of a descriptor read from its lifted policy: each one a threshold of
//! keys, spendable at once or after timelocks in blocks.

use miniscript::{
    bitcoin::{absolute, relative},
    policy::{semantic::Policy, Liftable},
    Descriptor, DescriptorPublicKey, Miniscript, ScriptContext,
};

#[cfg(not(feature = "musig"))]
use crate::wallet::WalletKeyExt;
use crate::{
    spend::{is_nums, Error, Locks, Path},
    wallet::{WalletDescriptor, WalletKey},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyPath {
    /// `Path::Script` for every path of a descriptor that is not a tr().
    pub path: Path,
    /// Every key that can sign, a musig() key giving all its cosigners.
    pub keys: Vec<DescriptorPublicKey>,
    /// Any this many of `keys` are enough. A musig() key needs all its cosigners, so a
    /// threshold where only some keys sign and one is a musig() counts every key.
    pub threshold: u32,
    /// Heights and blocks only, never times.
    pub locks: Locks,
}

impl PolicyPath {
    fn new(path: Path, required: usize, keys: &[WalletKey], locks: Locks) -> Self {
        let plain: Vec<_> = keys
            .iter()
            .flat_map(|key| key.plain_keys())
            .cloned()
            .collect();
        let has_musig = plain.len() > keys.len();
        let threshold = if required == keys.len() || has_musig {
            plain.len()
        } else {
            required
        };
        Self {
            path,
            keys: plain,
            threshold: threshold as u32,
            locks,
        }
    }
}

/// Every spend path of `descriptor`, in an order that depends on the descriptor only.
///
/// For a tr(), the key path then each leaf in depth-first order, those only the BIP-341
/// NUMS point signs left out. For any other descriptor, the branches of its top-level
/// "or", by `after()` then `older()`, the ones without timelock first. Keys that each
/// sign alone in that "or" are one path, a 1-of-N.
///
/// `Error::NotPolicyPaths` when one of them is not a threshold of keys with timelocks
/// in blocks: a hash lock, a time-based lock, a threshold mixing keys and timelocks.
pub fn paths(descriptor: &WalletDescriptor) -> Result<Vec<PolicyPath>, Error> {
    let Descriptor::Tr(tr) = descriptor else {
        let policy = descriptor
            .lift()
            .map_err(|e| Error::Descriptor(e.to_string()))?
            .normalized();
        return branches(&policy).ok_or(Error::NotPolicyPaths);
    };
    let mut paths = Vec::new();
    if !is_nums(tr.internal_key()) {
        paths.push(PolicyPath::new(
            Path::Key,
            1,
            std::slice::from_ref(tr.internal_key()),
            Locks::default(),
        ));
    }
    for (position, (_, script)) in tr.iter_scripts().enumerate() {
        let path = script_path(script, Path::Leaf(position)).ok_or(Error::NotPolicyPaths)?;
        if !script.iter_pk().all(|key| is_nums(&key)) {
            paths.push(path);
        }
    }
    Ok(paths)
}

/// `script` as the one path `path`, `None` when it is not a threshold of keys with
/// timelocks in blocks.
pub fn script_path<C: ScriptContext>(
    script: &Miniscript<WalletKey, C>,
    path: Path,
) -> Option<PolicyPath> {
    read_path(&script.lift().ok()?.normalized(), path)
}

fn branches(policy: &Policy<WalletKey>) -> Option<Vec<PolicyPath>> {
    let subs: Vec<_> = match policy {
        Policy::Thresh(thresh) if thresh.k() == 1 => thresh.iter().map(AsRef::as_ref).collect(),
        _ => return Some(vec![read_path(policy, Path::Script)?]),
    };
    let (single_keys, others): (Vec<_>, Vec<_>) = subs
        .into_iter()
        .partition(|sub| matches!(sub, Policy::Key(_)));
    let mut paths = Vec::new();
    if !single_keys.is_empty() {
        let keys = all_keys(&single_keys)?;
        paths.push(PolicyPath::new(Path::Script, 1, &keys, Locks::default()));
    }
    for sub in others {
        paths.push(read_path(sub, Path::Script)?);
    }
    paths.sort_by_key(|path| {
        (
            path.locks.absolute.map(|lock| lock.to_consensus_u32()),
            path.locks.relative.map(|lock| lock.to_consensus_u32()),
        )
    });
    Some(paths)
}

/// One threshold of keys, alone or in an "and" with timelocks. The policy is normalized,
/// so the keys of an "and" of keys sit beside its timelocks.
fn read_path(policy: &Policy<WalletKey>, path: Path) -> Option<PolicyPath> {
    if let Some((required, keys)) = key_threshold(policy) {
        return Some(PolicyPath::new(path, required, &keys, Locks::default()));
    }
    let subs = match policy {
        Policy::Thresh(thresh) if thresh.k() == thresh.n() => thresh.iter().map(AsRef::as_ref),
        _ => return None,
    };
    let mut locks = Locks::default();
    let mut signing = Vec::new();
    for sub in subs {
        let lock = match sub {
            Policy::Older(lock) => Locks {
                absolute: None,
                relative: Some((*lock).into()),
            },
            Policy::After(lock) => Locks {
                absolute: Some((*lock).into()),
                relative: None,
            },
            _ => {
                signing.push(sub);
                continue;
            }
        };
        if !in_blocks(&lock) {
            return None;
        }
        locks = locks.merge(lock).ok()?;
    }
    let (required, keys) = match signing.as_slice() {
        [] => return None,
        [one] => key_threshold(one)?,
        several => (several.len(), all_keys(several)?),
    };
    Some(PolicyPath::new(path, required, &keys, locks))
}

fn in_blocks(locks: &Locks) -> bool {
    !matches!(locks.absolute, Some(absolute::LockTime::Seconds(_)))
        && !matches!(locks.relative, Some(relative::LockTime::Time(_)))
}

/// How many of which keys, when `policy` holds nothing else.
fn key_threshold(policy: &Policy<WalletKey>) -> Option<(usize, Vec<WalletKey>)> {
    match policy {
        Policy::Key(key) => Some((1, vec![key.clone()])),
        Policy::Thresh(thresh) => {
            let subs: Vec<_> = thresh.iter().map(AsRef::as_ref).collect();
            Some((thresh.k(), all_keys(&subs)?))
        }
        _ => None,
    }
}

fn all_keys(policies: &[&Policy<WalletKey>]) -> Option<Vec<WalletKey>> {
    policies
        .iter()
        .map(|policy| match policy {
            Policy::Key(key) => Some(key.clone()),
            _ => None,
        })
        .collect()
}
