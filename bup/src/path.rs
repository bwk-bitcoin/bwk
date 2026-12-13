//! `Path` and friends - the per-spending-path representation used by the new `Policy` model.

use bwk_descriptor::wallet::WalletKey;
#[cfg(feature = "hashcover")]
use miniscript::P2mr;
use miniscript::{
    bitcoin::{absolute, bip32, relative},
    policy::Semantic as SemanticPolicy,
    Miniscript, Tap,
};

use crate::{
    key_role::{key_type, KeyType},
    policy::Output,
};

/// CLTV alignment grid (~ 1 week of blocks). `Locktime::AbsoluteRenewable` heights are
/// constrained to non-zero multiples of this - the small candidate set keeps a future
/// descriptor brute-forceable from the seed.
pub const CLTV_ALIGNMENT: u32 = 1024;

/// Width of a path-role's multipath zone. Each role's leaves live within
/// `[starting_index(), starting_index() + ROLE_ZONE_WIDTH)`.
pub const MULTIPATH_SEMANTIC_FACTOR: u32 = 2u32.pow(9);

/// Round `target` up to the next [`CLTV_ALIGNMENT`] multiple. Always >= [`CLTV_ALIGNMENT`].
///
/// Panics if `target` is too large to round up without overflowing `u32` (i.e.
/// `target >= u32::MAX - CLTV_ALIGNMENT + 1`). Realistic block heights never come
/// anywhere near this edge; the panic catches programmer error rather than a
/// production concern.
pub fn cltv_align(target: u32) -> u32 {
    (target & !(CLTV_ALIGNMENT - 1))
        .checked_add(CLTV_ALIGNMENT)
        .expect("cltv_align: target too large to round up without overflow")
}

/// Whether `target` is non-zero and aligned to the [`CLTV_ALIGNMENT`] grid.
pub fn is_cltv_aligned(target: u32) -> bool {
    target != 0 && (target & (CLTV_ALIGNMENT - 1)) == 0
}

/// Binomial coefficient `C(n, k)`, `None` when it does not fit in `usize`. Returns
/// `Some(1)` for `k == 0` and `Some(0)` for `k > n`. Walks `C(n, i)` for `i` up to
/// `min(k, n-k)`: every step is increasing, so each one fits whenever the result does,
/// and the `u128` product of one step with `n - i` cannot overflow.
pub(crate) fn count_combinations(n: usize, k: usize) -> Option<usize> {
    if k > n {
        return Some(0);
    }
    let k = k.min(n - k);
    (0..k).try_fold(1usize, |acc, i| {
        usize::try_from(acc as u128 * (n - i) as u128 / (i + 1) as u128).ok()
    })
}

/// Leaves of a `MultiMandatoryNested` path: `C(m, mt) * C(n, t)`, `None` when it does
/// not fit in `usize`.
pub(crate) fn count_nested_combinations(m: usize, mt: usize, n: usize, t: usize) -> Option<usize> {
    count_combinations(m, mt)?.checked_mul(count_combinations(n, t)?)
}

/// Whether a signer of `mandatory_keys` is also one of `keys` (see
/// [`OXpub::is_same_signer`]). Used by [`Semantic::validate`] to enforce disjoint sets
/// on `MultiMandatory` and `MultiMandatoryNested` paths.
fn has_mandatory_cosigner_overlap(mandatory_keys: &[OXpub], keys: &[OXpub]) -> bool {
    keys.iter()
        .any(|k| mandatory_keys.iter().any(|m| m.is_same_signer(k)))
}

/// Whether a signer appears twice in `keys` (see [`OXpub::is_same_signer`]).
fn has_repeated_key(keys: &[OXpub]) -> bool {
    (1..keys.len()).any(|i| keys[..i].iter().any(|k| k.is_same_signer(&keys[i])))
}

/// Signer identity: the HD origin (fingerprint + derivation path) and master xpub, stripped
/// of any multipath derivation. Two keys with the same `OXpub` represent the same signer.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OXpub {
    pub origin: Option<(bip32::Fingerprint, bip32::DerivationPath)>,
    pub xkey: bip32::Xpub,
}

impl OXpub {
    pub fn new(
        origin: Option<(bip32::Fingerprint, bip32::DerivationPath)>,
        xkey: bip32::Xpub,
    ) -> Self {
        Self { origin, xkey }
    }

    /// Whether `self` and `other` are one signer: the same xpub, or the same origin
    /// (fingerprint and path) whatever the xpub.
    pub fn is_same_signer(&self, other: &OXpub) -> bool {
        self.xkey == other.xkey || (self.origin.is_some() && self.origin == other.origin)
    }

    /// Reject xpubs that can't represent a real signer:
    /// - public key equals the BIP-341 NUMS unspendable key,
    /// - public key x-coordinate is all zeros (sentinel / placeholder),
    /// - chain code is all zeros (sentinel / placeholder).
    pub fn validate(&self) -> Result<(), OXpubError> {
        if bwk_keys::nums::is_nums(&self.xkey.public_key) {
            return Err(OXpubError::NumsKey);
        }
        // The compressed serialization is [parity, x_coord(32B)]. A real key on the curve
        // can't have x=0 (no point with x=0 satisfies y^2 = x^3 + 7), but we defensively
        // reject it anyway in case a placeholder slipped past upstream validation.
        if self.xkey.public_key.serialize()[1..33] == [0u8; 32] {
            return Err(OXpubError::ZeroedPubkey);
        }
        if self.xkey.chain_code.to_bytes() == [0u8; 32] {
            return Err(OXpubError::ZeroedChainCode);
        }
        Ok(())
    }
}

/// Structural problem with an [`OXpub`]: it points at a known-unspendable key (BIP-341 NUMS),
/// has a zeroed public-key x-coordinate, or carries a zeroed chain code (sentinel /
/// placeholder).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OXpubError {
    /// The xpub's public key is the BIP-341 NUMS unspendable key.
    NumsKey,
    /// The xpub's public key has an all-zero x-coordinate.
    ZeroedPubkey,
    /// The xpub's chain code is all zeros.
    ZeroedChainCode,
}

/// Where in a Taproot descriptor a [`Path`] sits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TapPosition {
    /// Path lives in the Tr internal key.
    InternalKey,
    /// Path occupies one or more tap-tree leaves. For [`Semantic::MultiMandatory`] this
    /// holds the leaves the path was flattened into.
    TapTree(Vec<Leaf>),
}

/// Depth-first index of a tap-tree leaf occupied by a [`Path`]. The leaf hash is intentionally
/// omitted: it depends on the derived (single-index) leaf script, which a multipath descriptor
/// can't supply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leaf(pub usize);

/// Structural problem with a [`Locktime`]: timestamp-side absolute heights or unaligned
/// renewable heights. Lifted into [`crate::policy::PolicyError`] via `From`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocktimeError {
    /// Absolute height encodes a timestamp (`>= LOCK_TIME_THRESHOLD`); we don't model that.
    InsaneAbsoluteHeight(u32),
    /// `AbsoluteRenewable` height is not aligned to the [`CLTV_ALIGNMENT`] grid.
    Unaligned(u32),
}

/// Per-path locktime gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Locktime {
    /// No locktime gate (immediately spendable).
    None,
    /// `older(...)` / OP_CSV - a relative timelock. Only block-height encoding is
    /// supported (`u16`); time-based relative locktimes (bit-22 set) are out of
    /// scope and rejected by both parse (falls back to `Semantic::Unknown`) and
    /// compile (errors as `InsaneTimelock`).
    Relative(relative::LockTime),
    /// `after(...)` aligned to [`CLTV_ALIGNMENT`]. Renewable: re-issuing the descriptor with
    /// a later aligned height stays brute-forceable from the seed.
    AbsoluteRenewable(absolute::LockTime),
    /// `after(...)` not aligned to our grid. Recorded so the wallet can spend; renewal is
    /// disallowed (foreign creator's scheme unknown).
    Absolute(absolute::LockTime),
}

impl Locktime {
    /// Structural sanity check on this locktime:
    /// - `Absolute` / `AbsoluteRenewable` heights must be a block height, not a timestamp
    ///   (`< LOCK_TIME_THRESHOLD`),
    /// - `AbsoluteRenewable` heights must additionally be aligned to [`CLTV_ALIGNMENT`].
    ///
    /// `None` and `Relative(_)` are always structurally fine.
    pub fn validate(&self) -> Result<(), LocktimeError> {
        match self {
            Locktime::None | Locktime::Relative(_) => Ok(()),
            Locktime::AbsoluteRenewable(lt) => {
                let h = lt.to_consensus_u32();
                if h >= miniscript::bitcoin::absolute::LOCK_TIME_THRESHOLD {
                    return Err(LocktimeError::InsaneAbsoluteHeight(h));
                }
                if !is_cltv_aligned(h) {
                    return Err(LocktimeError::Unaligned(h));
                }
                Ok(())
            }
            Locktime::Absolute(lt) => {
                let h = lt.to_consensus_u32();
                if h >= miniscript::bitcoin::absolute::LOCK_TIME_THRESHOLD {
                    return Err(LocktimeError::InsaneAbsoluteHeight(h));
                }
                Ok(())
            }
        }
    }
}

/// Structural problem with a [`Semantic`]: out-of-range thresholds for `Multi` /
/// `MultiMandatory`, or a key that fails [`OXpub::validate`]. Lifted into
/// [`crate::policy::PolicyError`] via `From`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SemanticError {
    /// `Multi.threshold` must be in `[1, keys.len()]`.
    InvalidThreshold {
        threshold: usize,
        key_count: usize,
    },
    /// `MultiMandatory.threshold` must be in
    /// `[mandatory_count + 1, mandatory_count + cosigner_count]`.
    InvalidMandatoryThreshold {
        threshold: usize,
        mandatory_count: usize,
        cosigner_count: usize,
    },
    /// `MultiMandatoryNested` threshold on one side is out of the open range
    /// `(0, key_count)` - both `mandatory_threshold` and `threshold` must be a
    /// *proper* subset selector (`1 <= threshold < key_count`). Equality on either
    /// side would compile to a leaf set indistinguishable from a `MultiMandatory`.
    InvalidNestedMandatoryThreshold {
        side: NestedSide,
        threshold: usize,
        key_count: usize,
    },
    /// `MultiMandatoryNested` has matching frequencies on both sides
    /// (`mandatory_threshold * keys.len() == threshold * mandatory_keys.len()`).
    /// The compiled leaves are unrecoverable: the parser cannot tell which class is
    /// `mandatory_keys` vs `keys`.
    NestedMandatoryAmbiguousFrequencies {
        mandatory_threshold: usize,
        mandatory_count: usize,
        threshold: usize,
        cosigner_count: usize,
    },
    /// `MultiMandatoryNested` is not in canonical form. The `mandatory_keys` class must be
    /// the lower-frequency side (`mandatory_threshold * keys.len() < threshold *
    /// mandatory_keys.len()`); swap the two key sets to canonicalise.
    NestedMandatoryNonCanonical {
        mandatory_threshold: usize,
        mandatory_count: usize,
        threshold: usize,
        cosigner_count: usize,
    },
    /// A key appears in both `mandatory_keys` and `keys` (cosigners) of a
    /// [`Semantic::MultiMandatory`] or [`Semantic::MultiMandatoryNested`] path. The two
    /// sets must be disjoint: a mandatory key already signs every leaf, so including it
    /// among the cosigners is structurally degenerate (the cosigner sig is
    /// indistinguishable from the mandatory one).
    MandatoryCosignerOverlap,
    /// A signer appears twice in the `keys` or the `mandatory_keys` of a
    /// [`Semantic::Multi`], [`Semantic::MultiMandatory`] or
    /// [`Semantic::MultiMandatoryNested`] path (see [`OXpub::is_same_signer`]). With
    /// `musig` a repeated key lets one signer stand for several.
    RepeatedKey,
    NoMandatoryKey,
    /// One of the path's keys is not a real signer key (NUMS or zeroed chain code).
    InvalidKey(OXpubError),
    #[cfg(feature = "hashcover")]
    InvalidBackupBase,
}

/// Whether the multipath index `index` is in a backup zone: from `512 * 10` to the end of
/// `512 * 21`.
#[cfg(feature = "hashcover")]
pub fn is_backup_index(index: u32) -> bool {
    (MULTIPATH_SEMANTIC_FACTOR * 10..MULTIPATH_SEMANTIC_FACTOR * 22).contains(&index)
}

/// Which side of a [`Semantic::MultiMandatoryNested`] a threshold-range error refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NestedSide {
    Mandatory,
    Cosigner,
}

/// Shape of the keys participating in a [`Path`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Semantic {
    /// `pk(K)` - exactly one signer.
    Single(OXpub),
    /// `thresh(t, K1, …, Kn)` - `t`-of-`n` multisig. With `musig` it compiles to one
    /// `pk(musig(..))` leaf per `t`-subset (plain `pk(K)` leaves when `t` is 1), and an
    /// n-of-n primary to a `musig(..)` internal key.
    Multi { keys: Vec<OXpub>, threshold: usize },
    /// Every key in `mandatory_keys` must sign, plus `(threshold - m)`-of-`keys`.
    /// `threshold` is the total signer count per leaf (mandatory + chosen cosigners),
    /// so it must satisfy `m + 1 <= threshold <= m + n`.
    MultiMandatory {
        keys: Vec<OXpub>,
        mandatory_keys: Vec<OXpub>,
        threshold: usize,
    },

    /// `and(thresh(mandatory_threshold, mandatory_keys), thresh(threshold, keys))` -
    /// two independent subset gates on two disjoint key sets. Both must be satisfied.
    /// Compiled by enumerating one tap-leaf per `(mandatory_subset, cosigner_subset)`
    /// pair where each subset has the size of its threshold: total leaves
    /// `C(mandatory_keys.len(), mandatory_threshold) * C(keys.len(), threshold)`,
    /// each leaf a flat `thresh(mandatory_threshold + threshold, selected ∪ selected)`.
    ///
    /// Canonical form (enforced by [`Semantic::validate`]):
    /// - `1 <= mandatory_threshold < mandatory_keys.len()` and
    ///   `1 <= threshold < keys.len()` (strict subsets - equality collapses to
    ///   [`Semantic::MultiMandatory`]).
    /// - `mandatory_threshold * keys.len() != threshold * mandatory_keys.len()`
    ///   (distinct per-class frequencies - identical frequencies make the parser
    ///   unable to recover the partition).
    /// - `mandatory_threshold * keys.len() < threshold * mandatory_keys.len()`
    ///   (`mandatory_keys` is the lower-frequency class - canonical ordering for
    ///   round-trip).
    MultiMandatoryNested {
        mandatory_keys: Vec<OXpub>,
        mandatory_threshold: usize,
        keys: Vec<OXpub>,
        threshold: usize,
    },
    /// Any one sub-semantic must be satisfied (`thresh(1, …)`).
    Or(Vec<Semantic>),
    /// A policy we couldn't classify into any known spending-path shape. Produced by
    /// `Policy::from_descriptor`; not constructable via `Policy::new` (consumers use
    /// [`Semantic::Custom`] instead). Uncompilable: a policy containing `Unknown` paths
    /// cannot round-trip back through `Policy::compile`.
    Unknown { policy: SemanticPolicy<WalletKey> },
    /// Consumer-provided tap-context miniscript leaf. The compiler reissues the multipath
    /// derivation indices on every key but otherwise emits the miniscript as-is.
    /// `Custom` paths require `Locktime::None`; any locktime gate must be encoded inside
    /// the embedded miniscript by the consumer.
    Custom(Miniscript<WalletKey, Tap>),
    /// Backup of a base path whose leaves are all `pk(musig(S))` (a `Multi` with a
    /// threshold above 1, `MultiMandatory`, `MultiMandatoryNested`): per musig leaf, a
    /// `multi_a` leaf where every key of `S` signs, for when MuSig2 nonce sessions fail or
    /// a device lacks musig. Wraps the base path's semantic, the locktime stays on the
    /// [`Path`].
    #[cfg(feature = "hashcover")]
    MultisigBackup(Box<Semantic>),
    /// Backup of a base path for when secp256k1 is broken: per musig leaf
    /// `and_v(v:multi_shrincs(n, Q_S), pk(musig(S)))` with `n` the size of `S`, per plain
    /// `pk(K)` leaf (`Single`, 1-of-n `Multi`) `and_v(v:shrincs(Q), pk(K))`. Wraps the base
    /// path's semantic, the locktime stays on the [`Path`].
    #[cfg(feature = "hashcover")]
    PqBackup(Box<Semantic>),
    /// Both backups at once: per musig leaf `and_v(v:multi_shrincs(n, Q_S), multi_a(n, S))`
    /// with `n` the size of `S`. Same base shapes as [`Semantic::MultisigBackup`].
    #[cfg(feature = "hashcover")]
    PqMultisigBackup(Box<Semantic>),
}

impl Semantic {
    /// Iterator over every signer key in this `Semantic` (mandatory + cosigners for the
    /// mandatory-key shape). Empty for `Unknown` and `Or`.
    pub fn keys(&self) -> impl Iterator<Item = &OXpub> + '_ {
        let v: Vec<&OXpub> = match self {
            Semantic::Single(k) => vec![k],
            Semantic::Multi { keys, .. } => keys.iter().collect(),
            Semantic::MultiMandatory {
                keys,
                mandatory_keys,
                ..
            }
            | Semantic::MultiMandatoryNested {
                mandatory_keys,
                keys,
                ..
            } => mandatory_keys.iter().chain(keys.iter()).collect(),
            Semantic::Unknown { .. } | Semantic::Or(_) | Semantic::Custom(_) => vec![],
            #[cfg(feature = "hashcover")]
            Semantic::MultisigBackup(base)
            | Semantic::PqBackup(base)
            | Semantic::PqMultisigBackup(base) => base.keys().collect(),
        };
        v.into_iter()
    }

    /// Signatures required by one leaf script. `None` for `Unknown` or `Or` (branch-dependent).
    /// A backup counts the secp256k1 signers of its base.
    pub fn sig_count(&self) -> Option<usize> {
        match self {
            #[cfg(feature = "hashcover")]
            Semantic::MultisigBackup(base)
            | Semantic::PqBackup(base)
            | Semantic::PqMultisigBackup(base) => base.sig_count(),
            Semantic::Single(_) => Some(1),
            Semantic::Multi { threshold, .. } => Some(*threshold),
            Semantic::MultiMandatory { threshold, .. } => Some(*threshold),
            Semantic::MultiMandatoryNested {
                mandatory_threshold,
                threshold,
                ..
            } => Some(*mandatory_threshold + *threshold),
            Semantic::Unknown { .. } | Semantic::Or(_) | Semantic::Custom(_) => None,
        }
    }

    /// Structural sanity check: `Multi` / `MultiMandatory` thresholds must be in range,
    /// no signer may appear twice in a key set, and every signer key (`OXpub`) must pass
    /// [`OXpub::validate`] (no NUMS, no zeroed chain code). `Or`, `Unknown`, and `Custom`
    /// carry no thresholds or `OXpub` keys to check; they pass unconditionally. `Or` and
    /// `Unknown` are uncompilable; `Custom` compiles by reissuing multipath indices on its
    /// embedded miniscript. A backup must be one of [`Semantic::backups`] of a valid base.
    pub fn validate(&self) -> Result<(), SemanticError> {
        for k in self.keys() {
            k.validate().map_err(SemanticError::InvalidKey)?;
        }
        match self {
            #[cfg(feature = "hashcover")]
            Semantic::MultisigBackup(base)
            | Semantic::PqBackup(base)
            | Semantic::PqMultisigBackup(base) => {
                if !base.backups().contains(self) {
                    return Err(SemanticError::InvalidBackupBase);
                }
                base.validate()
            }
            Semantic::Single(_)
            | Semantic::Or(_)
            | Semantic::Unknown { .. }
            | Semantic::Custom(_) => Ok(()),
            Semantic::Multi { keys, threshold } => {
                if *threshold == 0 || *threshold > keys.len() {
                    return Err(SemanticError::InvalidThreshold {
                        threshold: *threshold,
                        key_count: keys.len(),
                    });
                }
                if has_repeated_key(keys) {
                    return Err(SemanticError::RepeatedKey);
                }
                Ok(())
            }
            Semantic::MultiMandatory {
                keys,
                mandatory_keys,
                threshold,
            } => {
                let m = mandatory_keys.len();
                let n = keys.len();
                if m == 0 {
                    return Err(SemanticError::NoMandatoryKey);
                }
                if *threshold <= m || *threshold > m + n {
                    return Err(SemanticError::InvalidMandatoryThreshold {
                        threshold: *threshold,
                        mandatory_count: m,
                        cosigner_count: n,
                    });
                }
                if has_mandatory_cosigner_overlap(mandatory_keys, keys) {
                    return Err(SemanticError::MandatoryCosignerOverlap);
                }
                if has_repeated_key(mandatory_keys) || has_repeated_key(keys) {
                    return Err(SemanticError::RepeatedKey);
                }
                Ok(())
            }
            Semantic::MultiMandatoryNested {
                mandatory_keys,
                mandatory_threshold,
                keys,
                threshold,
            } => {
                let m = mandatory_keys.len();
                let n = keys.len();
                let mt = *mandatory_threshold;
                let t = *threshold;
                if has_mandatory_cosigner_overlap(mandatory_keys, keys) {
                    return Err(SemanticError::MandatoryCosignerOverlap);
                }
                if has_repeated_key(mandatory_keys) || has_repeated_key(keys) {
                    return Err(SemanticError::RepeatedKey);
                }
                // Strict subsets on both sides: equality collapses to MultiMandatory.
                if mt == 0 || mt >= m {
                    return Err(SemanticError::InvalidNestedMandatoryThreshold {
                        side: NestedSide::Mandatory,
                        threshold: mt,
                        key_count: m,
                    });
                }
                if t == 0 || t >= n {
                    return Err(SemanticError::InvalidNestedMandatoryThreshold {
                        side: NestedSide::Cosigner,
                        threshold: t,
                        key_count: n,
                    });
                }
                // Distinct per-class frequencies (mt/m vs t/n).
                let lhs = mt * n;
                let rhs = t * m;
                if lhs == rhs {
                    return Err(SemanticError::NestedMandatoryAmbiguousFrequencies {
                        mandatory_threshold: mt,
                        mandatory_count: m,
                        threshold: t,
                        cosigner_count: n,
                    });
                }
                // Canonical ordering: mandatory class has the *lower* frequency.
                if lhs > rhs {
                    return Err(SemanticError::NestedMandatoryNonCanonical {
                        mandatory_threshold: mt,
                        mandatory_count: m,
                        threshold: t,
                        cosigner_count: n,
                    });
                }
                Ok(())
            }
        }
    }

    /// Number of tap-tree leaves a path of this shape expands into during compilation,
    /// `None` when the count does not fit in `usize`. `0` for shapes the compiler can't
    /// emit (`Or`, `Unknown`) or for an out-of-range mandatory-key threshold. `Custom`
    /// always expands into a single tap-leaf. A `Multi` is one leaf without `musig`, and
    /// one leaf per `threshold`-subset of its keys with it (`0` for a threshold of `0` or
    /// above the key count).
    pub fn leaf_count(&self) -> Option<usize> {
        match self {
            Semantic::Single(_) | Semantic::Custom(_) => Some(1),
            #[cfg(not(feature = "musig"))]
            Semantic::Multi { .. } => Some(1),
            #[cfg(feature = "musig")]
            Semantic::Multi { keys, threshold } => {
                if *threshold == 0 {
                    return Some(0);
                }
                count_combinations(keys.len(), *threshold)
            }
            Semantic::MultiMandatory {
                keys,
                mandatory_keys,
                threshold,
            } => {
                let m = mandatory_keys.len();
                let n = keys.len();
                if *threshold <= m || *threshold > m + n {
                    return Some(0);
                }
                count_combinations(n, threshold - m)
            }
            Semantic::MultiMandatoryNested {
                mandatory_keys,
                mandatory_threshold,
                keys,
                threshold,
            } => {
                let m = mandatory_keys.len();
                let n = keys.len();
                let mt = *mandatory_threshold;
                let t = *threshold;
                if mt == 0 || mt >= m || t == 0 || t >= n {
                    return Some(0);
                }
                count_nested_combinations(m, mt, n, t)
            }
            Semantic::Or(_) | Semantic::Unknown { .. } => Some(0),
            #[cfg(feature = "hashcover")]
            Semantic::MultisigBackup(base) | Semantic::PqMultisigBackup(base) => {
                if base.has_musig_leaves() {
                    base.leaf_count()
                } else {
                    Some(0)
                }
            }
            #[cfg(feature = "hashcover")]
            Semantic::PqBackup(base) => base.leaf_count(),
        }
    }

    /// Multipath base index emitted by the compiler for a path with this `Semantic` and the
    /// given `locktime`. Encodes the path's role. A backup has a zone only when its base
    /// has one.
    pub fn starting_index(&self, locktime: &Locktime) -> Option<u32> {
        #[cfg(feature = "hashcover")]
        if let Some(base) = self.backed() {
            base.starting_index(locktime)?;
            return self.backup_starting_index(locktime);
        }
        #[allow(clippy::identity_op)]
        match (locktime, self) {
            (Locktime::None, Semantic::Single(_) | Semantic::Multi { .. }) => {
                Some(MULTIPATH_SEMANTIC_FACTOR * 1)
            }
            (Locktime::Relative(_), Semantic::Single(_) | Semantic::Multi { .. }) => {
                Some(MULTIPATH_SEMANTIC_FACTOR * 2)
            }
            (Locktime::Relative(_), Semantic::MultiMandatory { .. }) => {
                Some(MULTIPATH_SEMANTIC_FACTOR * 3)
            }
            (Locktime::AbsoluteRenewable(_), Semantic::Single(_) | Semantic::Multi { .. }) => {
                Some(MULTIPATH_SEMANTIC_FACTOR * 4)
            }
            (Locktime::Absolute(_), Semantic::Single(_) | Semantic::Multi { .. }) => {
                Some(MULTIPATH_SEMANTIC_FACTOR * 5)
            }
            (Locktime::None, Semantic::Custom(_)) => Some(MULTIPATH_SEMANTIC_FACTOR * 6),
            (Locktime::AbsoluteRenewable(_), Semantic::MultiMandatory { .. }) => {
                Some(MULTIPATH_SEMANTIC_FACTOR * 7)
            }
            (Locktime::Absolute(_), Semantic::MultiMandatory { .. }) => {
                Some(MULTIPATH_SEMANTIC_FACTOR * 8)
            }
            (Locktime::Relative(_), Semantic::MultiMandatoryNested { .. }) => {
                Some(MULTIPATH_SEMANTIC_FACTOR * 9)
            }
            _ => None,
        }
    }

    /// Zone of a backup: one per backup kind and locktime kind, all of them in
    /// [`is_backup_index`].
    #[cfg(feature = "hashcover")]
    fn backup_starting_index(&self, locktime: &Locktime) -> Option<u32> {
        let zone = match (self, locktime) {
            (Semantic::MultisigBackup(_), Locktime::None) => 10,
            (Semantic::MultisigBackup(_), Locktime::Relative(_)) => 11,
            (Semantic::MultisigBackup(_), Locktime::AbsoluteRenewable(_)) => 12,
            (Semantic::MultisigBackup(_), Locktime::Absolute(_)) => 13,
            (Semantic::PqBackup(_), Locktime::None) => 14,
            (Semantic::PqBackup(_), Locktime::Relative(_)) => 15,
            (Semantic::PqBackup(_), Locktime::AbsoluteRenewable(_)) => 16,
            (Semantic::PqBackup(_), Locktime::Absolute(_)) => 17,
            (Semantic::PqMultisigBackup(_), Locktime::None) => 18,
            (Semantic::PqMultisigBackup(_), Locktime::Relative(_)) => 19,
            (Semantic::PqMultisigBackup(_), Locktime::AbsoluteRenewable(_)) => 20,
            (Semantic::PqMultisigBackup(_), Locktime::Absolute(_)) => 21,
            _ => return None,
        };
        Some(MULTIPATH_SEMANTIC_FACTOR * zone)
    }

    /// The base semantic a backup wraps, `None` for any other shape.
    #[cfg(feature = "hashcover")]
    pub fn backed(&self) -> Option<&Semantic> {
        match self {
            Semantic::MultisigBackup(base)
            | Semantic::PqBackup(base)
            | Semantic::PqMultisigBackup(base) => Some(base),
            _ => None,
        }
    }

    /// Whether every leaf of this shape is a `pk(musig(S))` leaf.
    #[cfg(feature = "hashcover")]
    fn has_musig_leaves(&self) -> bool {
        match self {
            Semantic::Multi { threshold, .. } => *threshold > 1,
            Semantic::MultiMandatory { .. } | Semantic::MultiMandatoryNested { .. } => true,
            _ => false,
        }
    }

    /// The backups a path of this shape carries, in the order `MultisigBackup`, `PqBackup`,
    /// `PqMultisigBackup`: all three for a shape of musig leaves, `PqBackup` alone for a
    /// shape of plain `pk(K)` leaves (`Single`, 1-of-n `Multi`), none for `Custom`, `Or`,
    /// `Unknown` and the backups themselves.
    #[cfg(feature = "hashcover")]
    pub fn backups(&self) -> Vec<Semantic> {
        let base = Box::new(self.clone());
        if self.has_musig_leaves() {
            return vec![
                Semantic::MultisigBackup(base.clone()),
                Semantic::PqBackup(base.clone()),
                Semantic::PqMultisigBackup(base),
            ];
        }
        match self {
            Semantic::Single(_) | Semantic::Multi { .. } => vec![Semantic::PqBackup(base)],
            _ => vec![],
        }
    }
}

/// One spending path of a [`super::policy::Policy`]. Carries its keys (via `semantic`), its
/// locktime gate, its position in the Tr descriptor, and a precomputed witness-unit cost to
/// satisfy.
///
/// Compile inputs (caller-set): `order`.
/// Compile outputs (set by `Policy::compile`): `satisfaction_wu`, `indices`, `miniscript`,
/// `start_index`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Path {
    semantic: Semantic,
    locktime: Locktime,
    position: TapPosition,
    /// Caller-supplied global tap-tree position for this path. With `N` paths in the policy,
    /// valid values are `0..N`. Caller-set orders are honoured first; remaining `None`s are
    /// filled by ascending-locktime sort during compile. Caller input, not populated by
    /// `Policy::compile` / `Policy::from_descriptor`.
    order: Option<usize>,
    /// Multipath base index assigned by the compiler. `None` until `Policy::compile` runs;
    /// caller does not set this.
    start_index: Option<u32>,
    /// Witness units to satisfy this path (rust-miniscript's satisfaction module + control
    /// block). `None` until populated by `Policy::from_descriptor` / `Policy::compile`.
    satisfaction_wu: Option<u64>,
    /// Even multipath indices (0, 2, 4, …) assigned to this path's leaves. Only populated
    /// by `Policy::compile`; remains empty on paths produced by `Policy::from_descriptor`.
    indices: Vec<u32>,
    /// All compiled tap-leaf miniscripts produced for this path. Populated by
    /// `Policy::compile`: one entry for `Single` (and for `Multi` without `musig`), one
    /// entry per cosigner subset for `MultiMandatory` and, with `musig`, per threshold
    /// subset of a `Multi`. Empty for `TapPosition::InternalKey` and for paths produced by
    /// `Policy::from_descriptor`.
    leaves: Leaves,
}

/// The compiled leaves of a [`Path`], in the script context of its policy's output.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Leaves {
    Tap(Vec<Miniscript<WalletKey, Tap>>),
    #[cfg(feature = "hashcover")]
    Mr(Vec<Miniscript<WalletKey, P2mr>>),
}

impl Path {
    pub fn new(semantic: Semantic, locktime: Locktime, position: TapPosition) -> Self {
        Self {
            semantic,
            locktime,
            position,
            order: None,
            start_index: None,
            satisfaction_wu: None,
            indices: Vec::new(),
            leaves: Leaves::Tap(Vec::new()),
        }
    }

    pub fn semantic(&self) -> &Semantic {
        &self.semantic
    }

    pub fn locktime(&self) -> &Locktime {
        &self.locktime
    }

    pub(super) fn set_position(&mut self, position: TapPosition) {
        self.position = position;
    }

    /// Per-zone cursor advance after laying out this path's leaves: `+2` per leaf plus
    /// `+2` for the between-paths boundary. Override on a custom `Path` shape if a future
    /// variant needs a different stride.
    pub fn cursor_increment(&self) -> u32 {
        2 * self.leaf_count() as u32 + 2
    }

    /// Number of tap-tree leaves this path expands into during compilation, see
    /// [`Semantic::leaf_count`]. Saturates at `usize::MAX` when the count does not fit.
    pub fn leaf_count(&self) -> usize {
        self.semantic.leaf_count().unwrap_or(usize::MAX)
    }

    pub fn position(&self) -> &TapPosition {
        &self.position
    }

    pub fn satisfaction_wu(&self) -> Option<u64> {
        self.satisfaction_wu
    }

    pub fn set_satisfaction_wu(&mut self, wu: Option<u64>) {
        self.satisfaction_wu = wu;
    }

    pub fn indices(&self) -> &[u32] {
        &self.indices
    }

    pub fn set_indices(&mut self, indices: Vec<u32>) {
        self.indices = indices;
    }

    /// Compiled tap-leaf miniscripts for this path. Empty for `TapPosition::InternalKey`
    /// paths and for paths produced by `Policy::from_descriptor` (which only stores leaf
    /// indices, not the lifted miniscripts).
    pub fn leaves(&self) -> &[Miniscript<WalletKey, Tap>] {
        match &self.leaves {
            Leaves::Tap(leaves) => leaves,
            #[cfg(feature = "hashcover")]
            Leaves::Mr(_) => &[],
        }
    }

    /// Compiled `mr()` leaf miniscripts for this path, as [`Self::leaves`] for `tr()`.
    #[cfg(feature = "hashcover")]
    pub fn mr_leaves(&self) -> &[Miniscript<WalletKey, P2mr>] {
        match &self.leaves {
            Leaves::Mr(leaves) => leaves,
            Leaves::Tap(_) => &[],
        }
    }

    /// Iterator over every signer key in this path.
    pub fn keys(&self) -> impl Iterator<Item = &OXpub> + '_ {
        self.semantic.keys()
    }

    pub fn order(&self) -> Option<usize> {
        self.order
    }

    pub fn set_order(&mut self, order: Option<usize>) {
        self.order = order;
    }

    pub fn start_index(&self) -> Option<u32> {
        self.start_index
    }

    /// Every signer key in [`Semantic::keys`] order with the role its origin carries.
    pub fn key_types(&self) -> Vec<(OXpub, Option<KeyType>)> {
        self.keys()
            .map(|k| (k.clone(), key_type(k).map(|(role, _)| role)))
            .collect()
    }

    /// Lay out this path at multipath base `start`: assign `start_index`, populate
    /// `indices`, and (for script-path positions) compile every fragment into a leaf
    /// miniscript of `output`'s script context stored back on `self.leaves`. Returns the
    /// next cursor position (`start + self.cursor_increment()`).
    ///
    /// Compile-only entry point: clears `self.leaves` on every call and re-fills via
    /// `compile::path_into_fragments` (or `compile::path_into_mr_fragments`). Not safe to call mid-lifecycle
    /// outside `Policy::compile`: consumers should use the public `Policy` API.
    pub(super) fn set_start_index(
        &mut self,
        start: u32,
        output: Output,
    ) -> Result<u32, crate::policy::PolicyError> {
        self.start_index = Some(start);
        self.leaves = Leaves::Tap(Vec::new());
        if matches!(self.position, TapPosition::InternalKey) {
            self.indices = vec![start];
            return Ok(start + self.cursor_increment());
        }
        let mut cursor = start;
        self.indices = match output {
            Output::Tr => {
                let (leaves, indices) = crate::compile::path_into_fragments(self, &mut cursor)?;
                self.leaves = Leaves::Tap(leaves);
                indices
            }
            #[cfg(feature = "hashcover")]
            Output::Mr => {
                let (leaves, indices) = crate::compile::path_into_mr_fragments(self, &mut cursor)?;
                self.leaves = Leaves::Mr(leaves);
                indices
            }
        };
        Ok(cursor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use miniscript::{policy::Liftable, Miniscript, Tap};
    use std::str::FromStr;

    #[cfg(feature = "hashcover")]
    use crate::test_keys::test_keys;

    fn oxpub(s: &str) -> OXpub {
        use miniscript::DescriptorPublicKey;
        let k = DescriptorPublicKey::from_str(s).unwrap();
        let DescriptorPublicKey::MultiXPub(x) = k else {
            panic!("expected MultiXPub");
        };
        OXpub::new(x.origin, x.xkey)
    }

    #[test]
    fn semantic_keys_iteration() {
        let k1 = oxpub(
            "[abcdef01]xpub6Eze7yAT3Y1wGrnzedCNVYDXUqa9NmHVWck5emBaTbXtURbe1NWZbK9bsz1TiVE7Cz341PMTfYgFw1KdLWdzcM1UMFTcdQfCYhhXZ2HJvTW/<0;1>/*",
        );
        let k2 = oxpub(
            "[abcdef02]xpub688Hn4wScQAAiYJLPg9yH27hUpfZAUnmJejRQBCiwfP5PEDzjWMNW1wChcninxr5gyavFqbbDjdV1aK5USJz8NDVjUy7FRQaaqqXHh5SbXe/<0;1>/*",
        );
        let k3 = oxpub(
            "[abcdef03]xpub6Bw79HbNSeS2xXw1sngPE3ehnk1U3iSPCgLYzC9LpN8m9nDuaKLZvkg8QXxL5pDmEmQtYscmUD8B9MkAAZbh6vxPzNXMaLfGQ9Sb3z85qhR/<0;1>/*",
        );

        let s = Semantic::Single(k1.clone());
        assert_eq!(s.keys().count(), 1);
        assert_eq!(s.sig_count(), Some(1));

        let s = Semantic::Multi {
            keys: vec![k1.clone(), k2.clone()],
            threshold: 1,
        };
        assert_eq!(s.keys().count(), 2);
        assert_eq!(s.sig_count(), Some(1));

        // threshold=2 = 1 mandatory + 1 cosigner per leaf (total signers per leaf).
        let s = Semantic::MultiMandatory {
            keys: vec![k2.clone(), k3.clone()],
            mandatory_keys: vec![k1.clone()],
            threshold: 2,
        };
        // mandatory + cosigners
        assert_eq!(s.keys().count(), 3);
        // sig_count returns the total signer count per leaf.
        assert_eq!(s.sig_count(), Some(2));

        let policy = Miniscript::<WalletKey, Tap>::from_str(
            "pk([abcdef01]xpub6Eze7yAT3Y1wGrnzedCNVYDXUqa9NmHVWck5emBaTbXtURbe1NWZbK9bsz1TiVE7Cz341PMTfYgFw1KdLWdzcM1UMFTcdQfCYhhXZ2HJvTW/<0;1>/*)",
        )
        .unwrap()
        .lift()
        .unwrap()
        .normalized();
        let s = Semantic::Unknown { policy };
        assert_eq!(s.keys().count(), 0);
        assert_eq!(s.sig_count(), None);
    }

    #[test]
    fn path_satisfaction_wu_starts_none() {
        let k = oxpub(
            "[abcdef01]xpub6Eze7yAT3Y1wGrnzedCNVYDXUqa9NmHVWck5emBaTbXtURbe1NWZbK9bsz1TiVE7Cz341PMTfYgFw1KdLWdzcM1UMFTcdQfCYhhXZ2HJvTW/<4;5>/*",
        );
        let p = Path::new(
            Semantic::Single(k),
            Locktime::None,
            TapPosition::InternalKey,
        );
        // Path::new initialises satisfaction_wu to None - Policy::compile /
        // Policy::from_descriptor refines it once the tap-tree depth is known.
        assert_eq!(p.satisfaction_wu(), None);
    }

    #[test]
    fn unknown_path_has_no_weight() {
        let policy = Miniscript::<WalletKey, Tap>::from_str(
            "pk([abcdef01]xpub6Eze7yAT3Y1wGrnzedCNVYDXUqa9NmHVWck5emBaTbXtURbe1NWZbK9bsz1TiVE7Cz341PMTfYgFw1KdLWdzcM1UMFTcdQfCYhhXZ2HJvTW/<0;1>/*)",
        )
        .unwrap()
        .lift()
        .unwrap()
        .normalized();
        let p = Path::new(
            Semantic::Unknown { policy },
            Locktime::None,
            TapPosition::TapTree(vec![Leaf(0)]),
        );
        assert_eq!(p.satisfaction_wu(), None);
    }

    #[test]
    fn count_combinations_exact_up_to_usize() {
        assert_eq!(count_combinations(3, 0), Some(1));
        assert_eq!(count_combinations(2, 3), Some(0));
        assert_eq!(count_combinations(5, 3), Some(10));
        // The step products of these overflow `usize`, the counts do not.
        assert_eq!(count_combinations(63, 29), Some(759_510_004_936_100_355));
        assert_eq!(count_combinations(64, 32), Some(1_832_624_140_942_590_534));
        assert_eq!(count_combinations(67, 33), Some(14_226_520_737_620_288_370));
    }

    #[test]
    fn count_combinations_none_past_usize() {
        assert_eq!(count_combinations(68, 34), None);
        assert_eq!(count_combinations(200, 100), None);
        assert_eq!(count_nested_combinations(4, 2, 5, 3), Some(60));
        assert_eq!(count_nested_combinations(40, 20, 41, 20), None);
        assert_eq!(count_nested_combinations(68, 34, 2, 1), None);
    }

    #[cfg(feature = "hashcover")]
    fn two_of_three() -> Semantic {
        Semantic::Multi {
            keys: test_keys(3),
            threshold: 2,
        }
    }

    #[cfg(feature = "hashcover")]
    fn nested() -> Semantic {
        let k = test_keys(5);
        Semantic::MultiMandatoryNested {
            mandatory_keys: k[..2].to_vec(),
            mandatory_threshold: 1,
            keys: k[2..].to_vec(),
            threshold: 2,
        }
    }

    #[cfg(feature = "hashcover")]
    fn custom() -> Semantic {
        Semantic::Custom(
            Miniscript::<WalletKey, Tap>::from_str(
                "pk([abcdef01]xpub6Eze7yAT3Y1wGrnzedCNVYDXUqa9NmHVWck5emBaTbXtURbe1NWZbK9bsz1TiVE7Cz341PMTfYgFw1KdLWdzcM1UMFTcdQfCYhhXZ2HJvTW/<0;1>/*)",
            )
            .unwrap(),
        )
    }

    #[cfg(feature = "hashcover")]
    fn locktimes() -> [Locktime; 4] {
        [
            Locktime::None,
            Locktime::Relative(relative::LockTime::from_height(144)),
            Locktime::AbsoluteRenewable(absolute::LockTime::from_height(2048).unwrap()),
            Locktime::Absolute(absolute::LockTime::from_height(500_001).unwrap()),
        ]
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn backup_starting_index_by_kind_and_locktime() {
        let base = Box::new(two_of_three());
        let kinds = [
            Semantic::MultisigBackup(base.clone()),
            Semantic::PqBackup(base.clone()),
            Semantic::PqMultisigBackup(base),
        ];
        let mut zones = Vec::new();
        for kind in &kinds {
            for lt in &locktimes() {
                zones.push(kind.starting_index(lt).unwrap());
            }
        }
        assert_eq!(
            zones,
            [5120, 5632, 6144, 6656, 7168, 7680, 8192, 8704, 9216, 9728, 10240, 10752]
        );
        let single = Semantic::PqBackup(Box::new(Semantic::Single(test_keys(1)[0].clone())));
        assert_eq!(single.starting_index(&Locktime::None), Some(7168));
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn backup_index_spans_the_backup_zones() {
        assert!(!is_backup_index(5119));
        assert!(is_backup_index(5120));
        assert!(is_backup_index(11263));
        assert!(!is_backup_index(11264));
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn backup_has_no_zone_when_its_base_has_none() {
        let k = test_keys(3);
        let mandatory = Semantic::MultiMandatory {
            mandatory_keys: vec![k[0].clone()],
            keys: k[1..].to_vec(),
            threshold: 2,
        };
        let backup = Semantic::MultisigBackup(Box::new(mandatory));
        assert_eq!(backup.starting_index(&Locktime::None), None);
        assert_eq!(backup.starting_index(&locktimes()[1]), Some(5632));
        let backup = Semantic::PqBackup(Box::new(nested()));
        assert_eq!(backup.starting_index(&locktimes()[2]), None);
        assert_eq!(backup.starting_index(&locktimes()[1]), Some(7680));
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn backups_of_each_shape() {
        let k = test_keys(3);
        let single = Semantic::Single(k[0].clone());
        assert_eq!(
            single.backups(),
            [Semantic::PqBackup(Box::new(single.clone()))]
        );
        let one_of_three = Semantic::Multi {
            keys: k.clone(),
            threshold: 1,
        };
        assert_eq!(
            one_of_three.backups(),
            [Semantic::PqBackup(Box::new(one_of_three.clone()))]
        );
        let mandatory = Semantic::MultiMandatory {
            mandatory_keys: vec![k[0].clone()],
            keys: k[1..].to_vec(),
            threshold: 2,
        };
        for base in [two_of_three(), mandatory, nested()] {
            let boxed = Box::new(base.clone());
            assert_eq!(
                base.backups(),
                [
                    Semantic::MultisigBackup(boxed.clone()),
                    Semantic::PqBackup(boxed.clone()),
                    Semantic::PqMultisigBackup(boxed),
                ]
            );
        }
        assert_eq!(custom().backups(), []);
        assert_eq!(Semantic::PqBackup(Box::new(single)).backups(), []);
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn backup_validate_accepts_every_derived_backup() {
        let k = test_keys(3);
        let bases = [
            Semantic::Single(k[0].clone()),
            Semantic::Multi {
                keys: k.clone(),
                threshold: 1,
            },
            two_of_three(),
            nested(),
        ];
        for base in bases {
            for backup in base.backups() {
                assert_eq!(backup.validate(), Ok(()));
            }
        }
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn backup_validate_rejects_a_base_without_that_backup() {
        let k = test_keys(3);
        let single = Semantic::Single(k[0].clone());
        let one_of_three = Semantic::Multi {
            keys: k.clone(),
            threshold: 1,
        };
        let invalid = [
            Semantic::MultisigBackup(Box::new(single.clone())),
            Semantic::PqMultisigBackup(Box::new(one_of_three)),
            Semantic::PqBackup(Box::new(custom())),
            Semantic::PqBackup(Box::new(Semantic::PqBackup(Box::new(single)))),
        ];
        for backup in invalid {
            assert_eq!(backup.validate(), Err(SemanticError::InvalidBackupBase));
        }
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn backup_validate_checks_its_base() {
        let backup = Semantic::PqBackup(Box::new(Semantic::Multi {
            keys: test_keys(3),
            threshold: 4,
        }));
        assert_eq!(
            backup.validate(),
            Err(SemanticError::InvalidThreshold {
                threshold: 4,
                key_count: 3
            })
        );
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn backup_leaf_count_mirrors_its_base() {
        let k = test_keys(4);
        let two_of_four = Box::new(Semantic::Multi {
            keys: k.clone(),
            threshold: 2,
        });
        assert_eq!(
            Semantic::MultisigBackup(two_of_four.clone()).leaf_count(),
            Some(6)
        );
        assert_eq!(
            Semantic::PqBackup(two_of_four.clone()).leaf_count(),
            Some(6)
        );
        assert_eq!(
            Semantic::PqMultisigBackup(two_of_four).leaf_count(),
            Some(6)
        );
        let one_of_four = Box::new(Semantic::Multi {
            keys: k.clone(),
            threshold: 1,
        });
        assert_eq!(
            Semantic::PqBackup(one_of_four.clone()).leaf_count(),
            Some(4)
        );
        assert_eq!(Semantic::MultisigBackup(one_of_four).leaf_count(), Some(0));
        let single = Box::new(Semantic::Single(k[0].clone()));
        assert_eq!(Semantic::PqBackup(single.clone()).leaf_count(), Some(1));
        assert_eq!(Semantic::PqMultisigBackup(single).leaf_count(), Some(0));
        assert_eq!(
            Semantic::PqMultisigBackup(Box::new(nested())).leaf_count(),
            Some(6)
        );
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn backup_keys_and_sig_count_follow_its_base() {
        let base = nested();
        let backup = Semantic::PqMultisigBackup(Box::new(base.clone()));
        assert_eq!(
            backup.keys().collect::<Vec<_>>(),
            base.keys().collect::<Vec<_>>()
        );
        assert_eq!(backup.keys().count(), 5);
        assert_eq!(backup.sig_count(), Some(3));
    }
}
