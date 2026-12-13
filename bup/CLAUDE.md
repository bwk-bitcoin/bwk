# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in
this repository.

## What this crate is

`bwk-bup` (lib `bwk_bup`, "Bitcoin user policy") is a member of the bwk workspace
that models Bitcoin spending policies on top of `rust-miniscript`. The miniscript
version is the workspace pin (the hashcover fork of 12.3.7), with the `serde` and
`compiler` features added by this crate. It is descriptor-agnostic at the API surface
but compiles **exclusively to Taproot multipath descriptors** (with `hashcover`, for a
policy built by `Policy::new`, to `mr()` ones) and round-trips back from them via
`Policy::from_descriptor`.

The model was extracted from `liana/`'s descriptor analysis so that `bwk-bup` stays
independent of the rest of the Liana stack. License is BSD 3-Clause; copyright held
by "The Liana developers".

The `musig` feature (off by default) enables the `musig` module and the MuSig2 shapes,
through `bwk-keys/musig` and `bwk-descriptor/musig`.

The `hashcover` feature (off by default, implies `musig`, forwards `bwk-keys/hashcover`
and `bwk-descriptor/hashcover`) adds `mr()` policies and their backup semantics, see
"Hashcover backups" below. It is additive: a `tr()` policy builds, compiles and reads
back exactly as without it.

Descriptor keys are `bwk_descriptor::wallet::WalletKey` (descriptors are
`WalletDescriptor`): `DescriptorPublicKey` without `musig`, `bwk_keys::musig::MusigKey`
with it, every plain key then being `MusigKey::Plain`. Signer keys stay `OXpub`. A
plain descriptor parses, compiles and prints identically in both builds.
`multipath::plain_key` / `multipath::wallet_key` are the only conversions between the
two key types.

## Build / test

Run from the bwk workspace root.

- `cargo test -p bwk-bup` - full test suite (unit tests, all in
  `#[cfg(test)] mod tests` inside source files; there's no `tests/` directory)
- `cargo test -p bwk-bup --features musig` - same suite with the `musig` feature
- `cargo test -p bwk-bup --features hashcover` - same suite with the `hashcover` feature
- `cargo test -p bwk-bup <name>` - run a single test by substring (e.g.
  `cargo test -p bwk-bup sanitize_rejects_two_primaries`)
- `cargo clippy -p bwk-bup --all-targets -- -D warnings`
- `cargo fmt --all -- --check`

`Cargo.lock` is the workspace's.

## Architecture

The public model is **`Policy` → `Vec<Path>` → `(Semantic, Locktime, TapPosition)`**.
A `Policy` either is constructed from typed `Path`s (`Policy::new`) and then compiled
(`Policy::compile`) into a Tr multipath descriptor, or is parsed back from such a
descriptor (`Policy::from_descriptor`). Round-tripping is a load-bearing invariant.

The descriptor a policy compiles to is its `Output`, set when it is built and read by
`Policy::output`: `Output::Tr` from `Policy::new_tr`, and from `Policy::new` the best
output the build supports: `Output::Mr` with `hashcover`, `Output::Tr` without.
`from_descriptor` sets it from the descriptor. Without `hashcover`, `Output::Tr` is the
only one.

### Module map (`src/`)

- **`lib.rs`** - re-exports the public surface. The crate's docs live in `policy.rs`
  / `path.rs`.
- **`path.rs`** - `Path`, `Semantic`, `Locktime`, `OXpub`, `TapPosition`, `Leaf`.
  Defines the per-spending-path data model and its structural validation
  (`validate()` methods). Also defines two grid constants: `CLTV_ALIGNMENT = 1024`
  (~1 week of blocks; renewable CLTV heights must be a non-zero multiple) and
  `MULTIPATH_SEMANTIC_FACTOR = 512` (each path role lives within a
  `[start, start + 512)` zone in the multipath index space).
- **`policy.rs`** - `Policy`, `PolicyType`, `PolicyError`. Holds `from_descriptor`
  (parser orchestration) and `compile` (compiler orchestration), plus `sanitize()` -
  the single source of truth for compile-readiness. `auto_promote_internal_key_maybe`
  lifts an eligible single-key, locktime-free path to the Tr internal key before
  compile; otherwise the deterministic NUMS unspendable key is used. Largest file
  (~1700 lines), and contains the bulk of the integration tests.
- **`compile.rs`** - helpers for `Policy::compile`. Converts `Semantic` / `Locktime`
  into `miniscript::policy::Concrete`, allocates fresh multipath derivation indices
  via a cursor, and handles m-of-n splitting (`split_m_of_n`).
- **`parse.rs`** - helpers for `Policy::from_descriptor`. Classifies a group of
  tap-tree (or with `hashcover` `mr()`) leaves into a `Semantic` shape, infers
  `PolicyType`, computes per-path satisfaction weights.
- **`tree_builder.rs`** - generic tap-tree builder. `SubTree<T>` is created with a
  fixed slot layout (each slot has its absolute tap-tree depth pre-decided) and slots
  are mutated from `Free` → `Leaf` / `Link` as paths are placed and as padding fills
  the rest. DFS iteration is just a `Vec` walk.
- **`multipath.rs`** - reads the `<a;b>` group out of a Liana descriptor key, groups
  tap-tree leaves by their multipath index, and defines
  `NUMS_MARKER_MULTIPATH = [0x7FFF_FFFE, 0x7FFF_FFFF]` - the two largest unhardened
  indices, used as a marker on the NUMS internal key the compiler emits so the parser
  can recognise it cheaply (without recomputing the chain-code hash). The legacy
  chain-code recompute path still works in parallel. Exposes two public helpers:
  `get_multipath_index` (strict - single index, parser-internal contract: even start,
  consecutive `<a; a+1>`) and `key_indices` (returns every index a `MultiXPub` or
  `XPub` key claims, used by the compile-side collision check; enforces single-step,
  unhardened, and `<a; a+1>` consecutive shape but permits any starting parity).
  Under `musig` both also read a musig() aggregate: its BIP-328 synthetic xpub and the
  indices of the musig() derivation.
- **`nums.rs`** - the BIP-341 NUMS ("Nothing Up My Sleeve") public key and
  `unspendable_internal_key` (the deterministic NUMS xpub derivation used as Tr
  internal key when no path qualifies for key-path spending). Pulled out of liana's
  `descriptors::analysis` so this crate stays independent.
- **`key_role.rs`** - `KeyType` key role carried in R, the last origin step of a
  BIP-87 key `[fp/87'/coin'/account'/R]xpub`, `R = (index << 4) | role` (low 4 bits
  the role, 4 to 15 reserved). `Bip87Account` holds an account xpub fetched once and
  derives the role keys (`role_key`); `key_type` / `key_type_of` read the role back
  from an origin. `Path::key_types` and `Policy::key_types` list every signer key with
  its role. A role is descriptive, it never constrains which path a key sits on.
- **`hashcover.rs`** (`hashcover` only) - checks the backup paths of a path set
  (`check_backups`), builds their leaves (`backup_leaves`, `backup_leaf`) and the
  SHRINCS key of a signer (`shrincs_key`), and pairs the backup groups of an `mr()` with
  their bases (`read_paths`).
- **`musig.rs`** (`musig` only) - MuSig2 helpers the compiler and the reader call:
  `musig_key` / `musig_leaf` build `musig(keys)/<a;a+1>/*`, `musig_participants`
  reads the keys and zone index back.

### Conceptual invariants

These are enforced by `Policy::sanitize` / `validate_paths_for_type` and should be
respected when adding new path shapes or policy types:

- A `Policy` mixes **only one locktime flavor**: relative (`older`),
  aligned-renewable absolute (`after`, multiple of `CLTV_ALIGNMENT`), or
  foreign-unaligned absolute. Mixing flavors is `PolicyError::MixedTimelockKinds`.
- The Tr internal key path is **always** `Locktime::None` and `Semantic::Single`, or
  with `musig` an n-of-n `Semantic::Multi` (`musig(all)/<a;a+1>/*`). If no such path
  exists, the internal key falls back to the deterministic NUMS unspendable.
- **Every zone holds its paths.** The paths of one zone (same
  `Semantic::starting_index`) need two indices per leaf plus two between paths, at most
  `MULTIPATH_SEMANTIC_FACTOR`, else `PolicyError::ZoneOverflow { zone, needed }`. A
  policy whose leaf count (`Semantic::leaf_count`, summed over every path) does not fit
  in `usize` is `PolicyError::LeafCountOverflow`. Both are structural limits of the
  index layout, not a leaf cap.
- `MultiMandatory` needs at least one mandatory key (`NoMandatoryKey`), and its
  `threshold` must be in `[mandatory_count + 1, mandatory_count + cosigner_count]` -
  every leaf requires all mandatory keys plus at least one cosigner.
- `MultiMandatoryNested` thresholds must each be a proper subset selector
  (`1 <= threshold < key_count`) on both sides. Per-class frequencies
  (`mandatory_threshold * cosigner_count` vs `threshold * mandatory_count`) must
  differ - equal frequencies collapse the partition into something the parser can't
  recover. Canonical form requires the mandatory class to be the lower-frequency one
  (`mt * n < t * m`); swap the two key sets to canonicalise.
- `AbsoluteRenewable` heights must be on the block-height side of
  `LOCK_TIME_THRESHOLD` and aligned to `CLTV_ALIGNMENT`. "Renewable" means the
  descriptor can be re-issued at a later aligned height while remaining
  brute-forceable from the seed.
- `OXpub` rejects three sentinel/placeholder shapes: BIP-341 NUMS pubkey, zeroed
  x-coordinate, zeroed chain code. Real signer keys must pass `OXpub::validate`.
- **No `(xpub, multipath-index)` pair may be claimed by two distinct paths.**
  Enforced at compile time by `check_multipath_uniqueness` (run inside
  `Policy::compile` immediately after `assign_start_indices`) and raised as
  `PolicyError::DuplicateMultipathIndex { xpub, index }`. Catches `Custom`-vs-typed
  and `Custom`-vs-`Custom` overlaps at the individual-index level - so `<3;4>`
  collides with `<4;5>` on index `4`. The same error variant catches the degenerate
  within-key case `<n;n>` (two legs collapse onto one derivation). Non-consecutive
  multipath legs like `<3;5>` are rejected earlier by `key_indices` with
  `MultipathError::NonConsecutive`.

### Multipath index layout

`Semantic::starting_index(&Locktime)` assigns each (semantic, locktime) pair a base
multipath index:

```
+----------------------------------------+------------+
| Locktime / Semantic                    | base index |
+----------------------------------------+------------+
| None + Single/Multi                    | 512 * 1    |
| Relative + Single/Multi                | 512 * 2    |
| Relative + MultiMandatory              | 512 * 3    |
| AbsoluteRenewable + Single/Multi       | 512 * 4    |
| Absolute + Single/Multi                | 512 * 5    |
| None + Custom                          | 512 * 6    |
| AbsoluteRenewable + MultiMandatory     | 512 * 7    |
| Absolute + MultiMandatory              | 512 * 8    |
| Relative + MultiMandatoryNested        | 512 * 9    |
| None + MultisigBackup                  | 512 * 10   |
| Relative + MultisigBackup              | 512 * 11   |
| AbsoluteRenewable + MultisigBackup     | 512 * 12   |
| Absolute + MultisigBackup              | 512 * 13   |
| None + PqBackup                        | 512 * 14   |
| Relative + PqBackup                    | 512 * 15   |
| AbsoluteRenewable + PqBackup           | 512 * 16   |
| Absolute + PqBackup                    | 512 * 17   |
| None + PqMultisigBackup                | 512 * 18   |
| Relative + PqMultisigBackup            | 512 * 19   |
| AbsoluteRenewable + PqMultisigBackup   | 512 * 20   |
| Absolute + PqMultisigBackup            | 512 * 21   |
+----------------------------------------+------------+
```

The backup zones (`hashcover`) exist only for a backup whose base semantic has a zone
under the same locktime.

The NUMS internal key is tagged with `[0x7FFF_FFFE, 0x7FFF_FFFF]`
(`NUMS_MARKER_MULTIPATH`).

### MuSig2 compile (`musig`)

Under `musig` the compiler never emits `thresh` / `multi_a`: every multisig is a set
of `pk(musig(S)/<a;a+1>/*)` leaves, aggregate then derive (each participant is the
signer's xpub with its origin and no derivation, the zone index sits on the musig()
expression). `compile::leaf_policy` is the one switch point, fed key sets per shape:

- `Multi { keys, threshold: m }`, `1 < m < n`: one leaf per m-subset, in
  `split_m_of_n` lexicographic order, so C(n,m) leaves.
- `Multi` with m == n: one `pk(musig(all))` leaf, or the internal key when it is the
  primary path.
- `Multi` with m == 1: one plain `pk(K/<a;a+1>/*)` leaf per key (a musig() of one
  participant is never emitted).
- `MultiMandatory`: one leaf per cosigner subset, `pk(musig(mandatory then subset))`.
- `MultiMandatoryNested`: one leaf per `(mandatory subset, cosigner subset)` pair.
- `Single` and `Custom`: unchanged. Locktimes wrap each leaf as without `musig`.

Participants keep the path's key order. The cursor walks `+2` per leaf and `+2` per
path boundary, so `Path::leaf_count` of a `Multi` is C(n,m). The NUMS chain code and
the `(xpub, index)` uniqueness check see a musig() key through its BIP-328 synthetic
xpub (`nums::chain_code_xkey`, `multipath::key_indices`).

### MuSig2 read back (`musig`)

`Policy::from_descriptor` reads back everything the musig compiler emits:

- A leaf `pk(X)`, alone or with its `older()` / `after()`, gives the key set of `X`:
  the musig() participants (`musig::musig_participants`) or the one plain key.
- A group holding a musig() key, or made of two or more one-plain-key leaves, is lifted
  by `parse::group_to_musig_path`: `Multi { U, m }` when the sets all have size m, are
  pairwise distinct and number C(n,m) (U in first appearance order, leaves in cursor
  order, which rebuilds the emitter's key order; 1-of-n needs two or more leaves), else
  `MultiMandatory` / `MultiMandatoryNested` by the same frequency rules as the script
  form (`mandatory_from_key_sets`, `nested_from_key_sets`, shared with
  `Path::try_from_mandatory_multi` / `try_from_mandatory_nested`). Both forms require
  pairwise distinct key sets (`sets_distinct`), and a nested family whose every set
  holds exactly `mandatory_threshold` mandatory keys, so the lifted path spends exactly
  like the leaves; the compiler's key sets always meet both rules.
- Zone check: the lifted shape's `Semantic::starting_index` must be the zone base of
  its first leaf, else `UnrecognizedLeafGroup`; a lone leaf falls back to
  `Semantic::Unknown`.
- A `musig(all)/<a;a+1>/*` internal key of two or more participants is an n-of-n
  `Multi` at `TapPosition::InternalKey`.
- Derive then aggregate (`musig(K/<0;1>/*, ..)`), as a leaf key or the internal key, is
  `PolicyError::MusigDerivation`.
- The script forms (`thresh`, `multi_a`) still read as without `musig`.

Every musig shape round trips through the BIP-390 text (`compile`, then
`musig_descriptor_to_string`, `parse_musig_descriptor`, `from_descriptor`), key roles
included (`musig_round_trip_*` tests).

Tests that assert a layout only the plain build produces are
`#[cfg(not(feature = "musig"))]`. `test_keys::test_key` gives deterministic
signer keys to the musig tests. `test_vectors/musig_examples.txt` holds example
descriptors for device checks, regenerated by the ignored `write_musig_examples` test
and guarded by `musig_examples_file_is_current`.

### Hashcover backups (`hashcover`)

Three `Semantic` variants wrap the semantic of the base path they back; the locktime
stays on the `Path` and is the base's. Musig leaves are those of a `Multi` with a
threshold above 1, `MultiMandatory` and `MultiMandatoryNested`; plain `pk(K)` leaves are
those of `Single` and a 1-of-n `Multi`. For a musig leaf over the key set S:

- `MultisigBackup(base)`: a `multi_a` leaf where every key of S signs, for when MuSig2
  nonce sessions fail or a device lacks musig. Musig bases only.
- `PqBackup(base)`: `and_v(v:multi_shrincs(n, Q_S), pk(musig(S)))` per musig leaf,
  `and_v(v:shrincs(Q), pk(K))` per plain leaf, for when secp256k1 is broken. Every base.
- `PqMultisigBackup(base)`: `and_v(v:multi_shrincs(n, Q_S), multi_a(n, S))` per musig
  leaf. Musig bases only.

`Custom` gets no backup. `Semantic::backups` lists the backups of a base, in that kind
order; `Semantic::validate` accepts a backup only if it is one of its base's
`backups()` and the base is valid. A backup's leaf count is its base's (0 for a
`MultisigBackup` / `PqMultisigBackup` of a base with no musig leaves), its keys and
`sig_count` are its base's. Each (backup kind, locktime kind) pair has its own zone
(see the index layout).

`Policy::new` takes the paths as given: the base paths and the backup paths the caller
chose, none derived. Which backups a base gets is a scheme of the caller's (the Reckless
multisigner scheme, every backup of every base, lives outside bwk). A `tr()` policy
carries no backup: `Policy::new_tr` refuses one (`PolicyError::BackupInTr`). For an
`mr()` policy, `Policy::sanitize` applies the `PolicyType` rules to the base paths only,
then `hashcover::check_backups`: every backup path must pass `Semantic::validate`
(`InvalidBackupBase`) and back a base path under its locktime, at most one of each kind
per base (`UnexpectedBackup`). A base may carry any subset of its backups, none
included. The zone rule covers the backup zones like any other: one backup zone holds
the backups of several base zones (e.g. `Relative + MultisigBackup` backs both `Multi`
and `MultiMandatory` recoveries). `Path::key_types` / `Policy::key_types` list a
backup's keys as its base's.

Every `tr()` test builds its policy with `Policy::new_tr` and runs in the `hashcover`
build too; the `hashcover_*` tests build theirs with `Policy::new`, their backups from
the test helper `with_backups`, and assert the `mr()` layout.

### Hashcover compile (`hashcover`)

`Policy::compile` of an `Output::Mr` policy emits `mr(TREE)` (BIP-360 P2MR): no internal
key, no NUMS key, no padding leaf. Its leaves are `Miniscript<WalletKey, P2mr>`
(`compile::path_into_mr_fragments`, read by `Path::mr_leaves`; `Path::leaves` holds the
`tr()` ones). A `Custom` path holds a `Tap` miniscript in both outputs: in `mr()` its
leaf is the same script as a P2MR miniscript (`hashcover::mr_leaf`).

`TapPosition` under `mr()`: nothing is promoted to `InternalKey`. A path the caller puts
at `InternalKey` (same rules as for `tr()`: no locktime, a `Single` or an n-of-n `Multi`)
is the first path of the tree, so its leaf is the shallowest (depth 1 when another path
follows it): `compile` rewrites its position to `TapTree`, which is where `from_descriptor`
reads it back, and `Policy::leaf_count` counts its leaves.

- Every path gets its zone and cursor as without `hashcover`, backup zones included.
  Leaf `j` of a backup path backs leaf `j` of its base (`compile::leaf_key_sets`, the
  key set of every base leaf in cursor order) and takes the group of its own cursor.
- Leaves of a base leaf over S on group `z`, same locktime wrapper as the base leaf
  (`and_v(v:X, older(n))`):
  - `MultisigBackup`: `multi_a(|S|, S/<z;z+1>/*)`.
  - `PqBackup`: `and_v(v:multi_shrincs(|S|, Q_S), BASE)` with BASE the base leaf over S
    on `z` (`compile::base_leaf`), `and_v(v:shrincs(Q_K), BASE)` for a one-key S.
  - `PqMultisigBackup`: `and_v(v:multi_shrincs(|S|, Q_S), MULTISIG)` with MULTISIG the
    `MultisigBackup` leaf.
- `Q_K` is `hashcover::shrincs_key`: the origin of K then `<0;1>/*`. It takes no zone,
  cursor or collision check, and one per signer serves all its PQ leaves of an
  address. A signer key without origin is `PolicyError::ShrincsKeyWithoutOrigin`.
- Tree (`tree_builder::build_mr`): the base paths are placed as `build` places them for
  tr(), the `InternalKey` path first. The backup leaves, in `order`, then take the Free
  slots tr() would pad with NUMS leaves, so no base leaf goes deeper than in tr(). Every
  slot takes one leaf, shallowest first; the rest fill, shallowest first, the slots at or
  above the smallest depth `D` where a slot at depth `d` holding `2^(D - d)` leaves holds
  them all (`backup_chunk_sizes`), each slot a balanced subtree: the backups end at most
  `D` deep, logarithmic in their count. When tr() leaves no Free slot, the last base
  group is placed as if a path followed it, the only base leaves that then go deeper.
  Free slots left are dropped by `TreeBuilder::into_tree`, a sibling taking its
  parent's place.
- `hashcover_backups_keep_the_tr_depth_of_the_base_leaves`: a 3-of-5 musig primary and
  two 2-of-3 recoveries keep their tr() depths (4, 5, 4); the 48 backup leaves fill the
  two padding slots (depths 5 and 4) and all end at depth 9.

Example, a 2-of-3 musig primary over A, B, C and a recovery D after `older(144)`, as
`depth: leaf` (`hashcover_compile_two_of_three_primary_and_single_recovery`):

```
2: pk(musig(A,B)/<512;513>/*)       and the A,C and B,C leaves at <514;515>, <516;517>
3: and_v(v:pk(D/<1024;1025>/*),older(144))
7: multi_a(2,A/<5120;5121>/*,B/<5120;5121>/*)                       and A,C, B,C
7: and_v(v:multi_shrincs(2,QA,QB),pk(musig(A,B)/<7168;7169>/*))     and A,C, B,C
7: and_v(v:multi_shrincs(2,QA,QB),multi_a(2,A/<9216;9217>/*,B/<9216;9217>/*))  and A,C
5: and_v(v:multi_shrincs(2,QB,QC),multi_a(2,B/<9220;9221>/*,C/<9220;9221>/*))
5: and_v(v:shrincs(QD),and_v(v:pk(D/<7680;7681>/*),older(144)))
```

The 2-of-3 and the recovery fill a 4-leaf tree, so the recovery is placed with room for
the backups and goes from depth 2 to 3; the 10 backup leaves form a balanced subtree in
the slot at depth 3.

### Hashcover read back (`hashcover`)

`Policy::from_descriptor` reads `mr()` (`paths_from_mr`, `Output::Mr`) and still `tr()`
(`Output::Tr`). The parse helpers are generic over the script context
(`LeafEntry<Ctx>`, `group_to_path`); an `mr()` path's satisfaction weight counts a
`1 + 32 * depth` control block (`parse::mr_satisfaction_wu`).

- A NUMS leaf in `mr()` is `PolicyError::MrNumsLeaf`.
- Leaf groups (`multipath::group_leaf_entries`) outside the backup zones
  (`path::is_backup_index`) lift as in `tr()`.
- A group in a backup zone is never classified by its script: `hashcover::read_paths`
  tries every backup kind of every base path of `pk(K)` leaves only, and keeps
  the first whose zone holds the group and whose `hashcover::backup_leaf` over each
  base leaf's key set, on that leaf's group, equals the group's leaf, in order. The
  key set is read from the base leaf (`musig()` participants or the plain key), so
  the pairing needs base keys and locktime to match and the SHRINCS keys to be the
  signers' origins. No match is `PolicyError::UnpairedBackup`.
- `hashcover::check_backups` then refuses a duplicate (`UnexpectedBackup`); a base may
  carry any subset of its backups.
- `infer_policy_type` looks at the base paths only (`hashcover::bases`).

`hashcover_round_trip_every_policy_type` round trips a policy of every `PolicyType`
through the BIP-390 text.

`test_vectors/hashcover_examples.txt` holds `mr()` example descriptors over the musig
example keys, with each key's SHRINCS key and no receive address (a SHRINCS public key
derives from the signer's secret only), regenerated by the ignored
`write_hashcover_examples` test, guarded by `hashcover_examples_file_is_current` and read
back by `hashcover_examples_read_back`.

### `PolicyType` variants

Inferred by `parse::infer_policy_type`; declared up-front for `Policy::new`:

- `Csv` - relative timelock recovery (legacy Liana shape).
- `Cltv` - absolute (height-based) timelock recovery, aligned to `CLTV_ALIGNMENT`.
- `CsvWithMandatoryKey` - `Csv` plus at least one `MultiMandatory` path.
- `CsvWithNestedMandatory` - `Csv` plus at least one `MultiMandatoryNested` path.
  Mixing `MultiMandatory` and `MultiMandatoryNested` in the same policy is `Unknown`
  (distinct typed homes).
- `PrimaryOnly` - a lone `Locktime::None` primary path (`Single` or `Multi`) and no
  recovery: a plain single key or shared wallet. Compiles like any primary: `Single`
  (or with `musig` an n-of-n `Multi`) becomes the internal key with no tap tree; any
  other `Multi` sits in the tap tree under the NUMS internal key (with `musig` its
  C(n,m) leaves). Several locktime-free paths stay `Invalid`.
- `Unknown` - descriptor / path set the typed classifier can't fold into the variants
  above. `PolicyType::Unknown` is constructable via `Policy::new` and skips
  policy-level invariants (primary count, recovery presence, mixing). It does NOT
  accept `Semantic::Unknown` paths - those are parser-only. Consumers who need an
  arbitrary tap-leaf script use
  `Semantic::Custom(Miniscript<WalletKey, Tap>)`, which the compiler emits
  verbatim - multipath indices on the consumer's keys are the consumer's
  responsibility. `Custom` paths require `Locktime::None`; encode any locktime gate
  inside the embedded miniscript.
- `Invalid` - parser-only verdict; not constructable via `Policy::new`. Returned by
  `infer_policy_type` for path sets that can never be a valid policy (no recovery
  beside anything but a lone primary path, mixed locktime flavors).

## Conventions when modifying this crate

- `Policy::sanitize` is non-mutating and is the canonical compile-readiness check.
  New invariants belong here, not duplicated inside `compile`. `compile` calls
  `sanitize` first and then trusts every invariant established by it.
- `auto_promote_internal_key_maybe` runs **before** `sanitize` inside `compile`, but
  `sanitize` itself stays non-mutating - don't introduce side-effecting validation.
- Round-trip is a hard guarantee for typed `Policy`s and for `Semantic::Custom`: any
  compiler change must keep `Policy::from_descriptor(policy.compile()?)` semantically
  equal to the input for those shapes. The test suite in `policy.rs` exercises this
  aggressively. The exception is `Semantic::Unknown` paths produced by the parser
  when classification fails - those are deliberately uncompilable
  (`PolicyError::UnknownNotConstructable` / `InconsistentPathsForType(Unknown)`).
  Consumers who need to reissue a descriptor that originally classified as `Unknown`
  must rebuild it themselves using `Semantic::Custom` with the raw miniscript.
- NUMS detection has two paths (marker check + legacy chain-code recompute) on
  purpose - keep both working so descriptors emitted by older code still parse.
- The crate intentionally has no dev-dependencies and no `tests/` integration suite;
  tests live next to the code they cover.
