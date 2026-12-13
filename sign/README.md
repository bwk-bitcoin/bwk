# bwk-sign

**Experimental. Do not use in production or with real coins. API will break.**

PSBT signing infrastructure with support for hot signers, hardware wallets and
out-of-tree remote signers.

Provides a unified interface for managing signers and signing PSBTs. Signers
communicate via async notifications, making it easy to integrate hardware
wallets that require user interaction.

**Scope:** Signer trait, HotSigner (in-memory BIP32), the `SigningManager`
trait and the back ends implementing it, PSBT signing for segwit/taproot. Does
NOT handle key derivation paths (use bwk-keys) or descriptor parsing (use
bwk-descriptor).

## Usage

```rust
use bwk_sign::{manager::SigningManager, protocol::Response, signing_manager::HotManager};
use crossbeam::channel;
use miniscript::bitcoin::Network;

// A manager for hot signers, plus the channel its answers arrive on
let mut manager = HotManager::new();
let (sender, responses) = channel::unbounded();
manager.subscribe(sender);

// Create a hot signer from a mnemonic; the manager mints its SignerId
let mnemonic = "abandon abandon abandon ...";
let signer =
    manager.new_bip32_signer_from_mnemonic(Network::Regtest, mnemonic.to_string());

// Queue a signature; the returned id correlates the answer
let request = manager.sign(&signer, descriptor, psbt_bytes)?;

for response in responses {
    match response {
        Response::Signed { signer, psbt, .. } => println!("{signer} signed"),
        Response::Error { message, .. } => println!("failed: {message}"),
        _ => {}
    }
}
```

## Architecture

```
consumer
   │  SigningManager trait: every call queues work and returns a RequestId
   ▼
HotManager ──► bip32_signers: BTreeMap<SignerId, HotSigner>
HwiManager ──► devices discovered through HwiService
RemoteManager ──► a Request/Response channel pair to an out-of-tree signer
   │
   └──► subscriber: channel::Sender<Response>
            │
            ▼
       Response (Signers, Xpub, Signed, Error, ...)
```

## Signer Trait

All signers implement `Signer` trait with async notification pattern:
- `init()`: Register notification channel, emit `SignerNotif::Info`
- `get_xpub()`: Request xpub at derivation path, emit `SignerNotif::Xpub`
- `sign_with_descriptor()`: Sign PSBT, emit `SignerNotif::Signed`
- `register_descriptor()` / `is_descriptor_registered()`: For hardware wallets

## SigningManager Trait

`manager::SigningManager` is the object-safe, store-free abstraction every
signing back end implements. Every operation queues work and returns a
`RequestId` at once: none of them blocks and none of them carries a result.
The result arrives later as a `Response` on the channel handed to
`subscribe`, and the `RequestId` ties it back to the call that triggered it.
A back end may also push what nobody asked for, such as a device being
unplugged.

Operations take a `SignerId`, not a fingerprint: a fingerprint identifies a
seed, and two signers (a hot one and a device) can hold the same seed. Each
manager mints its own ids. `signers()` lists what the manager knows from a
local cache and never does IO, and `set_polling` turns device discovery on and
off for the back ends that have any.

## Protocol

`Request` and `Response` are the whole vocabulary between a manager and its
back end, and `RequestId` correlates the two. Every `Request` carries its own
id, because a remote back end has to echo it, so it travels on the wire rather
than living in a caller-side map.

`Response::SignersChanged` and `Response::Error` are the two unsolicited
variants: device discovery can change the signer list with nothing having
asked, and a back end can fail without any request having caused it.

A remote back end is therefore a channel pair carrying exactly these two
enums, so an out-of-tree signer never has to implement a Rust trait.

## send! Macro

Helper macro for sending notifications with fingerprint:
```rust
send!(self, Signed(psbt));
// expands to: sender.send(SignerNotif::Signed(self.fingerprint(), psbt))
```

## HotSigner

In-memory BIP32 signer from mnemonic. Supports:
- P2WPKH (segwit)
- P2TR key-path (tapkey)
- P2TR script-path (taptree)
- MuSig2 (BIP-327) key path and script path, behind the `musig` feature
- P2MR leaves (secp256k1, MuSig2 and SHRINCS keys), behind the `hashcover`
  feature

## MuSig2

Under the `musig` feature a `HotSigner` is a MuSig2 participant for the BIP-390
`musig()` keys of its registered descriptors, and behaves like an external
device: one round per `inner_sign` / `sign_with_descriptor` call.

The slots (input, participant, aggregate, leaf) come from the registered
descriptor, never from the PSBT 0x1a. A script path slot exists only for a leaf
present in the input's `tap_scripts`, and the key path slot only when the input
carries the 0x1a of the internal aggregate. The signer tells the rounds apart
from its own 0x1b:

```
+------------------------------+-----------------------------------------------+
| own 0x1b in the PSBT         | action                                        |
+------------------------------+-----------------------------------------------+
| on none of its slots         | round 1: add the 0x1b only, no signature      |
| on all of its slots          | round 2: add the 0x1c, then ordinary sigs     |
| on some of its slots only    | Error::MusigSession                           |
| no musig slot                | ordinary signing                              |
+------------------------------+-----------------------------------------------+
```

Round 1 draws 32 fresh bytes from the OS per slot and binds the nonce to the
slot's sighash. The secret nonces stay in memory, in a session whose id is the
sha256 of the unsigned transaction, every spent output, the policy text and the
signer fingerprint, so a change to any of them between the rounds is refused.
The store keeps one session per (policy, signer fingerprint): a new round 1 for
the same wallet replaces the older session, so only the PSBT that ran round 1
last can finish round 2.
Round 2 first runs the ordinary signing on a copy, so its failure keeps the
session. It then takes the session out of the store before any check, so a
later failure erases it and a nonce never signs twice; it checks the sighash
and its own 0x1b against the session and needs every cosigner's 0x1b
(`MusigNonces` otherwise). Losing the session only costs a restart from round 1.

The ordinary pass never signs with a participant key: it skips every origin of
the signer whose path is exactly a participant path of one of its `musig()`
cosigner keys in any registered descriptor or the one being signed (the
cosigner's own path for `musig(A,B)/<0;1>/*`, the cosigner at a derivation index
for `musig(A/<0;1>/*,B/<0;1>/*)`), whatever the PSBT claims, so signing another
account cannot use a participant key, and a script path origin whose path does
not derive its key. A key derived under a cosigner, like the recovery key
`A/<1024;1025>/*` next to `musig(A,B)/<512;513>/*`, still signs.

`register_descriptor` refuses with `Error::MusigParticipantReuse` a descriptor
that uses one of the signer's participant keys as a plain key, like
`tr(A/<0;1>/*)` next to `musig(A/<0;1>/*,B/<0;1>/*)`, or that makes a
participant of a key already used as a plain key, whatever the registration
order.

`MusigSessionStore` is a cloneable handle: clones share the sessions. A
consumer that rebuilds its `HotSigner` per call passes one process-wide store
with `set_musig_sessions` so round 2 finds the session of round 1.

The finalizer role lives in `bwk_sign::musig`: `musig_status` reports the round
and each cosigner's progress, and `aggregate_partial_sigs` verifies every 0x1c
and aggregates each complete slot into `tap_key_sig` or `tap_script_sigs`,
ready for the miniscript finalizer.

### Nonce cache sessions

`nonce_cache::SessionSecret` is the secret of one session of the nonce cache BIP
(`bip-nonce-cache/BIP-DRAFT.md`): 32 bytes from the OS (`SessionSecret::random`),
never derived from the seed, never exported. `session_ref` is its 4-byte
reference, and `nonce(i, j, secret_key, public_key)` is BIP-327 NonceGen with
`tagged_hash("BIPXXXX_NONCE_SEED", secret | ser32(i) | ser32(j))` as rand' and
the aggregate key, the message and extra_in omitted. Nothing else enters the
nonce: no policy, aggregate, cosigner set or transaction.

`HotSigner::sign_nonce_cache(&mut psbt, &descriptor, &secret)` signs in one
round: each own MuSig2 slot must already carry, as its 0x1b, the nonce the
secret derives for its input `i` and key expression index `j`, or it refuses
with `Error::MusigSession`. The ordinary keys sign too, and the PSBT is only
changed on success. The caller deletes the session durably before it releases
the signed PSBT.

A PSBT without `PSBT_GLOBAL_NONCE_CACHE_SESSION` runs two rounds on a session
secret (the "Two rounds" subsection of the BIP). `HotSigner::two_round_step`
tells what it asks of the signer, the highest step of its slots: `PubNonces`
when one lacks its own 0x1b, else `PartialSigs` when one carries the 0x1b of
every participant, else `Nothing`, or `NotOwned` without any slot. An answer
carrying a public nonce thus carries no signature. `nonce_cache_round_one` sets,
as the 0x1b of every own slot without one, the nonce the secret derives, and
signs nothing. `nonce_cache_round_two` is `sign_nonce_cache` on the slots
carrying every participant's 0x1b only, with the ordinary keys; the other slots
get nothing. Each has a `_v2` form for a PSBTv2.

`musig::SlotInfo::key_expression_index` is that `j`: the position of the slot's
key expression among the key expressions holding a key of the participant's
signer (by fingerprint), the internal key first, then the keys of each leaf in
DFS order. Key expressions holding none of its keys are not counted; a `musig()`
counts once. Spend path selection never renumbers them. `musig::slot_infos`
resolves the slots a PSBT selects, `musig::expression_slots` every musig()
occurrence of a definite descriptor.

## QR MuSig on nonce cache sessions

With `musig`, `qr_musig::QrMusigPeer` and `qr_musig_host::QrMusigHost` sign MuSig2
in one round over the QR protocol, with the nonce cache sessions of
`bip-nonce-cache/BIP-DRAFT.md`: nonces are issued with Nonce Preparation before
any transaction exists, and signing is an ordinary Signing exchange whose PSBT
names the session in `PSBT_GLOBAL_NONCE_CACHE_SESSION`. A Signing PSBT without
that field runs the two rounds of BIP-327 on a session the peer keys itself.
Only aggregate then derive, as in `musig(A,B)/<0;1>/*`, is in scope: the
participant key is then the same at every input.

### Peer

`QrMusigPeer::from_store(signer, store, registry)` owns a `HotSigner` and two
caller-selected stores: a `Store<Key = [u8; 4], Value = QrMusigPeerRecord>`
holding the sessions by `session_id`, and a
`Store<Key = String, Value = WalletDescriptor>` holding the registered
descriptors by alias. A session is a random secret (see Nonce cache sessions
above) and its creation order; the secret lives only in its store. The peer must
own both stores exclusively, and their successful `flush` must be durable.
`qr_musig::{encode_record, decode_record}` are value codecs for a caller-owned
`RamStore` of sessions: the creation order (8 bytes, little endian) then the
secret (32 bytes). `qr_musig::{encode_registered, decode_registered}` are the
registry's: the BIP-390 text with its checksum.

`capabilities()` is what the peer answers for: BIP-380 descriptors, BIP-388
wallet policies, taproot miniscript, MuSig2 and the nonce cache, plus P2MR under
`hashcover`, and SHRINCS when its signer also has the BIP-39 seed SHRINCS keys
derive from (one built from an xpriv has none). A descriptor needing a bit it
lacks, an `mr()` without P2MR or one with SHRINCS keys without SHRINCS, is refused
with `ERROR` `0x0E` (unsupported operation).

`register(RegisterDescriptor)` stores a BIP-380 or BIP-388 body under its alias
and answers `REGISTERED` and `STORED` true, with no proof of registration. The
same descriptor again succeeds without change; another one under a registered
alias is refused with `ERROR` `0x0E` and the stored one is kept. Two bodies are
the same when they resolve to equal wallet descriptors, so the BIP-380 and
BIP-388 forms of one descriptor match. Without a body, the request only asks the
status: `REGISTERED` and `STORED` are true for a registered alias and false
otherwise. The registry has no size limit.

`verify_address(VerifyAddress)` resolves the descriptor as `sign` does (below)
and answers the `bitcoin:` URI of its address at `DERIV`, a multipath position
then an index (an index alone for a single-path descriptor), or `ERROR` `0x08`
when it differs from the expected address. The position is not a step value: `0`
takes the first path of every multipath key expression and `1` the second, so
`1/7` is change index 7 of a `<0;1>` descriptor, and takes the paths `1/7` and
`3/7` of one with `<0;1>` and `<2;3>` keys; any other position is refused as
malformed. Under `hashcover`, an `mr()` address derives with the request's
`SHRINCS_KEYS`, whose paths end with each SHRINCS key's own step and the index,
and an entry of the signer's fingerprint whose key is not the one it derives at
that origin is refused with `ERROR` `0x08` too.

`prepare(PrepareNonces)` answers from the session holding `session_id`, and
creates it when there is none and the request carries no reference. A reference
that does not match the session, or names a session the peer does not hold, is
refused and creates nothing. Storing more than `MAX_SESSIONS` (16) sessions
evicts the oldest. The nonces are those of the key at the request path for every
key expression index of the range and every input below `max_inputs`, ordered by
key expression index then input. The store is flushed before the answer leaves.

`sign(Sign)` takes a PSBT v0 or v2 and answers in the same version. It refuses a
PSBT naming a session it does not hold with that reference. A descriptor entry
carries a BIP-380 body or a BIP-388 wallet policy (`/**` expands to `/<0;1>/*`,
`@i` to the i-th key, and every key must be used), or only an alias. With a
registered alias, a body must be the registered descriptor (`ERROR` `0x0E`
otherwise) and an alias alone uses it; with an unknown alias, the body is used
without registering it, and an alias alone is refused with `ERROR` `0x04`. A
proof of registration is ignored. The signer signs each through
`HotSigner::sign_nonce_cache` (`sign_nonce_cache_v2` for a PSBTv2), which
refuses a slot whose 0x1b is not the nonce it derives. The session is then
removed and the store flushed before the signed PSBT leaves: a failed flush
releases nothing. A request whose `want_kind` asks for signatures only gets,
instead of the PSBT, the entries for what the peer added to it: ECDSA, taproot key
path and script path signatures, MuSig2 public nonces and partial signatures, and
under `hashcover` SHRINCS signatures (`SIG_KIND` `0x08`).

Without the field, the session is the one held under a `session_id` the peer
derives from the descriptors it signs for: the first 4 bytes of a tagged hash
(`bwk/qr-musig/two-round-session`) over their BIP-390 texts without checksum,
sorted and each prefixed by its length (8 bytes, little endian). It never leaves
the peer, and lives in the same store as issued sessions: an issuance under the
same `session_id` only replaces or consumes it, and every session still signs a
single PSBT. The highest `HotSigner::two_round_step` across the descriptors
selects the answer:

- `PubNonces`, round 1: a new session replaces the one held under `session_id`
  (or is stored as any new session), the store is flushed, then the PSBT leaves
  with the peer's 0x1b on every own slot without one, and no signature of any
  kind.
- `PartialSigs`, round 2: refused with `ERROR` `0x0D` without a session under
  `session_id`, otherwise `HotSigner::nonce_cache_round_two` signs and the
  session is removed and flushed before the PSBT leaves, as in one round.
- `Nothing`: the PSBT comes back unchanged and the session is kept.
- `NotOwned`: refused with nothing to sign. Under `hashcover`, the `mr()`
  descriptors are first signed through the hot signer's P2MR path (see P2MR
  signing below): its secp256k1 and SHRINCS keys in the requested leaves, and the
  answer is refused only when none signs.

`handle(QrRequest)` preserves the inner request ID and answers a refused session
with the session `ERROR` `0x0D`, an input it does not own with nothing to sign,
a malformed request with malformed request and a persistence failure with
internal error. `handle_remote(protocol::Request::Raw)` decodes the QR payload
and returns `Response::Raw` with the same outer request ID and signer. Other
operations are refused, never passed through to ordinary hot signing.

### Host

`QrMusigHost::from_store(store)` keeps, in a
`Store<Key = [u8; 4], Value = QrMusigHostRecord>`, the public nonces each signer
issued per session, by key path, key expression index and input index.
`qr_musig_host::{encode_host_record, decode_host_record}` are value codecs for a
caller-owned `RamStore`.

- `issue_request` draws a random `session_id` and asks for an `Issuance`: a key
  path, the input coverage and a range of key expression indexes.
- `extend_request` asks for more of a session it holds, with the session
  reference once known, so the signer refuses rather than answer from another
  secret after an eviction.
- `sign_request` sets, for every slot of the signer in the PSBT, the issued nonce
  at the slot's participant path, `SlotInfo::key_expression_index` and input
  index as its 0x1b, names the session and builds the Signing request with the
  caller's `want_kind`, a preference only: either reply kind is accepted.
- `two_round_request` builds a Signing request for a PSBT that names no session.
  The caller sends it once for the signer's public nonces, then again with the
  same PSBT once every participant's 0x1b is in, for its partial signatures.

`sign_request` and `two_round_request` also refuse an `mr()` descriptor for a
signer not advertising P2MR, and one with SHRINCS keys for a signer not
advertising SHRINCS. `two_round_request` asks MuSig2 (capability bit 7) of every
descriptor but an `mr()` one without `musig()` keys: P2MR does not imply MuSig2,
so a signer advertising P2MR and SHRINCS alone is asked for the `multi_a` and
SHRINCS leaves of such a descriptor.

Each returns the wire bytes. `submit_pending` sends them through
`SigningManager::raw`, or `bind_outer_request` binds an outer ID when the caller
sends them itself, and `accept_response` checks both request IDs and the signer.
A signatures-only reply is merged into the PSBT it sent: ordinary signatures,
MuSig2 public nonces as 0x1b and partial signatures as 0x1c, and under `hashcover`
SHRINCS signatures as 0x26 (skipped without it). A public nonce or SHRINCS
signature entry must not change the field already there, a silent payment entry
is refused and an entry of an unknown kind is skipped. Before it stores anything, the host checks
that the reply keeps every 0x1b it sent and verifies each MuSig2 partial
signature with BIP-327 PartialSigVerify against those nonces, and rejects the
whole reply on any failure. A signed reply, or a refusal for the session, drops
the session; other refusals keep it.

A reply to a two-round request adding 0x1b is round 1: each added 0x1b must be a
valid nonce of a slot of the descriptors, and the reply must carry no signature
of any kind, or it is rejected; `accept_response` then returns
`QrMusigHostResponse::PubNonces`. A reply adding none is round 2, checked as a
one-round reply, and returns `QrMusigHostResponse::Signed`. No record is kept for
two-round requests.

## SHRINCS key table

Behind the `hashcover` feature (which implies `musig`). A SHRINCS key has no
public derivation, so the coordinator keeps the keys its signers issued in a
`ShrincsKeyTable`, stored apart from the descriptor, and an `mr()` address is
revealed only once every signer issued its key for that index.

`ShrincsKeyTable::from_store(derivator, store)` takes the descriptor of a
`ShrincsSpkDerivator` and a
`Store<Key = Fingerprint, Value = ShrincsKeyRecord>`: per signer fingerprint,
its keys by full path (`.../R/step/i`). `shrincs_table::{encode_record,
decode_record}` are value codecs for a caller-owned `RamStore`, under the
`bwk_persist::SHRINCS_KEYS_STORE_KEY` store name. `from_store` reads every
record into memory and returns a read error; `accept` and `prune` write through
to the store and update memory once the store is flushed. The table is
miniscript's `ShrincsKeyResolver`, served from memory, so it plugs into
`ShrincsSpkDerivator::receive_at`/`change_at` and `derive_at_with`.

The table methods name an address by its multipath `position` (`0` receive, `1`
change, as the scanner and the Account do) and its child index. Each SHRINCS key
expression derives at its own step there: the key of `[F/R]<2;3>/*` for the change
address at index `7` is at `R/3/7`. A `ShrincsIssuance` is a request for a
derivation path, so its `leg` is that step, the BIP-377 `LEG`, not a position.

- `issuances(fingerprint, position, start, end)` builds the `ShrincsIssuance` to
  send a signer, its path the origin of the signer's SHRINCS key in the descriptor.
- `accept(issuance, keys)` merges the answer and flushes. Entry `j` is the key of
  child `start + j`, and a prefix of the range is merged, the rest left to
  request again. It refuses an issuance of no SHRINCS key of the descriptor, no
  key or more keys than it asks, and a key that changes one already held, merging
  nothing.
- `missing(position, index)` lists the origins an address still needs,
  `ready(position, index)` tells whether it can be revealed, and
  `address_keys(position, index)` gives the keys it needs once all issued.
- `refill(position, next_index, low_water, target)` returns the ranges to request so
  every signer keeps keys for `target` indices from the first unrevealed one,
  once fewer than `low_water` are left.
- `prune(position, index)` drops the keys of an address once its spend is confirmed;
  the caller keeps its script pubkey.

`issue_keys(bip39_seed, backend, issuance)` is the signer side: each key is
generated by a `ShrincsBackend` from its keygen seed, derived from the BIP-39
seed by bwk-keys, and an issuance for another signer is refused.

### Over QR

The SHRINCS messages of BIP-377 (`bip-shrincs-signing.md`) need the P2MR and
SHRINCS capability bits.

`QrMusigPeer::issue_shrincs_keys(IssueShrincsKeys)` answers SHRINCS Key Issuance
through `HotSigner::issue_shrincs_keys` with the bdk_shrincs backend, the backend
its P2MR signing uses. A request naming a descriptor must ask for one of its
SHRINCS key expressions, its `LEG` one of the expression's multipath steps, or it
is refused as malformed; a peer without the SHRINCS bit refuses it with `ERROR`
`0x0E`, as does a build without `hashcover`.

On the coordinator, `qr_shrincs::issue_request(capabilities, issuance,
descriptor)` builds the request of a `ShrincsIssuance` from `issuances` or
`refill`, and `qr_shrincs::accept_issued(table, issuance, answer)` merges the
answer with `ShrincsKeyTable::accept`. The caller pairs the answer with its
request by `REQUEST_ID`. A signer may answer a prefix of the range, and the next
`refill` asks for the rest. A signer's `ERROR`, such as `0x0E` for a
`DERIVATION_PATH` it will not derive, is `qr_shrincs::Error::Refused`.
`qr_shrincs::shrincs_key_entries(capabilities, table, position, index)` is the
`SHRINCS_KEYS` of an Address Verification of that address, sent in a request of
`VERSION` `0x02`.

## P2MR signing

Behind the `hashcover` feature. For an `mr()` descriptor, the hot signer signs the
P2MR inputs whose spent script is the descriptor's at the index of their key
origins, its SHRINCS keys read from the input's 0x25. It signs only the leaves of
the input's 0x24, each checked to lead to the spent witness program, and refuses
the PSBT (`Error::P2mrLeaf`) when one does not.

- secp256k1 keys outside any musig(): a BIP-340 signature over the P2MR
  message (key_version 0x00) in 0x14, keyed by key and leaf hash.
- musig() keys: the MuSig2 rounds of `tr()` leaves, the slots limited to the 0x24
  leaves; `musig::aggregate_partial_sigs` writes the aggregate's 0x14.
- SHRINCS keys of its fingerprint in 0x25: the key is derived again from the
  BIP-39 seed at the 0x25 path and must equal the PSBT key
  (`Error::ShrincsKeyMismatch` otherwise); the signature over the P2MR message
  (key_version 0x03), checked by the backend, goes in 0x26. A (key, leaf) already
  signed is not signed again. The signer keeps the BIP-39 seed of its mnemonic and
  passphrase; one built from an xpriv cannot sign them (`Error::ShrincsSeed`).

The hot signer's SHRINCS signatures are stateless (5777 bytes): a signer restored
from its mnemonic cannot know the counters already used, and a counter used twice
reveals the key.

`HotSigner::finalize` and `finalize_v2` finalize the P2MR inputs first, through
`p2mr::finalize_p2mr_input`: every 0x14 and 0x26 signature of a 0x24 leaf is
verified, then the witness is the smallest satisfaction among those leaves (the
musig leaf when signed), its script and its control block, and the input keeps
only its spent output and final witness. MuSig2 partial signatures must be
aggregated before.

## HotManager

The hot back end: a set of `HotSigner`s behind the `SigningManager` trait. Hot
signing is CPU-bound and needs no IO, so every trait method does its work
inline before returning, with no in-flight request table and no worker thread.
The `RequestId` and `Response` contract is honored all the same, so a caller
written against a hardware or remote back end works unmodified against this
one.

`sign` takes raw bytes and answers in the version it was given: a PSBTv2 is
signed as one, anything else is read as a PSBTv0.

Nothing here is persisted: a hot signer is re-seeded from the mnemonic its
consumer already holds, so the manager keeps no store of its own.

## HwiManager

The hardware back end, behind the `hwi` feature. Devices come from
`bwk_hwi::service::HwiService`, and every one it finds is listed, including
the locked and the unsupported ones, so a user learns there is something to
unlock or fix. A device can move between those states at any time, so each
request is dispatched onto a freshly read view of it, and the set of
descriptors registered per signer is tracked by the manager rather than by
that short-lived view.

## RemoteManager

A back end that is nothing but a channel pair: every trait call becomes a
`Request` on an outbound channel, and every `Response` arriving on the inbound
channel is forwarded to the subscriber. This is the plugin boundary for an
out-of-tree signer that cannot implement a Rust trait, such as one reached
across an FFI boundary.

`RemoteManager::pair()` returns the manager plus the two channel ends its far
end answers on. The far end reads every `Request` and answers with a
`Response` carrying the same `RequestId`, pushes `Response::SignersChanged`
whenever its signer list changes, and uses `Response::unsolicited_error` for
anything nobody asked for.
