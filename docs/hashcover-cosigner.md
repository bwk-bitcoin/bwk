# Hashcover cosigner scheme

Status: R&D design, nothing implemented.

A wallet policy for P2MR outputs ([BIP-360] 0.13.0) where a third party, the cosigner
service, holds a SHRINCS key that protects every spending path against a secp256k1 break,
without being able to steal or block the user's funds. Only the Bitcoin layer is covered:
how the service and the wallet talk is out of scope and assumed sound.

The scheme is a profile over bwk-bup: bwk-bup provides the building blocks, the scheme
constrains how they are combined. It lives outside bwk.

## Background

### P2MR

- Output: `OP_2 <32-byte merkle root>`, bech32m `bc1z...`. No key path.
- Leaves are tapscripts (leaf version `0xc0`), hashed as in [BIP-341]
  (`TapLeaf`/`TapBranch`).
- Spend witness: `<stack items...> <leaf script> <control block>`.
- Control block: `1 + 32·m` bytes, `m` the leaf's depth. Its first byte is the leaf version
  with the lowest bit set: `0xc1`. The rest are the sibling hashes from the leaf up.

### SHRINCS in tapscript

Opcodes, redefined from `OP_SUCCESS210..212`:

| Opcode | Byte | Like |
|---|---|---|
| `OP_CHECKSHRINCS` | `0xd2` | `OP_CHECKSIG` |
| `OP_CHECKSHRINCSVERIFY` | `0xd3` | `OP_CHECKSIGVERIFY` |
| `OP_CHECKSHRINCSADD` | `0xd4` | `OP_CHECKSIGADD` |

- Public key: 48 bytes. Keys of other non-zero sizes are unknown key types.
- Signature: its first byte, the indicator, fixes its length. One more byte is a sighash
  type (`SIGHASH_DEFAULT` must be omitted). An empty signature fails without error.
- Message: the [BIP-342] signature message with key version `0x03`.
- In a script containing `OP_CHECKSHRINCS*`, stack elements and pushes may be up to 6000
  bytes instead of 520.

### Signature sizes

A SHRINCS key has a stateful tree of one-time (WOTS+C) leaves and a stateless fallback.
The signer's counter picks the next unused leaf. A stateful signature carries its leaf's
depth `d` and index, and its size depends only on `d`:

```text
size(d) = 1 + 16 + ceil(min(d, 64) / 8) + 514 + 16·d        (stateful)
size    = 5777                                              (stateless)
```

| Depth | 1 | 2 | 3 | 4 | 8 | 9 | 16 | 64 | 255 |
|---|---|---|---|---|---|---|---|---|---|
| Bytes | 548 | 564 | 580 | 596 | 660 | 677 | 789 | 1563 | 4619 |

The tree's shape is the signer's choice and invisible to the verifier, which hashes the
authentication path from the given position to the root. An unbalanced tree (counter `c`
at depth `c + 1`) makes early signatures smallest; a balanced tree of height `h` gives
`2^h` signatures of `size(h)` each.

The verifier keeps no state. Signing two messages with one leaf leaks the one-time key and
lets others forge signatures at that leaf; the two signatures are a public proof of the
reuse.

Whatever the shape, the depths of a tree's leaves satisfy `Σ 2^-d ≤ 1` (Kraft). So a set
of leaves whose depths sum to exactly 1 leaves no free position: any further signature
reuses one of them.

## Threat model

- secp256k1 may be broken. A spend through a secp256k1-only leaf can then be forged, so
  every path also gets SHRINCS-protected leaves. They only protect once a soft fork stops
  secp256k1-only spends; until then the user is expected to sweep.
- The service may be malicious. It must not be able to spend without the user, nor
  replace the user's sweep with its own transaction.
- The user always keeps a stateless SHRINCS key of their own, so the service can never
  block the funds.

What keeps the service out:

1. It is blind. It issues SHRINCS keys and signs 32-byte sighash digests. It never sees a
   PSBT, a leaf script, a descriptor or a user key, so it cannot find its leaves nor build
   a spend path.
2. Its leaves cap its signature size at depth 3 (580 bytes): whatever tree it built, its
   key has at most 8 leaves under the cap.
3. It spends all 8 of them on the user's own sweep (the fee ladder), and the wallet checks
   they fill depth 3. Any other signature reuses a leaf: it leaks the key and proves the
   fraud.

## Leaves

For every spending path of the policy, with signer set `S` (`n` keys) and the path's
locktime `L`, the scheme emits six kinds of leaves. `P` is the MuSig2 aggregate of `S`
([BIP-390]), `Qs` a service SHRINCS key, `Qu` a user SHRINCS key.

| Leaf | Miniscript | Role | Count |
|---|---|---|---|
| a | `pk(musig(S))` | primary | 1 |
| b | `multi_a(n,S)` | MuSig2 fails | 1 |
| c | `and_v(v:shrincs_max(Qs,3),pk(musig(S)))` | secp256k1 broken, service | 1 per service |
| d | `and_v(v:shrincs_max(Qs,3),multi_a(n,S))` | both, service | 1 per service |
| e | `and_v(v:shrincs(Qu),pk(musig(S)))` | secp256k1 broken, user | 1 per chosen signer |
| f | `and_v(v:shrincs(Qu),multi_a(n,S))` | both, user | 1 per chosen signer |

Rules:

- A single-key path has `a = pk(K)`, `c` and `e` over it, and no `b`, `d` or `f`.
- Each leaf holds at most one SHRINCS key.
- `c` and `d` of one service share its key `Qs` for that path, so its 8 leaves cover
  both. `Qs` is a balanced tree of height 3.
- `e` and `f` of one signer share its key `Qu` for that path. The user picks, per path,
  which signers of `S` get `e`/`f`; each is a member of `S`, never an outside key.
- A locked path wraps every leaf: `and_v(v:<leaf>,older(L))` or `after(L)`, as bwk-bup
  does for its base leaves.
- No leaf hash may be computable from service keys alone: every service leaf also holds
  user keys (`P`, or the keys of `S`).
- Depth: `a` shallowest, then `b`, then `c`/`d`, then `e`/`f`.
- No extra service leaves. A reused address spends through `e`/`f`: its service key has
  already used its leaves.

### `shrincs_max`

A new miniscript fragment:

```text
shrincs_max(Q,h)  :=  OP_SIZE <size(h)+1> OP_LESSTHANOREQUAL OP_VERIFY <Q> OP_CHECKSHRINCS
```

- `h` is the deepest leaf allowed. The bound adds 1 for the optional sighash byte, and
  rejects stateless signatures.
- Type `B`, properties `o n d u e s m` (as `shrincs`): `OP_SIZE` does not consume the
  signature, and the empty signature passes the bound and dissatisfies.
- `v:` turns the trailing `OP_CHECKSHRINCS` into `OP_CHECKSHRINCSVERIFY`.
- Satisfaction: one element of at most `size(h) + 1` bytes.

### Scripts

`a`, 2-of-2 between A and B:

```text
<P> OP_CHECKSIG
witness: <sig_P> <script> <control block>
```

`b`:

```text
<A> OP_CHECKSIG <B> OP_CHECKSIGADD 2 OP_NUMEQUAL
witness: <sig_B> <sig_A> <script> <control block>
```

`c` (`size(3) + 1 = 581 = 0x0245`):

```text
OP_SIZE OP_PUSHBYTES_2 4502 OP_LESSTHANOREQUAL OP_VERIFY
OP_PUSHBYTES_48 <Qs> OP_CHECKSHRINCSVERIFY
OP_PUSHBYTES_32 <P> OP_CHECKSIG
witness: <sig_P> <shrincs_sig_Qs> <script> <control block>
```

`d`:

```text
OP_SIZE OP_PUSHBYTES_2 4502 OP_LESSTHANOREQUAL OP_VERIFY
OP_PUSHBYTES_48 <Qs> OP_CHECKSHRINCSVERIFY
<A> OP_CHECKSIG <B> OP_CHECKSIGADD 2 OP_NUMEQUAL
witness: <sig_B> <sig_A> <shrincs_sig_Qs> <script> <control block>
```

`e`:

```text
OP_PUSHBYTES_48 <QA> OP_CHECKSHRINCSVERIFY
OP_PUSHBYTES_32 <P> OP_CHECKSIG
witness: <sig_P> <shrincs_sig_QA> <script> <control block>
```

`f`: as `d` without the size bound, with `QA`.

Witness items are listed bottom first: the SHRINCS signature is on top, checked first.

### Example descriptor

2-of-2 between A and B, one service, A chosen for `e`/`f`:

```text
mr({
  pk(musig(A,B)),
  {
    multi_a(2,A,B),
    {
      {
        and_v(v:shrincs_max(Qs,3),pk(musig(A,B))),
        and_v(v:shrincs_max(Qs,3),multi_a(2,A,B))
      },
      {
        and_v(v:shrincs(QA),pk(musig(A,B))),
        and_v(v:shrincs(QA),multi_a(2,A,B))
      }
    }
  }
})
```

Key expressions are shortened. In a descriptor `A` and `B` are
`[fp/87'/c'/a'/R]xpub/<z;z+1>/*`, `Qs` and `QA` are `shrincs([fp/87'/c'/a'/R]<0;1>/*)`,
resolved through the wallet's key table.

## Spending

| Leaf | When | SHRINCS signature |
|---|---|---|
| a | everyday | none |
| b | a signer cannot do MuSig2 | none |
| c | secp256k1 broken, sweep with the service | 580 |
| d | as `c`, a signer cannot do MuSig2 | as `c` |
| e, f | secp256k1 broken, without the service, or a reused address | 5777, stateless |

### Fee ladder

A sweep through `c` or `d`:

1. The wallet picks the leaf (`c`, or `d` when a signer cannot do MuSig2) before asking the
   service, and never switches leaf once the service has signed: the sighash commits to
   the leaf.
2. It builds 8 versions of the sweep, rung `0` to `7`, same inputs, destination and
   weight, rising fees. Every rung budgets a 580-byte SHRINCS signature.
3. It collects the secp256k1 signatures of every rung first (MuSig2 for `c`, `multi_a` for
   `d`). A failed MuSig2 session is redone with fresh nonces; the service's leaves are
   the scarce resource.
4. It sends the service the 8 sighash digests. The service signs each with one leaf of
   `Qs`.
5. The wallet checks the positions: the 8 signatures sit at depth 3 with 8 distinct
   indexes, so their depths sum to exactly 1. Any other set is refused: a free position
   under the cap would be fresh capacity for a competing transaction.
6. It broadcasts rung `0`, and the next rung to bump the fee. Above the top rung, CPFP from
   the sweep's output.

After that, every leaf the cap allows has signed one of the user's transactions, whatever
tree the service really built. A competing service signature reuses one of them.

## Signing flow for other SHRINCS signers

Applies to SHRINCS keys without a size bound, such as a user's stateful hardware signer.

- Fees use the real signature size. A signer advertises stateful signing in its
  capabilities; one that does not always signs stateless, 5777 bytes.
- Two rounds for a stateful signer:
  1. The wallet sends the SHRINCS keys it will use. Keys may be shortened to a prefix; a
     prefix matching several of the signer's keys is an explicit error, and the wallet
     resends longer prefixes.
  2. The signer answers the exact size of each signature at its current counter.
  3. The wallet sizes the fee, then sends the PSBT with the expected size per input and
     SHRINCS key.
  4. The signer produces exactly that size, or fails without using anything (counter moved,
     state write failed, counters exhausted). The wallet then asks for sizes again and
     recrafts. With no expected size in the PSBT, the signer refuses.
- SHRINCS signatures come before any MuSig2 work on these signers, so a SHRINCS failure
  never burns a MuSig2 session.
- `shrincs_max` leaves need no size round: their worst case is in the script.

## Layering

| Layer | Holds |
|---|---|
| miniscript | `shrincs()`, `multi_shrincs()`, `shrincs_max()`; several SHRINCS keys in a leaf stay valid |
| bwk-bup | building blocks: a SHRINCS-only service key role, the `c` and `d` backup kinds, `shrincs_max` leaves, read-back by zone |
| cosigner scheme | the leaf set per path, the `e`/`f` signer choice, the depth order, the ladder and its position check |

- bwk-bup recognises leaves by their multipath zone, never by their shape. `c` and `d` get
  two new backup kinds with four locktime kinds each: eight zones after the existing
  twelve.
- The scheme reads a descriptor back and refuses it when a service leaf caps at another
  depth than 3, or when it leaves the leaf set above.
- bwk-bup keeps no automatic backup derivation. Today's derivation, backups for every
  signer of every path, becomes the Reckless multisigner scheme, in the Reckless hashcover
  plugin.

## Not covered

- The service protocol and its authentication.
- Key issuance by the service: it issues keys into the wallet's key table like any
  SHRINCS signer, without learning the descriptor.

[BIP-341]: https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki
[BIP-342]: https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki
[BIP-360]: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
[BIP-390]: https://github.com/bitcoin/bips/blob/master/bip-0390.mediawiki
