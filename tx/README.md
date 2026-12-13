# bwk-tx

**Experimental. Do not use in production or with real coins. API will break.**

Transaction building, coin selection, and PSBT generation.

Provides `TxBuilder` for constructing transactions with automatic coin selection
and fee estimation. Supports both standard descriptor outputs and Silent Payment
recipients through the `RecipientProvider` trait.

**Scope:** Transaction construction, coin selection algorithm, fee calculation,
PSBTv0 and PSBTv2 creation. Does NOT handle signing (use bwk-sign),
broadcasting or UTXO tracking (use bwk-electrum or bwk-sp), and does not
define the coin types it selects over (they come from bwk-coin).

## Usage

```rust
use bwk_tx::{recipient::ChangeRecipientProvider, tx_builder::TxBuilder};

// The change provider and the coin source are boxed trait objects
let change_provider = ChangeRecipientProvider::new(descriptor, network);

// Create builder with change provider, coin source and fee rate
let mut builder = TxBuilder::new(Box::new(change_provider))
    .coin_source(Box::new(wallet_coins))
    .feerate_sat_vb(2);

// Add recipient
builder.send_to(address, 50_000);

// Build transaction; inputs are selected from the coin source
let psbt = builder.generate()?;

// Or build a native PSBTv2, which keeps a silent payment output scriptless
// until a signer derives it
let psbt_v2 = builder.generate_v2()?;
```

## mr() wallets (feature `hashcover`)

An mr() script derives only once its signers issued their SHRINCS keys for the
index, so the builder reads them from the wallet's key table (`ShrincsKeys`):

```rust
use bwk_tx::mr::{MrInputs, MrSpend};

let change_provider = ChangeRecipientProvider::new(descriptor, network)
    .shrincs_keys(keys.clone());
let mut builder = TxBuilder::new(Box::new(change_provider))
    .coin_source(Box::new(wallet_coins))
    .mr_inputs(MrInputs::new(keys).spend(MrSpend::Cheapest));
```

`MrSpend::Cheapest` weighs each mr() input for its cheapest leaf, the musig()
one in a bup wallet, and leaves every leaf in its PSBT input. `MrSpend::Variants`
weighs it for the worst of the spend variants it lists; a single one also
restricts the input to its leaf and applies its locks, in the PSBT of `generate`
as in the PSBTv2 of `generate_v2`. A self-send `Recipient` to the mr() descriptor
derives through the table of `MrInputs`, like the change. An index whose keys are
missing fails with `Error::MissingShrincsKey`.

## Key Traits

- `RecipientProvider`: Creates outputs (address + amount + PSBT metadata)
- `CoinSource`: Provides spendable coins for selection
- `ChangeTip`: Manages change address index progression
- `CoinCandidate`: Coin with value and satisfaction weight for selection

The coin domain types this builder works over, `Coin`, `CoinSource` and
`ChangeTip`, are defined in bwk-coin and re-used by bwk-electrum.

## Coin Selection

Weighted random selection algorithm that:
- Prefers fewer inputs to reduce fees
- Avoids dust change outputs
- Respects target feerate

## Types

- `TxBuilder`: Main builder with fluent API
- `TxTemplate`: Inputs, outputs, fee specification and dust threshold (a
  change or max drain under it goes to the fee, `DUST_AMOUNT` by default)
- `Fees`: Fee specification, absolute sats or msat/vB
