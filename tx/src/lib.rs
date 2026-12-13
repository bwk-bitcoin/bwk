pub mod coin_selection;
pub mod descr_fingerprint;
pub mod error;
#[cfg(feature = "hashcover")]
pub mod mr;
pub mod recipient;
pub mod template;
#[cfg(all(test, feature = "hashcover"))]
mod test_hashcover;
pub mod transaction;
pub mod tx_builder;

pub use bwk_psbt;

/// The SHRINCS key table of a wallet: an mr() script derives only once its signers issued
/// their SHRINCS keys for the index.
#[cfg(feature = "hashcover")]
pub type ShrincsKeys = std::sync::Arc<dyn miniscript::descriptor::ShrincsKeyResolver + Send + Sync>;

pub const DUST_AMOUNT: u64 = 5_000;
