//! QR generation, scanning, and signing-flow message transport.
//!
//! The crate keeps QR primitives internal. Callers use [`encoder::Encoder`] and
//! [`decoder::Decoder`] for plain text QR codes or, with the `protocol` feature, the
//! BIP-377 signing-flow messages, encoded with the [`bip377`] codec and its `bitcoin`
//! conversions.

pub mod config;
pub mod error;
pub mod image;

#[cfg(feature = "scan")]
pub mod decoder;
#[cfg(feature = "gen")]
pub mod encoder;
#[cfg(feature = "gen")]
mod gen;
#[cfg(feature = "scan")]
mod scan;
#[cfg(feature = "scan")]
mod sharpen;
#[cfg(feature = "scan")]
mod threshold;
