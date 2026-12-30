//! Update the OS, firmware and apps of Bitcoin signing devices, without the vendor's software.

#[cfg(feature = "bitbox")]
pub mod bitbox;
#[cfg(feature = "coldcard")]
pub mod coldcard;
pub mod device;
pub mod error;
pub mod http;
#[cfg(feature = "jade")]
pub mod jade;
#[cfg(feature = "ledger")]
pub mod ledger;
#[cfg(any(feature = "ledger", feature = "bitbox"))]
mod storage;
#[cfg(feature = "trezor")]
pub mod trezor;
pub mod update;
pub mod version;
#[cfg(any(feature = "ledger", feature = "coldcard"))]
mod wait;

#[cfg(not(any(
    feature = "ledger",
    feature = "bitbox",
    feature = "coldcard",
    feature = "jade",
    feature = "trezor"
)))]
compile_error!("enable the feature of at least one device");
