//! Coordinator side of the BIP-377 SHRINCS messages (`bip-shrincs-signing.md`): the
//! SHRINCS Key Issuance requests that fill a [`ShrincsKeyTable`], the merge of their
//! answers into it, and the `SHRINCS_KEYS` of an Address Verification. The caller pairs
//! a response with its request by `REQUEST_ID`.

use bip377::{
    backend::{rust_bitcoin::RustBitcoin, Backend},
    ll::{
        request::{Descriptor, IssueShrincsKeys, ShrincsKeyEntry},
        response::{self, Capabilities},
        types::ShrincsKey,
    },
};
use bwk_persist::storage::Store;
use miniscript::{bitcoin::bip32::Fingerprint, ShrincsPublicKey};

use crate::shrincs_table::{
    Error as TableError, ShrincsIssuance, ShrincsKeyRecord, ShrincsKeyTable,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("QR SHRINCS: {0}")]
    Invalid(&'static str),
    #[error("QR SHRINCS: signer refused with {error:?}: {message}")]
    Refused {
        error: response::Error,
        message: String,
    },
    #[error("{0}")]
    Table(#[from] TableError),
}

/// The request for `issuance`, to a signer advertising `capabilities`, which must hold
/// the P2MR and SHRINCS bits. `descriptor` lets a signer check the path against it.
pub fn issue_request(
    capabilities: Capabilities,
    issuance: &ShrincsIssuance,
    descriptor: Option<Descriptor>,
) -> Result<IssueShrincsKeys, Error> {
    require_shrincs(capabilities)?;
    issuance.validate()?;
    Ok(IssueShrincsKeys {
        descriptor,
        derivation_path: RustBitcoin::to_ll_path(&issuance.path),
        leg: issuance.leg,
        start: issuance.start,
        end: Some(issuance.end),
    })
}

/// Merges the keys a signer answered for `issuance` into `table`, see
/// [`ShrincsKeyTable::accept`]: a prefix of the range is merged, the rest left to
/// request again. A signer's `ERROR`, e.g. `0x0E` for a `DERIVATION_PATH` it will not
/// derive, is [`Error::Refused`].
pub fn accept_issued<S: Store<Key = Fingerprint, Value = ShrincsKeyRecord>>(
    table: &mut ShrincsKeyTable<S>,
    issuance: &ShrincsIssuance,
    answer: &response::Body,
) -> Result<(), Error> {
    let issued = match answer {
        response::Body::ShrincsKeysIssued(issued) => issued,
        response::Body::Error(refusal) => {
            return Err(Error::Refused {
                error: refusal.error,
                message: refusal.message.clone(),
            })
        }
        _ => return Err(Error::Invalid("not a SHRINCS Key Issuance answer")),
    };
    let keys: Vec<_> = issued
        .keys
        .iter()
        .map(|key| ShrincsPublicKey::from_byte_array(key.0))
        .collect();
    Ok(table.accept(issuance, &keys)?)
}

/// The `SHRINCS_KEYS` of an Address Verification of the address at child `index` of
/// multipath `position`, to a signer advertising `capabilities`: every key it needs, all
/// issued, each path ending with its key expression's own step and `index`.
pub fn shrincs_key_entries<S: Store<Key = Fingerprint, Value = ShrincsKeyRecord>>(
    capabilities: Capabilities,
    table: &ShrincsKeyTable<S>,
    position: u32,
    index: u32,
) -> Result<Vec<ShrincsKeyEntry>, Error> {
    require_shrincs(capabilities)?;
    Ok(table
        .address_keys(position, index)?
        .into_iter()
        .map(|((fingerprint, path), key)| ShrincsKeyEntry {
            fingerprint: RustBitcoin::to_ll_fingerprint(&fingerprint),
            derivation_path: RustBitcoin::to_ll_path(&path),
            key: ShrincsKey(key.to_byte_array()),
        })
        .collect())
}

fn require_shrincs(capabilities: Capabilities) -> Result<(), Error> {
    if !capabilities.supports_shrincs() {
        return Err(Error::Invalid("peer does not advertise SHRINCS"));
    }
    Ok(())
}
