//! Coordinator side of the BIP-377 SHRINCS messages (`bip-shrincs-signing.md`): the
//! SHRINCS Key Issuance requests that fill a [`ShrincsKeyTable`], and the merge of their
//! answers into it. The caller pairs a response with its request by `REQUEST_ID`.

use bip377::{
    backend::{rust_bitcoin::RustBitcoin, Backend},
    ll::{
        request::{Descriptor, IssueShrincsKeys},
        response::{self, Capabilities},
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
    if !capabilities.supports_shrincs() {
        return Err(Error::Invalid("peer does not advertise SHRINCS"));
    }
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
