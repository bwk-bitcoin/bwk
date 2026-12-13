//! What derives the addresses a scan watches: the descriptor alone, or for an mr()
//! descriptor with SHRINCS keys (feature `hashcover`), the descriptor and the key table
//! holding the keys its signers issued.

#[cfg(feature = "hashcover")]
use std::{fmt::Debug, sync::Arc};

#[cfg(feature = "hashcover")]
use bwk_descriptor::derivator::ShrincsSpkDerivator;
use bwk_descriptor::{derivator::SpkDerivator, wallet::WalletDescriptor};
use miniscript::bitcoin::Address;
#[cfg(feature = "hashcover")]
use miniscript::descriptor::ShrincsKeyResolver;

/// The SHRINCS key table an mr() scan derives its addresses through, and what the scan
/// tells the owner of the table.
#[cfg(feature = "hashcover")]
pub trait ShrincsKeyring: ShrincsKeyResolver + Debug + Send + Sync {
    /// The scan watches the addresses of multipath `position` (`0` receive, `1` change)
    /// up to `end` and derives those below `ready`: it lacks keys when `ready` is not past
    /// `end`.
    fn wants(&self, position: u32, ready: u32, end: u32);

    /// Every coin paid to the address at `index` of multipath `position` is spent by a
    /// confirmed transaction.
    fn spent(&self, position: u32, index: u32);
}

#[derive(Debug, Clone)]
pub enum AddressDerivator {
    Spk(SpkDerivator),
    #[cfg(feature = "hashcover")]
    Shrincs(ShrincsSpkDerivator, Arc<dyn ShrincsKeyring>),
}

impl From<SpkDerivator> for AddressDerivator {
    fn from(derivator: SpkDerivator) -> Self {
        Self::Spk(derivator)
    }
}

impl AddressDerivator {
    pub fn descriptor(&self) -> WalletDescriptor {
        match self {
            Self::Spk(derivator) => derivator.descriptor(),
            #[cfg(feature = "hashcover")]
            Self::Shrincs(derivator, _) => derivator.descriptor(),
        }
    }

    /// The receive address at `index`, `None` when the key table lacks one of its
    /// SHRINCS keys.
    pub fn receive_at(&self, index: u32) -> Option<Address> {
        match self {
            Self::Spk(derivator) => Some(derivator.receive_at(index)),
            #[cfg(feature = "hashcover")]
            Self::Shrincs(derivator, keyring) => derivator.receive_at(index, keyring.as_ref()).ok(),
        }
    }

    /// The change address at `index`, `None` when the key table lacks one of its
    /// SHRINCS keys.
    pub fn change_at(&self, index: u32) -> Option<Address> {
        match self {
            Self::Spk(derivator) => Some(derivator.change_at(index)),
            #[cfg(feature = "hashcover")]
            Self::Shrincs(derivator, keyring) => derivator.change_at(index, keyring.as_ref()).ok(),
        }
    }

    #[cfg(feature = "hashcover")]
    pub fn keyring(&self) -> Option<&Arc<dyn ShrincsKeyring>> {
        match self {
            Self::Spk(_) => None,
            Self::Shrincs(_, keyring) => Some(keyring),
        }
    }
}
