use bwk_keys::keys::OXpub;
#[cfg(feature = "hashcover")]
use miniscript::descriptor::ShrincsKeyResolver;
use miniscript::{
    bitcoin::{self, bip32::ChildNumber, Network, ScriptBuf},
    descriptor::{DescriptorShrincsKey, Wildcard},
    ForEachKey,
};

#[cfg(feature = "hashcover")]
use crate::wallet::Error as WalletError;
use crate::{
    descriptor::{tr, wpkh},
    wallet::{to_wallet, WalletDescriptor, WalletDescriptorExt, WalletKeyExt},
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("descriptor is not a multipath xpub")]
    NotMultiXpub,
    #[error("descriptor network mismatch")]
    WrongNetwork,
    #[error("unexpected number of derivation paths")]
    MultiPathCount,
    #[error("invalid multipath descriptor")]
    MultiPath,
    #[error("descriptor is missing a wildcard")]
    Wildcard,
    #[error("descriptor has SHRINCS keys, its addresses need a key table")]
    ShrincsKeys,
    #[cfg(feature = "hashcover")]
    #[error(transparent)]
    Derivation(#[from] WalletError),
}

impl Error {
    /// `SpkDerivator::new` reports the lowest rank seen over every key.
    pub(crate) fn rank(&self) -> u8 {
        match self {
            Error::NotMultiXpub => 0,
            Error::WrongNetwork => 1,
            Error::MultiPath => 2,
            Error::Wildcard => 3,
            Error::MultiPathCount => 4,
            Error::ShrincsKeys => 5,
            #[cfg(feature = "hashcover")]
            Error::Derivation(_) => 6,
        }
    }
}

/// A struct that manages Bitcoin address derivation from a descriptor.
///
/// It holds the main descriptor, the receiving descriptor, the change descriptor,
/// and the network type. It ensures that the descriptors are valid at creation.
#[derive(Debug, Clone)]
pub struct SpkDerivator {
    descriptor: WalletDescriptor, // multipath
    recv: WalletDescriptor,       // single path
    change: WalletDescriptor,     // single path
    network: bitcoin::Network,
}

impl SpkDerivator {
    /// Creates a new `Derivator` instance.
    ///
    /// # Parameters
    /// - `descriptor`: A `WalletDescriptor` that must be a multi-signature
    ///   descriptor.
    /// - `network`: The Bitcoin network type.
    ///
    /// # Returns
    /// - `Result<Self, Error>`: Returns an instance of `Derivator` if successful,
    ///   or an `Error` if the descriptor is not valid.
    ///
    /// # Note: the descriptor is expected to have this properties:
    /// - It must be of type [`DescriptorPublicKey::MultiXpub`]
    /// - All keys must have a multipath of size 2, the first element being the receive index,
    ///   the second being the change index.
    /// - Multipath elements must be of unhardened type.
    /// - It must have an Unhardened wildcard.
    /// - All key must be for the given network.
    /// - It must have no SHRINCS key: a descriptor with SHRINCS keys derives through a
    ///   `ShrincsSpkDerivator` (feature `hashcover`).
    pub fn new(descriptor: WalletDescriptor, network: bitcoin::Network) -> Result<Self, Error> {
        let derivator = Self::checked(descriptor, network)?;
        if derivator.descriptor.iter_shrincs().next().is_some() {
            return Err(Error::ShrincsKeys);
        }
        Ok(derivator)
    }

    /// The checks of [`Self::new`] but the SHRINCS one, every SHRINCS key held to the
    /// same multipath and wildcard shape as the other keys.
    fn checked(descriptor: WalletDescriptor, network: bitcoin::Network) -> Result<Self, Error> {
        let mut worst: Option<Error> = None;
        let mut keep_worst = |e: Error| {
            if worst.as_ref().is_none_or(|w| e.rank() < w.rank()) {
                worst = Some(e);
            }
        };
        descriptor.for_each_key(|k| {
            if let Err(e) = k.check_derivation(network) {
                keep_worst(e);
            }
            true
        });
        for key in descriptor.iter_shrincs() {
            if let Err(e) = check_shrincs_derivation(key) {
                keep_worst(e);
            }
        }
        if let Some(e) = worst {
            return Err(e);
        }

        let single_descriptors = descriptor.single_paths().map_err(|_| Error::MultiPath)?;

        if single_descriptors.len() != 2 {
            return Err(Error::MultiPathCount);
        }

        let mut single_descriptors = single_descriptors.into_iter();
        let recv = single_descriptors.next().expect("length checked");
        let change = single_descriptors.next().expect("length checked");

        Ok(Self {
            descriptor,
            recv,
            change,
            network,
        })
    }

    /// Creates a new `SpkDerivator` instance for a Witness-PubKey-Hash (WPKH) descriptor.
    ///
    /// # Parameters
    /// - `xpub`: An `OXpub` extended public key.
    /// - `network`: The Bitcoin network type.
    ///
    /// # Returns
    /// - `Result<Self, Error>`: Returns an instance of `SpkDerivator` if successful,
    ///   or an `Error` if the descriptor construction fails.
    pub fn new_wpkh(xpub: OXpub, network: Network) -> Result<Self, Error> {
        let descriptor = to_wallet(wpkh(xpub));
        Self::new(descriptor, network)
    }

    /// Creates a new `SpkDerivator` instance for a Taproot (key spend) descriptor.
    ///
    /// # Parameters
    /// - `xpub`: An `OXpub` extended public key.
    /// - `network`: The Bitcoin network type.
    ///
    /// # Returns
    /// - `Result<Self, Error>`: Returns an instance of `SpkDerivator` if successful,
    ///   or an `Error` if the descriptor construction fails.
    pub fn new_tr(xpub: OXpub, network: Network) -> Result<Self, Error> {
        let descriptor = to_wallet(tr(xpub));
        Self::new(descriptor, network)
    }

    /// Returns the main descriptor of the `Derivator`.
    ///
    /// # Returns
    /// - `WalletDescriptor`: The main descriptor associated with this `Derivator`.
    pub fn descriptor(&self) -> WalletDescriptor {
        self.descriptor.clone()
    }

    /// Derives a receiving address at the specified index.
    ///
    /// # Parameters
    /// - `index`: The index at which to derive the receiving address.
    ///
    /// # Returns
    /// - `bitcoin::Address`: The derived receiving address.
    pub fn receive_at(&self, index: u32) -> bitcoin::Address {
        self.recv
            .derive_at(index)
            .expect("wildcard checked")
            .address(self.network)
            .expect("valid")
    }

    /// Derives a change address at the specified index.
    ///
    /// # Parameters
    /// - `index`: The index at which to derive the change address.
    ///
    /// # Returns
    /// - `bitcoin::Address`: The derived change address.
    pub fn change_at(&self, index: u32) -> bitcoin::Address {
        self.change
            .derive_at(index)
            .expect("wildcard checked")
            .address(self.network)
            .expect("valid")
    }

    /// Returns the script public key for the receiving address at the specified index.
    ///
    /// # Parameters
    /// - `index`: The index at which to derive the receiving address.
    ///
    /// # Returns
    /// - `ScriptBuf`: The script public key of the derived receiving address.
    pub fn receive_spk_at(&self, index: u32) -> ScriptBuf {
        self.receive_at(index).script_pubkey()
    }

    /// Returns the script public key for the change address at the specified index.
    ///
    /// # Parameters
    /// - `index`: The index at which to derive the change address.
    ///
    /// # Returns
    /// - `ScriptBuf`: The script public key of the derived change address.
    pub fn change_spk_at(&self, index: u32) -> ScriptBuf {
        self.change_at(index).script_pubkey()
    }
}

/// A SHRINCS key, `[fingerprint/path]<a;b>/*`: one unhardened step per path and an
/// unhardened wildcard.
fn check_shrincs_derivation(key: &DescriptorShrincsKey) -> Result<(), Error> {
    if !key.is_multipath() {
        return Err(Error::MultiPath);
    }
    let wrong_multipath = key
        .derivation_paths
        .paths()
        .iter()
        .any(|path| path.len() != 1 || path.into_iter().any(ChildNumber::is_hardened));
    if wrong_multipath {
        return Err(Error::MultiPath);
    }
    if key.wildcard != Wildcard::Unhardened {
        return Err(Error::Wildcard);
    }
    Ok(())
}

/// [`SpkDerivator`] for a descriptor with SHRINCS keys: an address is revealed only once
/// the key table holds every SHRINCS key at its index, a missing one is an error.
#[cfg(feature = "hashcover")]
#[derive(Debug, Clone)]
pub struct ShrincsSpkDerivator(SpkDerivator);

#[cfg(feature = "hashcover")]
impl ShrincsSpkDerivator {
    /// The checks of [`SpkDerivator::new`], SHRINCS keys allowed.
    pub fn new(descriptor: WalletDescriptor, network: bitcoin::Network) -> Result<Self, Error> {
        SpkDerivator::checked(descriptor, network).map(Self)
    }

    pub fn descriptor(&self) -> WalletDescriptor {
        self.0.descriptor()
    }

    pub fn receive_at<T: ShrincsKeyResolver + ?Sized>(
        &self,
        index: u32,
        table: &T,
    ) -> Result<bitcoin::Address, Error> {
        self.address(&self.0.recv, index, table)
    }

    pub fn change_at<T: ShrincsKeyResolver + ?Sized>(
        &self,
        index: u32,
        table: &T,
    ) -> Result<bitcoin::Address, Error> {
        self.address(&self.0.change, index, table)
    }

    pub fn receive_spk_at<T: ShrincsKeyResolver + ?Sized>(
        &self,
        index: u32,
        table: &T,
    ) -> Result<ScriptBuf, Error> {
        self.receive_at(index, table)
            .map(|address| address.script_pubkey())
    }

    pub fn change_spk_at<T: ShrincsKeyResolver + ?Sized>(
        &self,
        index: u32,
        table: &T,
    ) -> Result<ScriptBuf, Error> {
        self.change_at(index, table)
            .map(|address| address.script_pubkey())
    }

    fn address<T: ShrincsKeyResolver + ?Sized>(
        &self,
        single: &WalletDescriptor,
        index: u32,
        table: &T,
    ) -> Result<bitcoin::Address, Error> {
        Ok(single
            .derive_at_with(index, table)?
            .address(self.0.network)
            .expect("valid"))
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "hashcover")]
    use std::collections::BTreeMap;
    use std::str::FromStr;

    #[cfg(feature = "hashcover")]
    use miniscript::{
        bitcoin::bip32::{DerivationPath, Fingerprint, KeySource},
        ShrincsPublicKey,
    };
    use miniscript::{bitcoin::Network, DescriptorPublicKey};

    #[cfg(feature = "hashcover")]
    use crate::{derivator::ShrincsSpkDerivator, wallet::Error as WalletError};
    use crate::{
        derivator::{Error, SpkDerivator},
        wallet::to_wallet,
    };
    #[cfg(feature = "musig")]
    use crate::{
        musig::parse_musig_descriptor,
        wallet::{WalletDescriptor, WalletDescriptorExt},
    };

    const XPUB: &str = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    const TPUB: &str = "tpubDDxT9mkZzWwkKwpGT5fY6iiM9muYTPkTx6Eig8dpHR7TChuGGCWYAHVmpW1ciido5RiFWwjzYsF1GZHkEHg2nrYp3zNtx3QQRkznyLhQ77x";

    #[test]
    fn error_priority_is_unchanged() {
        // miniscript walks the leaf first, its key has a two-step multipath; the
        // internal key, walked after it, is on the wrong network: that error still wins.
        let d = miniscript::Descriptor::<DescriptorPublicKey>::from_str(&format!(
            "tr({XPUB}/<0;1>/*,pk({TPUB}/0/<0;1>/*))"
        ))
        .unwrap();
        assert!(matches!(
            SpkDerivator::new(to_wallet(d), Network::Regtest),
            Err(Error::WrongNetwork)
        ));
    }

    #[cfg(feature = "musig")]
    const TPUB2: &str = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B";

    #[cfg(feature = "musig")]
    fn musig_tr(suffix: &str) -> WalletDescriptor {
        parse_musig_descriptor(&format!("tr(musig({TPUB},{TPUB2}){suffix})")).unwrap()
    }

    #[cfg(feature = "musig")]
    #[test]
    fn spk_derivator_derives_musig_addresses() {
        let d = musig_tr("/<0;1>/*");
        let derivator = SpkDerivator::new(d.clone(), Network::Regtest).unwrap();
        let singles = d.single_paths().unwrap();
        let receive = derivator.receive_spk_at(0);
        let change = derivator.change_spk_at(0);
        assert_eq!(receive, singles[0].derive_at(0).unwrap().script_pubkey());
        assert_eq!(change, singles[1].derive_at(0).unwrap().script_pubkey());
        assert_ne!(receive, change);
    }

    #[cfg(feature = "musig")]
    #[test]
    fn spk_derivator_refuses_single_path_musig() {
        assert!(SpkDerivator::new(musig_tr("/0/*"), Network::Regtest).is_err());
    }

    #[cfg(feature = "hashcover")]
    const SHRINCS: &str = "[deadbeef/87h/1h/0h/2]";

    /// `mr()` with a plain leaf and a SHRINCS-backed leaf, the SHRINCS key derived by
    /// `shrincs_derivation`.
    #[cfg(feature = "hashcover")]
    fn mr_descriptor(shrincs_derivation: &str) -> WalletDescriptor {
        parse_musig_descriptor(&format!(
            "mr({{pk({TPUB}/<0;1>/*),and_v(v:shrincs({SHRINCS}{shrincs_derivation}),pk({TPUB2}/<0;1>/*))}})"
        ))
        .unwrap()
    }

    #[cfg(feature = "hashcover")]
    fn shrincs_origin(path: u32, index: u32) -> KeySource {
        (
            Fingerprint::from_str("deadbeef").unwrap(),
            DerivationPath::from_str(&format!("m/87h/1h/0h/2/{path}/{index}")).unwrap(),
        )
    }

    /// The receive and change SHRINCS keys at `index`.
    #[cfg(feature = "hashcover")]
    fn shrincs_table(index: u32) -> BTreeMap<KeySource, ShrincsPublicKey> {
        [0, 1]
            .map(|path| {
                let mut key = [path as u8; 48];
                key[47] = index as u8;
                (
                    shrincs_origin(path, index),
                    ShrincsPublicKey::from_byte_array(key),
                )
            })
            .into_iter()
            .collect()
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn shrincs_spk_derivator_reads_the_key_table() {
        let d = mr_descriptor("<0;1>/*");
        let derivator = ShrincsSpkDerivator::new(d.clone(), Network::Regtest).unwrap();
        let table = shrincs_table(4);
        let singles = d.single_paths().unwrap();
        let receive = derivator.receive_at(4, &table).unwrap();
        let change = derivator.change_at(4, &table).unwrap();
        assert!(receive.to_string().starts_with("bcrt1z"));
        assert_eq!(
            receive,
            singles[0]
                .derive_at_with(4, &table)
                .unwrap()
                .address(Network::Regtest)
                .unwrap()
        );
        assert_eq!(
            derivator.change_spk_at(4, &table).unwrap(),
            singles[1]
                .derive_at_with(4, &table)
                .unwrap()
                .script_pubkey()
        );
        assert_eq!(
            derivator.receive_spk_at(4, &table).unwrap(),
            receive.script_pubkey()
        );
        assert_ne!(receive, change);
        assert_eq!(derivator.descriptor(), d);
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn shrincs_spk_derivator_refuses_a_missing_key() {
        let derivator =
            ShrincsSpkDerivator::new(mr_descriptor("<0;1>/*"), Network::Regtest).unwrap();
        let table = shrincs_table(4);
        for (path, result) in [
            (0, derivator.receive_spk_at(5, &table)),
            (1, derivator.change_spk_at(5, &table)),
        ] {
            let (fingerprint, path) = shrincs_origin(path, 5);
            assert!(matches!(
                result,
                Err(Error::Derivation(WalletError::MissingShrincsKey { fingerprint: f, path: p }))
                    if f == fingerprint && p == path
            ));
        }
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn spk_derivator_refuses_shrincs_keys() {
        assert!(matches!(
            SpkDerivator::new(mr_descriptor("<0;1>/*"), Network::Regtest),
            Err(Error::ShrincsKeys)
        ));
        let plain_mr =
            parse_musig_descriptor(&format!("mr({{pk({TPUB}/<0;1>/*),pk({TPUB2}/<0;1>/*)}})"))
                .unwrap();
        assert!(SpkDerivator::new(plain_mr, Network::Regtest).is_ok());
    }

    #[cfg(feature = "hashcover")]
    #[test]
    fn shrincs_spk_derivator_checks_the_shrincs_key_shape() {
        for (derivation, expected) in [
            ("0/*", Error::MultiPath),
            ("<0;1>/0/*", Error::MultiPath),
            ("<0h;1h>/*", Error::MultiPath),
            ("<0;1>", Error::Wildcard),
            ("<0;1>/*h", Error::Wildcard),
        ] {
            let result = ShrincsSpkDerivator::new(mr_descriptor(derivation), Network::Regtest);
            assert_eq!(
                result.unwrap_err().to_string(),
                expected.to_string(),
                "{derivation}"
            );
        }
    }
}
