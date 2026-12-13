//! Hot QR MuSig peer on nonce cache sessions (`bip-nonce-cache/BIP-DRAFT.md`): it
//! issues public nonces with Nonce Preparation, and signs in one round a Signing
//! PSBT that names one of its sessions in `PSBT_GLOBAL_NONCE_CACHE_SESSION`. A
//! Signing PSBT without that field runs two rounds on a session the peer keys from
//! the descriptors it signs for.
//!
//! The session secrets live only in the caller's session store, and registered
//! descriptors in its registry store. The peer must own both exclusively, and their
//! successful flush must be durable.

#[cfg(feature = "hashcover")]
use std::collections::BTreeMap;
use std::{collections::BTreeSet, str::FromStr};

#[cfg(feature = "hashcover")]
use bip377::ll::{request::IssueShrincsKeys, response::ShrincsKeysIssued, types::ShrincsKey};
use bip377::{
    backend::{rust_bitcoin::RustBitcoin, Backend},
    ll::{
        decode, encode_response,
        request::{
            self, DescriptorBody, PrepareNonces, RegisterDescriptor, ShrincsKeyEntry, Sign,
            VerifyAddress,
        },
        response::{
            self, AddressUri, Capabilities, Capability, NoncesPrepared, Registration, Session,
            SignatureEntry, Signed,
        },
        types, Message, Request as QrRequest, Response as QrResponse, SignResponseKind,
    },
};
#[cfg(feature = "hashcover")]
use bwk_descriptor::derivator::ShrincsSpkDerivator;
#[cfg(not(feature = "hashcover"))]
use bwk_descriptor::derivator::SpkDerivator;
use bwk_descriptor::{
    descriptor::Descriptor,
    musig::{musig_descriptor_to_string, parse_musig_descriptor},
    wallet::{
        Error as WalletError, WalletDefiniteDescriptor, WalletDescriptor, WalletDescriptorExt,
    },
};
#[cfg(feature = "hashcover")]
use bwk_keys::shrincs::bdk::BdkShrincs;
use bwk_persist::{storage::Store, PersistError};
#[cfg(feature = "hashcover")]
use bwk_psbt::shrincs::shrincs_input_sigs;
use bwk_psbt::{
    musig::{musig_input_partial_sigs, musig_input_pub_nonces},
    nonce_cache::{nonce_cache_session, nonce_cache_session_v2, NonceCacheSession},
    PsbtV2,
};
use miniscript::bitcoin::{bip32::ChildNumber, hashes::Hash, psbt, Address, Network, Psbt};
#[cfg(feature = "hashcover")]
use miniscript::{bitcoin::bip32::DerivationPath, ShrincsPublicKey};

#[cfg(feature = "hashcover")]
use crate::shrincs_table::{has_leg, ShrincsIssuance};
use crate::{
    error::Error as SignError,
    hot_signer::{wipe, HotSigner},
    musig::TwoRoundStep,
    nonce_cache::{tagged_hash, SessionSecret, SECRET_LEN, SESSION_ID_LEN},
    protocol::{Request, Response},
};

/// The most sessions the peer keeps: storing one more evicts the oldest.
pub const MAX_SESSIONS: usize = 16;
/// The most key expression indexes one Nonce Preparation covers, the
/// `MAX_NONCE_EXPRESSIONS` of bwk-qr-protocol's ENCODING.md at 90bd84f, a bound
/// bip377 leaves to the signer.
pub const MAX_NONCE_EXPRESSIONS: u32 = 16;
/// The most inputs one Nonce Preparation covers, the bound of the one-byte
/// `MAX_INPUTS` of bwk-qr-protocol's ENCODING.md at 90bd84f.
pub const MAX_NONCE_INPUTS: u32 = u8::MAX as u32;
const SEQUENCE_LEN: usize = 8;
const RECORD_LEN: usize = SEQUENCE_LEN + SECRET_LEN;
const TWO_ROUND_SESSION_TAG: &[u8] = b"bwk/qr-musig/two-round-session";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0}")]
    Sign(#[from] SignError),
    #[error("{0}")]
    Persist(#[from] PersistError),
    #[error("invalid or unsupported QR request: {0}")]
    Request(String),
    #[error("descriptor alias {0} is registered with another descriptor")]
    AlreadyRegistered(String),
    #[error("unknown descriptor alias {0}")]
    UnknownAlias(String),
    #[error("the peer does not advertise the capability: {0}")]
    Unsupported(&'static str),
    #[error("address mismatch: {0}")]
    AddressMismatch(&'static str),
}

/// A session, stored under its `session_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMusigPeerRecord {
    /// Creation order, to evict the oldest session.
    sequence: u64,
    secret: SessionSecret,
}

/// Owns the signer and the exclusively held, caller-selected typed stores: the
/// sessions by `session_id`, and the registered descriptors by alias, with no limit
/// on their count.
pub struct QrMusigPeer<S, R>
where
    S: Store<Key = [u8; SESSION_ID_LEN], Value = QrMusigPeerRecord>,
    R: Store<Key = String, Value = WalletDescriptor>,
{
    signer: HotSigner,
    store: S,
    registry: R,
}

impl<S, R> QrMusigPeer<S, R>
where
    S: Store<Key = [u8; SESSION_ID_LEN], Value = QrMusigPeerRecord>,
    R: Store<Key = String, Value = WalletDescriptor>,
{
    pub fn from_store(signer: HotSigner, store: S, registry: R) -> Self {
        Self {
            signer,
            store,
            registry,
        }
    }

    /// The capabilities the peer answers for: P2MR under `hashcover`, and SHRINCS when
    /// its signer also has the BIP-39 seed SHRINCS keys derive from.
    pub fn capabilities(&self) -> Capabilities {
        let capabilities = Capabilities::BIP380_DESCRIPTORS
            | Capabilities::BIP388_WALLET_POLICIES
            | Capabilities::MINISCRIPT_TAPROOT
            | Capabilities::MUSIG2
            | Capabilities::NONCE_CACHE;
        #[cfg(feature = "hashcover")]
        let capabilities = match self.signer.has_bip39_seed() {
            true => capabilities | Capabilities::P2MR | Capabilities::SHRINCS,
            false => capabilities | Capabilities::P2MR,
        };
        Capabilities(capabilities)
    }

    /// Refuses a descriptor needing a capability the peer does not advertise.
    fn supported(&self, descriptor: WalletDescriptor) -> Result<WalletDescriptor, Error> {
        let capabilities = self.capabilities();
        let mr = matches!(descriptor, miniscript::Descriptor::Mr(_));
        if mr && !capabilities.supports(Capability::P2mr) {
            return Err(Error::Unsupported("mr() descriptor"));
        }
        if descriptor.iter_shrincs().next().is_some() && !capabilities.supports(Capability::Shrincs)
        {
            return Err(Error::Unsupported("SHRINCS key"));
        }
        Ok(descriptor)
    }

    /// Stores the body under its alias, or only reports whether the alias is
    /// registered when there is no body. The same descriptor again succeeds, another
    /// one under a registered alias is refused. No proof of registration is issued.
    pub fn register(&mut self, request: RegisterDescriptor) -> Result<Registration, Error> {
        let alias = request.descriptor_alias;
        let registered = match &request.descriptor {
            None => self.registry.get(&alias)?.is_some(),
            Some(body) => {
                let descriptor = self.supported(body_descriptor(body)?)?;
                match self.registry.get(&alias)? {
                    Some(stored) if stored == descriptor => {}
                    Some(_) => return Err(Error::AlreadyRegistered(alias)),
                    None => {
                        self.registry.insert(alias.clone(), descriptor)?;
                    }
                }
                // Also retries a flush an earlier call failed.
                self.registry.flush()?;
                true
            }
        };
        Ok(Registration {
            descriptor_alias: alias,
            registered,
            stored: Some(registered),
            proof: None,
        })
    }

    /// Issues the nonces of the session holding `session_id`, creating it when
    /// absent and the request carries no reference, under a random `session_id`
    /// when the request names none. The session is durable before the nonces are
    /// returned.
    pub fn prepare(&mut self, request: PrepareNonces) -> Result<NoncesPrepared, Error> {
        request
            .validate()
            .map_err(|error| Error::Request(error.to_string()))?;
        let end = request.end.unwrap_or(request.start);
        if end - request.start >= MAX_NONCE_EXPRESSIONS || request.max_inputs > MAX_NONCE_INPUTS {
            return Err(Error::Request(
                "nonce preparation exceeds the peer's bounds".to_string(),
            ));
        }
        let (secret, session) = self.session(request.session_id, request.session_ref)?;
        let path = RustBitcoin::from_ll_path(&request.derivation_path);
        let public_key = self.signer.public_key_at(&path).serialize();
        let mut sk = self.signer.private_key_at(&path);
        let mut secret_key = sk.secret_bytes();
        sk.non_secure_erase();
        let nonces = (request.start..=end)
            .flat_map(|j| (0..request.max_inputs).map(move |i| (i, j)))
            .map(|(i, j)| {
                let (_, pubnonce) = secret.nonce(i, j, &secret_key, &public_key)?;
                Ok(pubnonce)
            })
            .collect::<Result<Vec<_>, SignError>>();
        wipe(&mut secret_key);
        let nonces = nonces?;
        // Also retries a flush an earlier call failed.
        self.store.flush()?;
        Ok(NoncesPrepared { session, nonces })
    }

    /// The secret of the session a Nonce Preparation names, with the session to
    /// announce when this call created it.
    fn session(
        &mut self,
        session_id: Option<[u8; SESSION_ID_LEN]>,
        session_ref: Option<[u8; SESSION_ID_LEN]>,
    ) -> Result<(SessionSecret, Option<Session>), Error> {
        let session_id = match session_id {
            Some(session_id) => session_id,
            None => self.new_session_id()?,
        };
        match (self.store.get(&session_id)?, session_ref) {
            (Some(record), None) => Ok((record.secret, None)),
            (Some(record), Some(session_ref)) if record.secret.session_ref() == session_ref => {
                Ok((record.secret, None))
            }
            (None, None) => {
                let secret = self.create_session(session_id)?;
                let session = Session {
                    session_id,
                    session_ref: secret.session_ref(),
                };
                Ok((secret, Some(session)))
            }
            _ => Err(SignError::MusigSession.into()),
        }
    }

    /// A random `session_id` no held session uses.
    fn new_session_id(&self) -> Result<[u8; SESSION_ID_LEN], Error> {
        loop {
            let mut session_id = [0; SESSION_ID_LEN];
            getrandom::getrandom(&mut session_id).map_err(|_| SignError::MusigSession)?;
            if !self.store.contains_key(&session_id)? {
                return Ok(session_id);
            }
        }
    }

    /// Stores a new session under `session_id`, replacing the one held there, or
    /// evicting the oldest when the store is full.
    fn create_session(&mut self, session_id: [u8; SESSION_ID_LEN]) -> Result<SessionSecret, Error> {
        let records: Vec<_> = self.store.iter()?.collect();
        let sequence = records
            .iter()
            .map(|(_, record)| record.sequence + 1)
            .max()
            .unwrap_or(0);
        let replaced = records.iter().any(|(held, _)| *held == session_id);
        if !replaced && records.len() >= MAX_SESSIONS {
            if let Some((oldest, _)) = records.iter().min_by_key(|(_, record)| record.sequence) {
                self.store.remove(oldest)?;
            }
        }
        let secret = SessionSecret::random()?;
        self.store.insert(
            session_id,
            QrMusigPeerRecord {
                sequence,
                secret: secret.clone(),
            },
        )?;
        Ok(secret)
    }

    /// Signs in one round with the session the PSBT names, or runs the two rounds
    /// without it.
    pub fn sign(&mut self, request: Sign) -> Result<Signed, Error> {
        let psbt = SigningPsbt::deserialize(&request.psbt)?;
        if request.descriptors.is_empty() {
            return Err(Error::Request("no descriptor".to_string()));
        }
        let descriptors = request
            .descriptors
            .iter()
            .map(|descriptor| self.signing_descriptor(descriptor))
            .collect::<Result<Vec<_>, _>>()?;
        let reply = Reply {
            sent: psbt.clone(),
            kind: request.want_kind,
        };
        match psbt.session()? {
            Some(session) => self.sign_one_round(psbt, &descriptors, session, &reply),
            None => self.sign_two_rounds(psbt, &descriptors, &reply),
        }
    }

    /// Signs with the session the PSBT names, then deletes it durably before the
    /// signed PSBT leaves: a failed deletion releases nothing.
    fn sign_one_round(
        &mut self,
        mut psbt: SigningPsbt,
        descriptors: &[WalletDescriptor],
        session: NonceCacheSession,
        reply: &Reply,
    ) -> Result<Signed, Error> {
        let record = self
            .store
            .get(&session.session_id)?
            .ok_or(SignError::MusigSession)?;
        if record.secret.session_ref() != session.session_ref {
            return Err(SignError::MusigSession.into());
        }
        for descriptor in descriptors {
            psbt.sign(&self.signer, descriptor, &record.secret)?;
        }
        self.release(reply.signed(&psbt)?, session.session_id)
    }

    /// The step the PSBT asks across `descriptors`: round 1, round 2, or nothing,
    /// on the session keyed from `descriptors`.
    fn sign_two_rounds(
        &mut self,
        psbt: SigningPsbt,
        descriptors: &[WalletDescriptor],
        reply: &Reply,
    ) -> Result<Signed, Error> {
        let mut step = TwoRoundStep::NotOwned;
        for descriptor in descriptors {
            step = step.max(psbt.two_round_step(&self.signer, descriptor)?);
        }
        let session_id = two_round_session_id(descriptors);
        match step {
            #[cfg(feature = "hashcover")]
            TwoRoundStep::NotOwned => self.sign_p2mr(psbt, descriptors, reply),
            #[cfg(not(feature = "hashcover"))]
            TwoRoundStep::NotOwned => Err(SignError::InputNotOwned.into()),
            TwoRoundStep::Nothing => reply.signed(&psbt),
            TwoRoundStep::PartialSigs => self.round_two(psbt, descriptors, session_id, reply),
            TwoRoundStep::PubNonces => self.round_one(psbt, descriptors, session_id, reply),
        }
    }

    /// Signs, through the hot signer's P2MR path, the P2MR inputs of the `mr()`
    /// descriptors among `descriptors`, which hold no MuSig2 slot of the signer: its
    /// secp256k1 and SHRINCS keys in the requested leaves.
    #[cfg(feature = "hashcover")]
    fn sign_p2mr(
        &self,
        mut psbt: SigningPsbt,
        descriptors: &[WalletDescriptor],
        reply: &Reply,
    ) -> Result<Signed, Error> {
        let mut signed_any = false;
        for descriptor in descriptors {
            if !matches!(descriptor, miniscript::Descriptor::Mr(_)) {
                continue;
            }
            match psbt.sign_ordinary(&self.signer, descriptor) {
                Ok(()) => signed_any = true,
                Err(SignError::SigningInfo) => {}
                Err(error) => return Err(error.into()),
            }
        }
        if !signed_any {
            return Err(SignError::InputNotOwned.into());
        }
        reply.signed(&psbt)
    }

    /// Draws a new session under `session_id`, replacing the one held there, and
    /// stores it durably before the public nonces leave.
    fn round_one(
        &mut self,
        mut psbt: SigningPsbt,
        descriptors: &[WalletDescriptor],
        session_id: [u8; SESSION_ID_LEN],
        reply: &Reply,
    ) -> Result<Signed, Error> {
        let secret = self.create_session(session_id)?;
        for descriptor in descriptors {
            psbt.round_one(&self.signer, descriptor, &secret)?;
        }
        let nonces = reply.signed(&psbt)?;
        self.store.flush()?;
        Ok(nonces)
    }

    /// Signs with the session held under `session_id`, then deletes it durably
    /// before the signed PSBT leaves.
    fn round_two(
        &mut self,
        mut psbt: SigningPsbt,
        descriptors: &[WalletDescriptor],
        session_id: [u8; SESSION_ID_LEN],
        reply: &Reply,
    ) -> Result<Signed, Error> {
        let record = self
            .store
            .get(&session_id)?
            .ok_or(SignError::MusigSession)?;
        for descriptor in descriptors {
            psbt.round_two(&self.signer, descriptor, &record.secret)?;
        }
        self.release(reply.signed(&psbt)?, session_id)
    }

    /// Deletes the session durably, then releases the signed answer: a failed
    /// deletion releases nothing.
    fn release(
        &mut self,
        signed: Signed,
        session_id: [u8; SESSION_ID_LEN],
    ) -> Result<Signed, Error> {
        self.store.remove(&session_id)?;
        self.store.flush()?;
        Ok(signed)
    }

    /// The descriptor a Signing entry names: its body, which must be the registered
    /// descriptor when the alias is registered, or the registered descriptor when it
    /// has no body. A body does not register its alias, and a proof of registration
    /// is ignored.
    fn signing_descriptor(&self, entry: &request::Descriptor) -> Result<WalletDescriptor, Error> {
        let stored = self.registry.get(&entry.alias)?;
        let descriptor = match (&entry.descriptor, stored) {
            (Some(body), Some(stored)) => {
                let descriptor = body_descriptor(body)?;
                if descriptor != stored {
                    return Err(Error::AlreadyRegistered(entry.alias.clone()));
                }
                descriptor
            }
            (Some(body), None) => body_descriptor(body)?,
            (None, Some(stored)) => stored,
            (None, None) => return Err(Error::UnknownAlias(entry.alias.clone())),
        };
        self.supported(descriptor)
    }

    /// The SHRINCS keys a SHRINCS Key Issuance asks for, from the signer's BIP-39 seed.
    /// A request naming a descriptor must ask for one of its SHRINCS key expressions.
    #[cfg(feature = "hashcover")]
    pub fn issue_shrincs_keys(
        &self,
        request: IssueShrincsKeys,
    ) -> Result<ShrincsKeysIssued, Error> {
        if !self.capabilities().supports_shrincs() {
            return Err(Error::Unsupported("SHRINCS Key Issuance"));
        }
        let issuance = ShrincsIssuance {
            fingerprint: self.signer.fingerprint(),
            path: RustBitcoin::from_ll_path(&request.derivation_path),
            leg: request.leg,
            start: request.start,
            end: request.end.unwrap_or(request.start),
        };
        issuance
            .validate()
            .map_err(|error| Error::Request(error.to_string()))?;
        if let Some(entry) = &request.descriptor {
            let descriptor = self.signing_descriptor(entry)?;
            let origin = (issuance.fingerprint, issuance.path.clone());
            if !descriptor
                .iter_shrincs()
                .any(|key| key.origin == origin && has_leg(key, issuance.leg))
            {
                return Err(Error::Request(
                    "issuance for no SHRINCS key of the descriptor".to_string(),
                ));
            }
        }
        let keys = self.signer.issue_shrincs_keys(&BdkShrincs, &issuance)?;
        Ok(ShrincsKeysIssued {
            keys: keys
                .iter()
                .map(|key| ShrincsKey(key.to_byte_array()))
                .collect(),
        })
    }

    /// The address of the descriptor at `DERIV`, its multipath position (see `Leg::at`)
    /// then its index, as a `bitcoin:` URI; an address differing from the expected one is
    /// refused. The descriptor is resolved as in Signing. Its SHRINCS
    /// keys are the request's, and every one of this signer must be the key it derives
    /// at that origin.
    pub fn verify_address(&self, request: VerifyAddress) -> Result<AddressUri, Error> {
        if request.shrincs_keys.is_some() && !self.capabilities().supports_shrincs() {
            return Err(Error::Unsupported("SHRINCS keys"));
        }
        let descriptor = self.signing_descriptor(&request::Descriptor {
            alias: request.descriptor_alias,
            descriptor: request.descriptor,
            proof: request.proof,
        })?;
        let (position, index) = match request.derivation_path.0[..] {
            [index] => (None, index),
            [position, index] => (Some(position), index),
            _ => {
                return Err(Error::Request(
                    "DERIV must be an index, or a position and an index".to_string(),
                ))
            }
        };
        if ChildNumber::from_normal_idx(index).is_err() {
            return Err(Error::Request("hardened DERIV index".to_string()));
        }
        let leg = match (position, is_multipath(&descriptor)?) {
            (Some(position), true) => Some(Leg::at(position)?),
            (None, false) => None,
            (None, true) => {
                return Err(Error::Request(
                    "DERIV of a multipath descriptor must name a position".to_string(),
                ))
            }
            (Some(_), false) => {
                return Err(Error::Request(
                    "DERIV of a single-path descriptor is an index alone".to_string(),
                ))
            }
        };
        let address = self.address(
            descriptor,
            leg,
            index,
            request.shrincs_keys.unwrap_or_default(),
        )?;
        if request
            .address
            .is_some_and(|expected| expected != address.to_string())
        {
            return Err(Error::AddressMismatch("not the expected address"));
        }
        Ok(AddressUri {
            uri: format!("bitcoin:{address}"),
        })
    }

    #[cfg(not(feature = "hashcover"))]
    fn address(
        &self,
        descriptor: WalletDescriptor,
        leg: Option<Leg>,
        index: u32,
        _: Vec<ShrincsKeyEntry>,
    ) -> Result<Address, Error> {
        let Some(leg) = leg else {
            return single_path_address(descriptor.derive_at(index), self.signer.network());
        };
        let derivator = SpkDerivator::new(descriptor, self.signer.network())
            .map_err(|error| Error::Request(error.to_string()))?;
        match leg {
            Leg::Receive => Ok(derivator.receive_at(index)),
            Leg::Change => Ok(derivator.change_at(index)),
        }
    }

    #[cfg(feature = "hashcover")]
    fn address(
        &self,
        descriptor: WalletDescriptor,
        leg: Option<Leg>,
        index: u32,
        shrincs_keys: Vec<ShrincsKeyEntry>,
    ) -> Result<Address, Error> {
        let mut keys = BTreeMap::new();
        for entry in shrincs_keys {
            let origin = (
                RustBitcoin::from_ll_fingerprint(&entry.fingerprint),
                RustBitcoin::from_ll_path(&entry.derivation_path),
            );
            let key = ShrincsPublicKey::from_byte_array(entry.key.0);
            if origin.0 == self.signer.fingerprint() && self.own_shrincs_key(&origin.1)? != key {
                return Err(Error::AddressMismatch("not this signer's SHRINCS key"));
            }
            keys.insert(origin, key);
        }
        let Some(leg) = leg else {
            return single_path_address(
                descriptor.derive_at_with(index, &keys),
                self.signer.network(),
            );
        };
        let derivator = ShrincsSpkDerivator::new(descriptor, self.signer.network())
            .map_err(|error| Error::Request(error.to_string()))?;
        let address = match leg {
            Leg::Receive => derivator.receive_at(index, &keys),
            Leg::Change => derivator.change_at(index, &keys),
        };
        address.map_err(|error| Error::Request(error.to_string()))
    }

    /// This signer's SHRINCS key at `path`, which ends with the leg and the child index.
    #[cfg(feature = "hashcover")]
    fn own_shrincs_key(&self, path: &DerivationPath) -> Result<ShrincsPublicKey, Error> {
        let invalid = || Error::Request("invalid SHRINCS key origin".to_string());
        let [origin @ .., ChildNumber::Normal { index: leg }, ChildNumber::Normal { index }] =
            path.as_ref()
        else {
            return Err(invalid());
        };
        let issuance = ShrincsIssuance {
            fingerprint: self.signer.fingerprint(),
            path: DerivationPath::from(origin.to_vec()),
            leg: *leg,
            start: *index,
            end: *index,
        };
        let keys = self.signer.issue_shrincs_keys(&BdkShrincs, &issuance)?;
        keys.first().copied().ok_or_else(invalid)
    }

    /// Unsupported operations return explicit wire errors, never ordinary signing.
    pub fn handle(&mut self, request: QrRequest) -> QrResponse {
        let message_type = request.body.message_type();
        let result = match request.body {
            request::Body::PrepareNonces(body) => {
                self.prepare(body).map(response::Body::NoncesPrepared)
            }
            request::Body::Sign(body) => self.sign(body).map(response::Body::Signed),
            request::Body::RegisterDescriptor(body) => {
                self.register(body).map(response::Body::Registration)
            }
            request::Body::VerifyAddress(body) => {
                self.verify_address(body).map(response::Body::AddressUri)
            }
            #[cfg(feature = "hashcover")]
            request::Body::IssueShrincsKeys(body) => self
                .issue_shrincs_keys(body)
                .map(response::Body::ShrincsKeysIssued),
            #[cfg(not(feature = "hashcover"))]
            request::Body::IssueShrincsKeys(_) => Err(Error::Unsupported("SHRINCS Key Issuance")),
            _ => Err(Error::Request("unsupported operation".to_string())),
        };
        let body = match result {
            Ok(body) => body,
            Err(error) => response::Body::Error(response::ErrorBody {
                message_type,
                error: wire_error(&error),
                message: error.to_string(),
            }),
        };
        QrResponse {
            id: request.id,
            body,
        }
    }

    /// Echoes both outer routing fields and the decoded inner QR request ID.
    pub fn handle_remote(&mut self, request: Request) -> Response {
        let outer_id = request.request_id();
        let outer_signer = request.signer().cloned();
        let Request::Raw {
            request,
            signer,
            payload,
        } = request
        else {
            return Response::Error {
                request: Some(outer_id),
                signer: outer_signer,
                message: "QR MuSig peer requires Raw".to_string(),
            };
        };
        let inner = match decode(&payload) {
            Ok(Message::Request(inner)) => inner,
            Ok(Message::Response(_)) => {
                return Response::error(request, signer, "expected QR request");
            }
            Err(error) => return Response::error(request, signer, format!("{error:?}")),
        };
        match encode_response(&self.handle(inner)) {
            Ok(payload) => Response::Raw {
                request,
                signer,
                payload,
            },
            Err(error) => Response::error(request, signer, format!("{error:?}")),
        }
    }
}

fn is_multipath(descriptor: &WalletDescriptor) -> Result<bool, Error> {
    let paths = descriptor
        .single_paths()
        .map_err(|error| Error::Request(error.to_string()))?;
    Ok(paths.len() > 1)
}

/// The address of a single-path descriptor derived at the DERIV index.
fn single_path_address(
    derived: Result<WalletDefiniteDescriptor, WalletError>,
    network: Network,
) -> Result<Address, Error> {
    derived
        .map_err(|error| Error::Request(error.to_string()))?
        .address(network)
        .map_err(|error| Error::Request(error.to_string()))
}

/// The multipath leg of a descriptor an address derives on.
enum Leg {
    Receive,
    Change,
}

impl Leg {
    /// The leg at multipath `position`, whatever the steps of the descriptor's tuples:
    /// `0` takes the first path of each multipath key expression, `1` the second.
    fn at(position: u32) -> Result<Self, Error> {
        match position {
            0 => Ok(Self::Receive),
            1 => Ok(Self::Change),
            _ => Err(Error::Request(
                "DERIV position is no path of the descriptor".to_string(),
            )),
        }
    }
}

/// What a Signing answer carries: the signed PSBT, or the entries it adds to the one
/// sent when the request asks for signatures only.
struct Reply {
    sent: SigningPsbt,
    kind: Option<SignResponseKind>,
}

impl Reply {
    fn signed(&self, psbt: &SigningPsbt) -> Result<Signed, Error> {
        match self.kind {
            Some(SignResponseKind::Signatures) => Ok(Signed::Signatures(signature_entries(
                &self.sent.inputs(),
                &psbt.inputs(),
            )?)),
            _ => Ok(Signed::Psbt(psbt.serialize()?)),
        }
    }
}

/// The signatures, MuSig2 public nonces and partial signatures `signed` adds to `sent`,
/// input by input.
fn signature_entries(
    sent: &[&psbt::Input],
    signed: &[&psbt::Input],
) -> Result<Vec<SignatureEntry>, Error> {
    let mut entries = Vec::new();
    for (input_index, (sent, signed)) in (0..).zip(sent.iter().zip(signed)) {
        for (public_key, signature) in &signed.partial_sigs {
            if sent.partial_sigs.get(public_key) != Some(signature) {
                entries.push(SignatureEntry::Ecdsa {
                    input_index,
                    public_key: RustBitcoin::to_ll_public_key(public_key)
                        .map_err(|error| Error::Request(error.to_string()))?,
                    signature: signature.to_vec(),
                });
            }
        }
        if let Some(signature) = signed
            .tap_key_sig
            .filter(|sig| sent.tap_key_sig != Some(*sig))
        {
            entries.push(SignatureEntry::TapKey {
                input_index,
                signature: signature.to_vec(),
            });
        }
        for ((xonly, leaf_hash), signature) in &signed.tap_script_sigs {
            if sent.tap_script_sigs.get(&(*xonly, *leaf_hash)) != Some(signature) {
                entries.push(SignatureEntry::TapScript {
                    input_index,
                    xonly_public_key: xonly.serialize(),
                    tap_leaf_hash: leaf_hash.to_byte_array(),
                    signature: signature.to_vec(),
                });
            }
        }
        musig_entries(input_index, sent, signed, &mut entries)?;
        #[cfg(feature = "hashcover")]
        shrincs_entries(input_index, sent, signed, &mut entries)?;
    }
    Ok(entries)
}

fn musig_entries(
    input_index: u32,
    sent: &psbt::Input,
    signed: &psbt::Input,
    entries: &mut Vec<SignatureEntry>,
) -> Result<(), Error> {
    let invalid = |error: bwk_psbt::musig::Error| Error::Request(error.to_string());
    let sent_nonces = musig_input_pub_nonces(sent).map_err(invalid)?;
    for nonce in musig_input_pub_nonces(signed).map_err(invalid)? {
        if !sent_nonces.contains(&nonce) {
            entries.push(SignatureEntry::MusigPubNonce {
                input_index,
                participant: types::PublicKey(nonce.participant.serialize()),
                aggregate: types::PublicKey(nonce.aggregate.serialize()),
                leaf_hash: nonce.leaf_hash.map(|hash| hash.to_byte_array()),
                nonce: nonce.nonce,
            });
        }
    }
    let sent_sigs = musig_input_partial_sigs(sent).map_err(invalid)?;
    for sig in musig_input_partial_sigs(signed).map_err(invalid)? {
        if !sent_sigs.contains(&sig) {
            entries.push(SignatureEntry::MusigPartialSig {
                input_index,
                participant: types::PublicKey(sig.participant.serialize()),
                aggregate: types::PublicKey(sig.aggregate.serialize()),
                leaf_hash: sig.leaf_hash.map(|hash| hash.to_byte_array()),
                signature: sig.signature,
            });
        }
    }
    Ok(())
}

#[cfg(feature = "hashcover")]
fn shrincs_entries(
    input_index: u32,
    sent: &psbt::Input,
    signed: &psbt::Input,
    entries: &mut Vec<SignatureEntry>,
) -> Result<(), Error> {
    let invalid = |error: bwk_psbt::shrincs::Error| Error::Request(error.to_string());
    let sent_sigs = shrincs_input_sigs(sent).map_err(invalid)?;
    for ((key, leaf_hash), signature) in shrincs_input_sigs(signed).map_err(invalid)? {
        if sent_sigs.get(&(key, leaf_hash)) != Some(&signature) {
            entries.push(SignatureEntry::Shrincs {
                input_index,
                key: ShrincsKey(key),
                tap_leaf_hash: leaf_hash.to_byte_array(),
                signature: signature.to_vec(),
            });
        }
    }
    Ok(())
}

/// A Signing PSBT, kept in the version it came in so the reply uses it too.
#[derive(Clone)]
enum SigningPsbt {
    V0(Psbt),
    V2(PsbtV2),
}

impl SigningPsbt {
    fn deserialize(bytes: &[u8]) -> Result<Self, Error> {
        match Psbt::deserialize(bytes) {
            Ok(psbt) => Ok(Self::V0(psbt)),
            Err(_) => PsbtV2::deserialize(bytes)
                .map(Self::V2)
                .map_err(|error| Error::Request(error.to_string())),
        }
    }

    fn session(&self) -> Result<Option<NonceCacheSession>, Error> {
        match self {
            Self::V0(psbt) => nonce_cache_session(psbt),
            Self::V2(psbt) => nonce_cache_session_v2(psbt),
        }
        .map_err(|error| Error::Request(error.to_string()))
    }

    fn sign(
        &mut self,
        signer: &HotSigner,
        descriptor: &WalletDescriptor,
        secret: &SessionSecret,
    ) -> Result<(), SignError> {
        match self {
            Self::V0(psbt) => signer.sign_nonce_cache(psbt, descriptor, secret),
            Self::V2(psbt) => signer.sign_nonce_cache_v2(psbt, descriptor, secret),
        }
    }

    fn two_round_step(
        &self,
        signer: &HotSigner,
        descriptor: &WalletDescriptor,
    ) -> Result<TwoRoundStep, SignError> {
        match self {
            Self::V0(psbt) => signer.two_round_step(psbt, descriptor),
            Self::V2(psbt) => signer.two_round_step_v2(psbt, descriptor),
        }
    }

    fn round_one(
        &mut self,
        signer: &HotSigner,
        descriptor: &WalletDescriptor,
        secret: &SessionSecret,
    ) -> Result<(), SignError> {
        match self {
            Self::V0(psbt) => signer.nonce_cache_round_one(psbt, descriptor, secret),
            Self::V2(psbt) => signer.nonce_cache_round_one_v2(psbt, descriptor, secret),
        }
    }

    fn round_two(
        &mut self,
        signer: &HotSigner,
        descriptor: &WalletDescriptor,
        secret: &SessionSecret,
    ) -> Result<(), SignError> {
        match self {
            Self::V0(psbt) => signer.nonce_cache_round_two(psbt, descriptor, secret),
            Self::V2(psbt) => signer.nonce_cache_round_two_v2(psbt, descriptor, secret),
        }
    }

    #[cfg(feature = "hashcover")]
    fn sign_ordinary(
        &mut self,
        signer: &HotSigner,
        descriptor: &WalletDescriptor,
    ) -> Result<(), SignError> {
        match self {
            Self::V0(psbt) => signer.inner_sign(psbt, descriptor),
            Self::V2(psbt) => signer.sign_v2(psbt, descriptor),
        }
    }

    fn inputs(&self) -> Vec<&psbt::Input> {
        match self {
            Self::V0(psbt) => psbt.inputs.iter().collect(),
            Self::V2(psbt) => psbt.inputs.iter().map(|input| &input.psbt).collect(),
        }
    }

    fn serialize(&self) -> Result<Vec<u8>, SignError> {
        match self {
            Self::V0(psbt) => Ok(psbt.serialize()),
            Self::V2(psbt) => psbt.serialize().map_err(|_| SignError::PsbtV2),
        }
    }
}

/// The session of a PSBT without a nonce cache session field, from the set of
/// descriptors it is signed for. An issuance under the same `session_id` shares the
/// session: it can only replace or consume it, and every session still signs once.
fn two_round_session_id(descriptors: &[WalletDescriptor]) -> [u8; SESSION_ID_LEN] {
    let texts: BTreeSet<String> = descriptors
        .iter()
        .map(|descriptor| musig_descriptor_to_string(descriptor, false))
        .collect();
    let mut data = Vec::new();
    for text in &texts {
        data.extend_from_slice(&(text.len() as u64).to_le_bytes());
        data.extend_from_slice(text.as_bytes());
    }
    let hash = tagged_hash(TWO_ROUND_SESSION_TAG, &[&data]);
    let mut session_id = [0; SESSION_ID_LEN];
    session_id.copy_from_slice(&hash[..SESSION_ID_LEN]);
    session_id
}

fn wire_error(error: &Error) -> response::Error {
    match error {
        Error::Request(_) => response::Error::MalformedRequest,
        // Persistence is retryable and does not consume the session.
        Error::Persist(_) => response::Error::InternalError,
        Error::Sign(SignError::MusigSession) => response::Error::MusigSession,
        Error::Sign(SignError::InputNotOwned) => response::Error::NothingToSign,
        #[cfg(feature = "hashcover")]
        Error::Sign(SignError::Shrincs(_)) => response::Error::InternalError,
        Error::Sign(_) => response::Error::InvalidPsbt,
        Error::AlreadyRegistered(_) => response::Error::AlreadyRegistered,
        Error::UnknownAlias(_) => response::Error::UnknownDescriptorAlias,
        Error::Unsupported(_) => response::Error::UnsupportedOperation,
        Error::AddressMismatch(_) => response::Error::AddressMismatch,
    }
}

/// The wallet descriptor of a BIP-380 or BIP-388 body: both forms of one
/// descriptor give equal values.
fn body_descriptor(body: &DescriptorBody) -> Result<WalletDescriptor, Error> {
    let text = match body {
        DescriptorBody::Bip380(text) => text.clone(),
        DescriptorBody::Bip388 { keys, policy } => bip388_descriptor(keys, policy)?,
        DescriptorBody::SpKeys(_) => {
            return Err(Error::Request(
                "a BIP-380 or BIP-388 descriptor body is required".to_string(),
            ))
        }
    };
    Descriptor::from_str(&text)
        .map_err(|error| Error::Request(error.to_string()))?
        .into_miniscript()
        .map_err(|error| Error::Request(error.to_string()))
}

/// The BIP-380 text of a BIP-388 wallet policy: `/**` expands to `/<0;1>/*`, and
/// each `@i` becomes `keys[i]`. Every key must be used.
fn bip388_descriptor(keys: &[String], policy: &str) -> Result<String, Error> {
    let policy = policy.replace("/**", "/<0;1>/*");
    let mut used = vec![false; keys.len()];
    let mut text = String::with_capacity(policy.len());
    let mut rest = policy.as_str();
    while let Some(at) = rest.find('@') {
        text.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        let digits = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let key = rest[..digits]
            .parse::<usize>()
            .ok()
            .filter(|index| *index < keys.len())
            .ok_or_else(|| Error::Request("invalid BIP-388 key placeholder".to_string()))?;
        used[key] = true;
        text.push_str(&keys[key]);
        rest = &rest[digits..];
    }
    text.push_str(rest);
    if used.contains(&false) {
        return Err(Error::Request("unused BIP-388 key".to_string()));
    }
    Ok(text)
}

/// Registry value encoder for a caller's RamStore: the BIP-390 text with its
/// checksum.
pub fn encode_registered(descriptor: &WalletDescriptor) -> Vec<u8> {
    musig_descriptor_to_string(descriptor, true).into_bytes()
}

pub fn decode_registered(bytes: &[u8]) -> Result<WalletDescriptor, PersistError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| PersistError::Serde("invalid registered descriptor".to_string()))?;
    parse_musig_descriptor(text).map_err(|error| PersistError::Serde(error.to_string()))
}

/// Value encoder for a caller's RamStore: the creation order (8 bytes little
/// endian) then the secret (32 bytes).
pub fn encode_record(record: &QrMusigPeerRecord) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(RECORD_LEN);
    bytes.extend_from_slice(&record.sequence.to_le_bytes());
    bytes.extend_from_slice(record.secret.as_bytes());
    bytes
}

pub fn decode_record(bytes: &[u8]) -> Result<QrMusigPeerRecord, PersistError> {
    if bytes.len() != RECORD_LEN {
        return Err(PersistError::Serde(
            "invalid QR MuSig peer record".to_string(),
        ));
    }
    let (sequence, secret) = bytes.split_at(SEQUENCE_LEN);
    let mut sequence_bytes = [0; SEQUENCE_LEN];
    sequence_bytes.copy_from_slice(sequence);
    let mut secret_bytes = [0; SECRET_LEN];
    secret_bytes.copy_from_slice(secret);
    let record = QrMusigPeerRecord {
        sequence: u64::from_le_bytes(sequence_bytes),
        secret: SessionSecret::from_bytes(secret_bytes),
    };
    wipe(&mut secret_bytes);
    Ok(record)
}
