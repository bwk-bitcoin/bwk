use bip39;
#[cfg(feature = "musig")]
use miniscript::bitcoin::secp256k1::PublicKey;
use std::{error::Error as StdError, fmt::Display};

#[derive(Debug, PartialEq)]
pub enum Error {
    SighashFail,
    InvalidSignature,
    InputNotOwned,
    XPrivFromSeed,
    MissingWitnessUtxo,
    SpkNotMatch,
    DerivationPath,
    Bip39(bip39::Error),
    UnregisteredDescriptor,
    DescriptorNetwork,
    Derivator,
    InputIndex,
    NotSegwit,
    NotTapKey,
    NotTapTree,
    InternalKeyNotMatch,
    InsanePrevouts,
    SigningInfo,
    InsaneTaptreeInfo,
    MixedSigningInfo,
    PsbtV2,
    SpDescriptor,
    #[cfg(feature = "sp")]
    SpSigning,
    #[cfg(feature = "musig")]
    MusigSession,
    #[cfg(feature = "musig")]
    MusigNonces,
    #[cfg(feature = "musig")]
    /// Input index, and the participant whose partial signature fails to verify
    /// (`None` when the shares verify but their aggregate does not).
    MusigPartialSig(usize, Option<PublicKey>),
    #[cfg(feature = "musig")]
    Musig(bwk_musig::Error),
    #[cfg(feature = "musig")]
    MusigField,
    #[cfg(feature = "musig")]
    MusigParticipantReuse,
    #[cfg(feature = "hashcover")]
    P2mrField,
    #[cfg(feature = "hashcover")]
    P2mrLeaf,
    #[cfg(feature = "hashcover")]
    P2mrSatisfaction,
    #[cfg(feature = "hashcover")]
    ShrincsSeed,
    #[cfg(feature = "hashcover")]
    ShrincsKeyMismatch,
    #[cfg(feature = "hashcover")]
    Shrincs(String),
}

impl Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::SighashFail => write!(f, "Sighash id not SIGHASH_ALL | SIGHASH_ANYONE_CAN_PAY"),
            Error::InvalidSignature => write!(f, "Signature processed is invalid"),
            Error::Bip39(e) => write!(f, "{e}"),
            Error::XPrivFromSeed => write!(f, "Fail to generate XPriv from seed"),
            Error::InputNotOwned => write!(f, "this input is not owned"),
            Error::MissingWitnessUtxo => write!(f, "witness_utxo field is missing in PSBT"),
            Error::SpkNotMatch => write!(f, "spk in spent output do not match"),
            Error::DerivationPath => write!(f, "Invalid derivation path"),
            Error::UnregisteredDescriptor => write!(f, "Unknown descriptor"),
            Error::DescriptorNetwork => write!(f, "Wrong descriptor network"),
            Error::Derivator => write!(f, "Fail to create derivator"),
            Error::InputIndex => write!(f, "Wrong input index"),
            Error::NotSegwit => write!(f, "This input miss segwit signing informations"),
            Error::NotTapKey => write!(f, "This input miss tap key signing informations"),
            Error::NotTapTree => write!(f, "This input miss taptree signing informations"),
            Error::InternalKeyNotMatch => write!(f, "Provided & generated internal key not match"),
            Error::InsanePrevouts => write!(f, "Insane prevouts for taproot sighash"),
            Error::SigningInfo => write!(f, "Missing signing informations"),
            Error::InsaneTaptreeInfo => write!(f, "Wrong signing informations for taptree"),
            Error::MixedSigningInfo => {
                write!(
                    f,
                    "This input mixes segwit and taproot signing informations"
                )
            }
            Error::PsbtV2 => write!(f, "PSBTv2 error"),
            Error::SpDescriptor => write!(f, "silent payment descriptors are not signable yet"),
            #[cfg(feature = "sp")]
            Error::SpSigning => write!(f, "Failed to sign SP input"),
            #[cfg(feature = "musig")]
            Error::MusigSession => write!(f, "MuSig2 session missing or mismatch"),
            #[cfg(feature = "musig")]
            Error::MusigNonces => write!(f, "MuSig2 nonces missing from cosigners"),
            #[cfg(feature = "musig")]
            Error::MusigPartialSig(index, None) => {
                write!(f, "invalid MuSig2 partial signature on input {index}")
            }
            #[cfg(feature = "musig")]
            Error::MusigPartialSig(index, Some(participant)) => write!(
                f,
                "invalid MuSig2 partial signature on input {index} from participant {participant}"
            ),
            #[cfg(feature = "musig")]
            Error::Musig(e) => write!(f, "MuSig2 error: {e}"),
            #[cfg(feature = "musig")]
            Error::MusigField => write!(f, "invalid MuSig2 PSBT field"),
            #[cfg(feature = "musig")]
            Error::MusigParticipantReuse => {
                write!(f, "a MuSig2 participant key is also used as a plain key")
            }
            #[cfg(feature = "hashcover")]
            Error::P2mrField => write!(f, "invalid P2MR or SHRINCS PSBT field"),
            #[cfg(feature = "hashcover")]
            Error::P2mrLeaf => write!(f, "P2MR leaf not committed to by the spent output"),
            #[cfg(feature = "hashcover")]
            Error::P2mrSatisfaction => write!(f, "no P2MR leaf of the input can be satisfied"),
            #[cfg(feature = "hashcover")]
            Error::ShrincsSeed => write!(f, "SHRINCS keys need the BIP-39 seed of a mnemonic"),
            #[cfg(feature = "hashcover")]
            Error::ShrincsKeyMismatch => {
                write!(f, "SHRINCS key in the PSBT differs from the derived one")
            }
            #[cfg(feature = "hashcover")]
            Error::Shrincs(e) => write!(f, "SHRINCS error: {e}"),
        }
    }
}

impl From<bip39::Error> for Error {
    fn from(value: bip39::Error) -> Self {
        Error::Bip39(value)
    }
}

#[cfg(feature = "musig")]
impl From<bwk_musig::Error> for Error {
    fn from(value: bwk_musig::Error) -> Self {
        Error::Musig(value)
    }
}

#[cfg(feature = "musig")]
impl From<bwk_psbt::musig::Error> for Error {
    fn from(_: bwk_psbt::musig::Error) -> Self {
        Error::MusigField
    }
}

impl StdError for Error {}
