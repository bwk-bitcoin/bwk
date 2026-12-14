#![cfg(feature = "bitcoin")]

mod common;

use bwk_qr_protocol::{
    decode, encode, encode_request, encode_response, get_info, reader, request,
    response::{self, SpScope},
    signature, sp,
    types::{Fingerprint, SCHNORR_SIGNATURE_LEN},
    Message, MessageType, Request, RequestId, Response, MAX_DESCRIPTOR_ALIAS, REQUEST_ID_LEN,
};

use common::{
    aggregate, key_request, musig_partial_sigs, musig_pub_nonces, sp_global_send,
    sp_per_input_send, sp_proof, sp_share, xpub, xpub_key,
};

// MAGIC is 6 bytes, so VERSION sits at index 6 and MSG_TYPE right after it
const VERSION_OFFSET: usize = 6;
const MSG_TYPE_OFFSET: usize = 7;
const HEADER_LEN: usize = MSG_TYPE_OFFSET + 1 + REQUEST_ID_LEN;
// STORED's value follows the header, the alias "main" as a STRING (1 + 4),
// REGISTERED (1 + 1), and STORED's own presence byte
const STORED_VALUE_OFFSET: usize = HEADER_LEN + 5 + 2 + 1;
// the first SIG_ENTRY follows KIND and the SIG_ENTRY count
const FIRST_ENTRY_OFFSET: usize = HEADER_LEN + 1 + 1;
// INPUT_INDEX, SIG_KIND and a one-byte LENGTH come before an entry's KIND_FIELDS
const ENTRY_HEADER_LEN: usize = 4 + 1 + 1;
// the first LEAF_HASH presence byte of musig_pub_nonces() follows the entry header,
// PARTICIPANT and AGGREGATE
const FIRST_LEAF_HASH_PRESENCE_OFFSET: usize = FIRST_ENTRY_OFFSET + ENTRY_HEADER_LEN + 33 + 33;
// a tapkey entry holds a 64-byte SIGNATURE behind its own one-byte LENGTH
const TAP_KEY_ENTRY_LEN: usize = ENTRY_HEADER_LEN + 1 + 64;
// GLOBAL, SCAN_KEY and SHARE
const SP_SHARE_ENTRY_LEN: usize = ENTRY_HEADER_LEN + 1 + 33 + 33;
// the first KIND of get_keys_request() follows the KEYS count and its path m/48'/0'/0'/2'
// (CHILD_COUNT + 4 steps of 4 bytes)
const FIRST_KEY_KIND_OFFSET: usize = HEADER_LEN + 1 + 1 + 4 * 4;

fn id() -> RequestId {
    RequestId([42; REQUEST_ID_LEN])
}

fn get_keys_request() -> Request {
    Request {
        id: id(),
        body: request::Body::GetKeys(request::GetKeys {
            keys: vec![
                key_request("m/48'/0'/0'/2'", request::KeyKind::Public),
                key_request("m/84'/1'/0'", request::KeyKind::Public),
            ],
        }),
    }
}

fn keys_response(capabilities: u32) -> Response {
    Response {
        id: id(),
        body: response::Body::Keys(response::Keys {
            keys: vec![xpub()],
            fingerprint: Fingerprint([0xde, 0xad, 0xbe, 0xef]),
            vendor: "bwk".to_string(),
            model: "bwk-signer".to_string(),
            version: response::FirmwareVersion {
                major: 1,
                minor: 7,
                patch: 0x00ab_cdef,
                flag: response::ReleaseFlag::ReleaseCandidate,
            },
            capabilities: response::Capabilities(capabilities),
        }),
    }
}

fn registration_response(stored: Option<bool>) -> Response {
    Response {
        id: id(),
        body: response::Body::Registration(response::Registration {
            descriptor_alias: "main".to_string(),
            registered: Some(true),
            stored,
            proof: Some(vec![0xaa; 32]),
        }),
    }
}

fn error_response(error: response::Error) -> Response {
    Response {
        id: id(),
        body: response::Body::Error(response::ErrorBody {
            message_type: MessageType::Signing,
            error,
            message: "signing was declined".to_string(),
        }),
    }
}

fn signatures_response(entries: Vec<response::SignatureEntry>) -> Response {
    Response {
        id: id(),
        body: response::Body::Signed(response::Signed::Signatures(entries)),
    }
}

fn register_descriptor_request(alias: String) -> Request {
    Request {
        id: id(),
        body: request::Body::RegisterDescriptor(request::RegisterDescriptor {
            descriptor_alias: alias,
            descriptor: None,
        }),
    }
}

#[test]
fn decode_accepts_a_version_one_blob() {
    let request = get_keys_request();
    let bytes = encode_request(&request).unwrap();
    assert_eq!(bytes[VERSION_OFFSET], 1);
    assert_eq!(decode(&bytes), Ok(Message::Request(request)));
}

#[test]
fn decode_ignores_trailing_bytes_of_a_newer_version() {
    let request = get_keys_request();
    let mut bytes = encode_request(&request).unwrap();
    bytes[VERSION_OFFSET] = 3;
    bytes.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
    assert_eq!(decode(&bytes), Ok(Message::Request(request)));
}

#[test]
fn decode_ignores_trailing_bytes_at_version_one() {
    let request = get_keys_request();
    let mut bytes = encode_request(&request).unwrap();
    bytes.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
    assert_eq!(decode(&bytes), Ok(Message::Request(request)));
}

#[test]
fn decode_rejects_version_zero() {
    let mut bytes = encode_request(&get_keys_request()).unwrap();
    bytes[VERSION_OFFSET] = 0;
    assert_eq!(decode(&bytes), Err(decode::Error::ReservedVersion));
}

#[test]
fn decode_rejects_wrong_magic() {
    let mut bytes = encode_request(&get_keys_request()).unwrap();
    bytes[0] = b'X';
    assert_eq!(decode(&bytes), Err(decode::Error::InvalidMagic));
}

#[test]
fn decode_rejects_a_truncated_field() {
    let bytes = encode_request(&get_keys_request()).unwrap();
    assert_eq!(
        decode(&bytes[..bytes.len() - 1]),
        Err(decode::Error::Read(reader::Error::Truncated))
    );
}

#[test]
fn decode_rejects_an_unknown_message_type() {
    let mut bytes = encode_request(&get_keys_request()).unwrap();
    bytes[MSG_TYPE_OFFSET] = 0x3f;
    assert_eq!(decode(&bytes), Err(decode::Error::UnknownMessageType(0x3f)));
}

#[test]
fn decode_rejects_the_reserved_message_type_seven() {
    let mut bytes = encode_request(&get_keys_request()).unwrap();
    bytes[MSG_TYPE_OFFSET] = 0x07;
    assert_eq!(decode(&bytes), Err(decode::Error::UnknownMessageType(0x07)));
}

#[test]
fn decode_rejects_an_unknown_key_kind() {
    let mut bytes = encode_request(&get_keys_request()).unwrap();
    bytes[FIRST_KEY_KIND_OFFSET] = 0x02;
    assert_eq!(decode(&bytes), Err(decode::Error::UnknownKeyKind(0x02)));
}

#[test]
fn decode_rejects_error_status_on_a_request() {
    let mut bytes = encode_request(&get_keys_request()).unwrap();
    bytes[MSG_TYPE_OFFSET] |= 0x40;
    assert_eq!(decode(&bytes), Err(decode::Error::ErrorStatusOnRequest));
}

#[test]
fn decode_rejects_an_invalid_stored_byte() {
    let mut bytes = encode_response(&registration_response(Some(true))).unwrap();
    bytes[STORED_VALUE_OFFSET] = 0x02;
    assert_eq!(
        decode(&bytes),
        Err(decode::Error::Read(reader::Error::InvalidBool(0x02)))
    );
}

#[test]
fn decode_rejects_a_string_holding_a_nul() {
    let response = registration_response(None);
    let bytes = encode_response(&response).unwrap();
    // the alias "main" starts right after the header and its length byte
    let mut bytes = bytes.clone();
    bytes[HEADER_LEN + 1] = 0;
    assert_eq!(
        decode(&bytes),
        Err(decode::Error::Read(reader::Error::StringNul))
    );
}

#[test]
fn decode_rejects_an_oversized_vector_without_allocating_it() {
    let mut bytes = encode_request(&get_keys_request()).unwrap();
    // the KEYS count is the first body byte, after the header
    bytes[HEADER_LEN] = 0xfd;
    bytes.splice(HEADER_LEN + 1..HEADER_LEN + 1, [0xff, 0x0f]);
    assert_eq!(
        decode(&bytes),
        Err(decode::Error::Read(reader::Error::Truncated))
    );
}

#[test]
fn encode_rejects_reserved_capability_bits() {
    assert_eq!(
        encode_response(&keys_response(0x0000_0020)),
        Err(encode::Error::ReservedCapabilityBits(0x0000_0020))
    );
}

#[test]
fn encode_rejects_colliding_unknown_error_codes() {
    for value in [0x00, 0x03, 0xff] {
        assert_eq!(
            encode_response(&error_response(response::Error::Unknown(value))),
            Err(encode::Error::ErrorCodeOutOfRange(value))
        );
    }
}

#[test]
fn encode_rejects_a_string_holding_a_nul() {
    let request = register_descriptor_request("ma\0in".to_string());
    assert_eq!(encode_request(&request), Err(encode::Error::StringNul));
}

#[test]
fn encode_rejects_an_oversized_descriptor_alias() {
    let request = register_descriptor_request("a".repeat(MAX_DESCRIPTOR_ALIAS + 1));
    assert_eq!(
        encode_request(&request),
        Err(encode::Error::StringTooLong {
            len: MAX_DESCRIPTOR_ALIAS + 1,
            max: MAX_DESCRIPTOR_ALIAS,
        })
    );
}

#[test]
fn decode_rejects_an_oversized_descriptor_alias() {
    let request = register_descriptor_request("a".repeat(MAX_DESCRIPTOR_ALIAS));
    let mut bytes = encode_request(&request).unwrap();
    bytes[HEADER_LEN] = (MAX_DESCRIPTOR_ALIAS + 1) as u8;
    bytes.insert(HEADER_LEN + 1, b'a');
    assert_eq!(
        decode(&bytes),
        Err(decode::Error::Read(reader::Error::StringTooLarge(
            MAX_DESCRIPTOR_ALIAS + 1
        )))
    );
}

#[test]
fn encode_rejects_a_model_holding_a_nul() {
    let mut response = keys_response(0);
    let response::Body::Keys(body) = &mut response.body else {
        unreachable!()
    };
    body.model = "bwk\0signer".to_string();
    assert_eq!(encode_response(&response), Err(encode::Error::StringNul));
}

#[test]
fn every_error_message_is_terminated_and_uniquely_coded() {
    let reader_errors = [
        reader::Error::Truncated,
        reader::Error::LengthOverflow,
        reader::Error::NonCanonicalCompactSize,
        reader::Error::CompactSizeTooLarge(0),
        reader::Error::InvalidBool(0),
        reader::Error::InvalidPresence(0),
        reader::Error::StringTooLarge(0),
        reader::Error::BytesTooLarge(0),
        reader::Error::VecTooLarge(0),
        reader::Error::InvalidUtf8(String::from_utf8(vec![0xff]).unwrap_err()),
        reader::Error::StringNul,
    ];
    let decode_errors = [
        decode::Error::InvalidMagic,
        decode::Error::ReservedVersion,
        decode::Error::UnknownMessageType(0),
        decode::Error::ErrorStatusOnRequest,
        decode::Error::UnknownDescriptorForm(0),
        decode::Error::UnknownSignResponseKind(0),
        decode::Error::UnknownKeyKind(0),
        decode::Error::SignatureLength(0),
        decode::Error::GlobalInputIndex(0),
        decode::Error::ScanPathAndKey,
        decode::Error::NoScan,
    ];
    let get_info_errors = [
        get_info::Error::MaxAliasTooLarge(0),
        get_info::Error::FingerprintWhenNotReady,
    ];
    let encode_errors = [
        encode::Error::PathTooLong(0),
        encode::Error::PatchTooLarge(0),
        encode::Error::ReservedCapabilityBits(0),
        encode::Error::ErrorCodeOutOfRange(0),
        encode::Error::VecTooLarge(0),
        encode::Error::BytesTooLarge(0),
        encode::Error::StringTooLong { len: 0, max: 0 },
        encode::Error::StringNul,
        encode::Error::Unreachable,
        encode::Error::DefinedSignatureKind(0),
        encode::Error::ReservedNetworkBits(0),
        encode::Error::DefinedState(0),
    ];
    let signature_errors = [signature::Error::TaprootLength(0)];
    let sp_errors = [
        sp::Error::DuplicateShare,
        sp::Error::DuplicateProof,
        sp::Error::MissingProof,
        sp::Error::MissingShare,
    ];

    let mut infos = Vec::new();
    infos.extend(reader_errors.iter().map(reader::Error::info));
    infos.extend(decode_errors.iter().map(decode::Error::info));
    infos.extend(encode_errors.iter().map(encode::Error::info));
    infos.extend(sp_errors.iter().map(sp::Error::info));
    infos.extend(get_info_errors.iter().map(get_info::Error::info));
    infos.extend(signature_errors.iter().map(signature::Error::info));

    let mut codes = Vec::new();
    for info in &infos {
        let code = info.code;
        let message = info.message;
        assert!(message.ends_with('\0'), "{message} is not nul-terminated");
        assert!(message.is_ascii(), "{message} is not ascii");
        assert!(message.len() > 1, "empty message for code {code}");
        codes.push(code);
    }
    codes.sort_unstable();
    let mut unique = codes.clone();
    unique.dedup();
    assert_eq!(codes, unique, "error codes are not unique");

    assert_eq!(
        decode::Error::Read(reader::Error::Truncated).info(),
        reader::Error::Truncated.info()
    );
    assert_eq!(reader::Error::Truncated.to_string(), "truncated field");
}

mod sp_keys {
    use bitcoin::secp256k1;
    use bwk_qr_protocol::{
        decode, encode, encode_request, reader, request,
        types::{DerivationPath, SecretKey, SECRET_KEY_LEN},
        Message, Request,
    };

    use crate::{
        common::{sp_foreign_scan_keys, sp_keys, sp_keys_with, FOREIGN_SCAN_KEY},
        id,
    };

    // the scan key, then the absent POR, close a request with a foreign scan key
    const SCAN_KEY_TAIL_LEN: usize = SECRET_KEY_LEN + 1;

    fn verify_address_request(descriptor: request::DescriptorBody) -> Request {
        Request {
            id: id(),
            body: request::Body::VerifyAddress(request::VerifyAddress {
                descriptor_alias: "main".to_string(),
                derivation_path: DerivationPath(vec![]),
                address: None,
                descriptor: Some(descriptor),
                proof: None,
                shrincs_keys: None,
            }),
        }
    }

    #[test]
    fn register_descriptor_requests_round_trip() {
        for keys in [sp_keys(), sp_foreign_scan_keys()] {
            let request = Request {
                id: id(),
                body: request::Body::RegisterDescriptor(request::RegisterDescriptor {
                    descriptor_alias: "main".to_string(),
                    descriptor: Some(keys),
                }),
            };
            let bytes = encode_request(&request).unwrap();
            assert_eq!(decode(&bytes), Ok(Message::Request(request)));
        }
    }

    #[test]
    fn verify_address_requests_with_a_proof_round_trip() {
        for keys in [sp_keys(), sp_foreign_scan_keys()] {
            let mut verify = verify_address_request(keys);
            let request::Body::VerifyAddress(body) = &mut verify.body else {
                unreachable!()
            };
            body.proof = Some(vec![0x5a; 4]);
            let bytes = encode_request(&verify).unwrap();
            assert_eq!(bytes[bytes.len() - 6..], [1, 4, 0x5a, 0x5a, 0x5a, 0x5a]);
            assert_eq!(decode(&bytes), Ok(Message::Request(verify)));
        }
    }

    fn foreign_scan_request(key: [u8; SECRET_KEY_LEN]) -> Request {
        verify_address_request(sp_keys_with(request::Scan::Key(SecretKey(key))))
    }

    // a valid request with a foreign scan key, whose scan key bytes are then replaced
    fn foreign_scan_bytes(key: [u8; SECRET_KEY_LEN]) -> Vec<u8> {
        let mut bytes = encode_request(&verify_address_request(sp_foreign_scan_keys())).unwrap();
        let start = bytes.len() - SCAN_KEY_TAIL_LEN;
        bytes[start..start + SECRET_KEY_LEN].copy_from_slice(&key);
        bytes
    }

    #[test]
    fn encode_rejects_a_path_over_255_steps() {
        let request =
            verify_address_request(sp_keys_with(request::Scan::Path(DerivationPath(vec![
                0;
                256
            ]))));
        assert_eq!(
            encode_request(&request),
            Err(encode::Error::PathTooLong(256))
        );
    }

    #[test]
    fn decode_rejects_a_truncated_scan_path() {
        let bytes = encode_request(&verify_address_request(sp_keys())).unwrap();
        // drop the absent POR and SCAN_KEY bytes and the last byte of the scan path
        assert_eq!(
            decode(&bytes[..bytes.len() - 3]),
            Err(decode::Error::Read(reader::Error::Truncated))
        );
    }

    #[test]
    fn decode_rejects_both_a_scan_path_and_a_scan_key() {
        let bytes = encode_request(&verify_address_request(sp_keys())).unwrap();
        // replace the absent SCAN_KEY and POR with a present SCAN_KEY and an absent POR
        let mut both = bytes[..bytes.len() - 2].to_vec();
        both.push(1);
        both.extend_from_slice(&FOREIGN_SCAN_KEY);
        both.push(0);
        assert_eq!(decode(&both), Err(decode::Error::ScanPathAndKey));
    }

    #[test]
    fn decode_rejects_neither_a_scan_path_nor_a_scan_key() {
        let bytes = encode_request(&verify_address_request(sp_foreign_scan_keys())).unwrap();
        // turn the present SCAN_KEY into an absent one, followed by the absent POR
        let mut neither = bytes[..bytes.len() - SCAN_KEY_TAIL_LEN - 1].to_vec();
        neither.extend_from_slice(&[0, 0]);
        assert_eq!(neither[neither.len() - 3], 0, "SCAN_PATH is absent");
        assert_eq!(decode(&neither), Err(decode::Error::NoScan));
    }

    // the codec carries the scan key as opaque bytes, whatever they are
    #[test]
    fn any_scan_key_bytes_round_trip() {
        for key in [[0; SECRET_KEY_LEN], [0xff; SECRET_KEY_LEN]] {
            let bytes = foreign_scan_bytes(key);
            assert_eq!(encode_request(&foreign_scan_request(key)).unwrap(), bytes);
            assert_eq!(
                decode(&bytes),
                Ok(Message::Request(foreign_scan_request(key)))
            );
        }
    }

    #[test]
    fn a_scan_key_round_trips_through_bitcoin() {
        let key = secp256k1::SecretKey::from_slice(&FOREIGN_SCAN_KEY).unwrap();
        let wire = SecretKey::from(&key);
        assert_eq!(wire.0, FOREIGN_SCAN_KEY);
        assert_eq!(secp256k1::SecretKey::try_from(&wire), Ok(key));
    }

    #[test]
    fn debug_does_not_print_the_scan_key() {
        let printed = format!("{:?}", sp_foreign_scan_keys());
        assert!(printed.contains("SecretKey(\"[redacted]\")"), "{printed}");
        assert!(
            !printed.contains(&format!("{FOREIGN_SCAN_KEY:?}")),
            "{printed}"
        );
    }
}

#[cfg(feature = "bitcoin")]
mod extended_key {
    use bitcoin::{bip32, hex::DisplayHex, secp256k1::Secp256k1};
    use bwk_qr_protocol::types::{Error, ExtendedKey};

    use crate::common::{bitcoin_xpriv, bitcoin_xpub};

    const XPRIV_HEX: &str = "0488ade4000000000000000000873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d50800e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35";
    const XPUB_HEX: &str = "0488b21e000000000000000000873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d5080339a36013301597daef41fbe593a02cc513d0b55527ec2df1050e2e8ff49c85c2";

    #[test]
    fn the_xpriv_fixture_is_the_xpub_fixtures_private_key() {
        assert_eq!(
            bip32::Xpub::from_priv(&Secp256k1::new(), &bitcoin_xpriv()),
            bitcoin_xpub()
        );
    }

    #[test]
    fn xpriv_round_trips() {
        let key = ExtendedKey::from(&bitcoin_xpriv());
        assert_eq!(key.0.to_lower_hex_string(), XPRIV_HEX);
        assert_eq!(bip32::Xpriv::try_from(&key), Ok(bitcoin_xpriv()));
    }

    #[test]
    fn xpub_round_trips() {
        let key = ExtendedKey::from(&bitcoin_xpub());
        assert_eq!(key.0.to_lower_hex_string(), XPUB_HEX);
        assert_eq!(bip32::Xpub::try_from(&key), Ok(bitcoin_xpub()));
    }

    #[test]
    fn an_xpriv_is_not_read_as_an_xpub() {
        let key = ExtendedKey::from(&bitcoin_xpriv());
        assert_eq!(
            bip32::Xpub::try_from(&key),
            Err(Error::ExtendedKey(bip32::Error::UnknownVersion([
                0x04, 0x88, 0xad, 0xe4
            ])))
        );
    }

    #[test]
    fn an_xpub_is_not_read_as_an_xpriv() {
        let key = ExtendedKey::from(&bitcoin_xpub());
        assert_eq!(
            bip32::Xpriv::try_from(&key),
            Err(Error::ExtendedKey(bip32::Error::UnknownVersion([
                0x04, 0x88, 0xb2, 0x1e
            ])))
        );
    }
}

#[test]
fn musig_signatures_round_trip() {
    let mut entries = musig_pub_nonces();
    entries.extend(musig_partial_sigs());
    let response = signatures_response(entries);
    let bytes = encode_response(&response).unwrap();
    assert_eq!(decode(&bytes), Ok(Message::Response(response)));
}

#[test]
fn musig_leaf_hash_presence_must_be_zero_or_one() {
    let mut bytes = encode_response(&signatures_response(musig_pub_nonces())).unwrap();
    assert_eq!(bytes[FIRST_LEAF_HASH_PRESENCE_OFFSET], 0);
    bytes[FIRST_LEAF_HASH_PRESENCE_OFFSET] = 0x02;
    assert_eq!(
        decode(&bytes),
        Err(decode::Error::Read(reader::Error::InvalidPresence(0x02)))
    );
}

#[test]
fn truncated_musig_nonce_is_refused() {
    let bytes = encode_response(&signatures_response(musig_pub_nonces())).unwrap();
    assert_eq!(
        decode(&bytes[..bytes.len() - 1]),
        Err(decode::Error::Read(reader::Error::Truncated))
    );
}

#[test]
fn musig_session_error_code_round_trips() {
    assert_eq!(u8::from(response::Error::MusigSession), 0x0d);
    assert_eq!(response::Error::from(0x0d), response::Error::MusigSession);
    assert_eq!(
        encode_response(&error_response(response::Error::Unknown(0x0d))),
        Err(encode::Error::ErrorCodeOutOfRange(0x0d))
    );
    let response = error_response(response::Error::Unknown(0x0f));
    let bytes = encode_response(&response).unwrap();
    assert_eq!(decode(&bytes), Ok(Message::Response(response)));
}

#[test]
fn already_registered_error_code_round_trips() {
    assert_eq!(u8::from(response::Error::AlreadyRegistered), 0x0e);
    assert_eq!(
        response::Error::from(0x0e),
        response::Error::AlreadyRegistered
    );
    assert_eq!(
        encode_response(&error_response(response::Error::Unknown(0x0e))),
        Err(encode::Error::ErrorCodeOutOfRange(0x0e))
    );
}

fn tap_key_response() -> Response {
    signatures_response(vec![response::SignatureEntry::TapKey {
        input_index: 0,
        signature: vec![0x01; 64],
    }])
}

#[test]
fn decode_rejects_known_fields_overflowing_their_length() {
    let mut bytes = encode_response(&tap_key_response()).unwrap();
    let length = FIRST_ENTRY_OFFSET + ENTRY_HEADER_LEN - 1;
    assert_eq!(bytes[length], 0x41);
    // one byte short: the SIGNATURE no longer fits
    bytes[length] = 0x40;
    bytes.pop();
    assert_eq!(decode(&bytes), Err(decode::Error::SignatureLength(0x02)));
}

#[test]
fn decode_rejects_known_fields_short_of_their_length() {
    let mut bytes = encode_response(&tap_key_response()).unwrap();
    let length = FIRST_ENTRY_OFFSET + ENTRY_HEADER_LEN - 1;
    // one byte past the SIGNATURE that a tapkey entry does not hold
    bytes[length] = 0x42;
    bytes.push(0x00);
    assert_eq!(decode(&bytes), Err(decode::Error::SignatureLength(0x02)));
}

fn tap_key_entry(signature: Vec<u8>) -> response::SignatureEntry {
    response::SignatureEntry::TapKey {
        input_index: 0,
        signature,
    }
}

fn tap_script_entry(signature: Vec<u8>) -> response::SignatureEntry {
    response::SignatureEntry::TapScript {
        input_index: 0,
        xonly_public_key: [0x02; 32],
        tap_leaf_hash: [0x03; 32],
        signature,
    }
}

/// A one-entry Signing response whose taproot SIGNATURE is `len` bytes, built by hand
/// as the encoder refuses any length but 64 and 65.
fn taproot_signature_bytes(entry: response::SignatureEntry, len: usize) -> Vec<u8> {
    let mut bytes = encode_response(&signatures_response(vec![entry])).unwrap();
    // the entry ends with its 64-byte SIGNATURE, right after that SIGNATURE's LENGTH
    let signature = bytes.len() - SCHNORR_SIGNATURE_LEN;
    bytes.truncate(signature);
    bytes[signature - 1] = len as u8;
    bytes.resize(signature + len, 0x01);
    let length = FIRST_ENTRY_OFFSET + ENTRY_HEADER_LEN - 1;
    bytes[length] = (usize::from(bytes[length]) + len - SCHNORR_SIGNATURE_LEN) as u8;
    bytes
}

#[test]
fn taproot_signatures_of_64_or_65_bytes_round_trip() {
    for len in [64, 65] {
        for entry in [
            tap_key_entry(vec![0x01; len]),
            tap_script_entry(vec![0x01; len]),
        ] {
            let response = signatures_response(vec![entry]);
            let bytes = encode_response(&response).unwrap();
            assert_eq!(decode(&bytes), Ok(Message::Response(response)));
        }
    }
}

#[test]
fn taproot_signatures_of_another_length_are_rejected_in_both_directions() {
    for len in [0, 63, 66] {
        for entry in [
            tap_key_entry(vec![0x01; len]),
            tap_script_entry(vec![0x01; len]),
        ] {
            assert_eq!(
                encode_response(&signatures_response(vec![entry])),
                Err(encode::Error::Signature(signature::Error::TaprootLength(
                    len
                )))
            );
        }
        for entry in [
            tap_key_entry(vec![0x01; 64]),
            tap_script_entry(vec![0x01; 64]),
        ] {
            assert_eq!(
                decode(&taproot_signature_bytes(entry, len)),
                Err(decode::Error::Signature(signature::Error::TaprootLength(
                    len
                )))
            );
        }
    }
}

#[test]
fn ecdsa_signatures_are_not_bound_to_a_length() {
    let response = signatures_response(vec![response::SignatureEntry::Ecdsa {
        input_index: 0,
        public_key: xpub_key(),
        signature: vec![0x30; 9],
    }]);
    let bytes = encode_response(&response).unwrap();
    assert_eq!(decode(&bytes), Ok(Message::Response(response)));
}

#[test]
fn decode_keeps_an_unknown_kind_whatever_its_fields() {
    let mut bytes = encode_response(&tap_key_response()).unwrap();
    // the same entry under the reserved kind 0x00: 65 bytes no known kind would parse
    bytes[FIRST_ENTRY_OFFSET + 4] = 0x00;
    let mut fields = vec![0x40];
    fields.extend([0x01; 64]);
    assert_eq!(
        decode(&bytes),
        Ok(Message::Response(signatures_response(vec![
            response::SignatureEntry::Unknown {
                input_index: 0,
                kind: 0x00,
                fields,
            }
        ])))
    );
}

#[test]
fn encode_rejects_an_unknown_entry_of_a_defined_or_reserved_kind() {
    for kind in [0x00, 0x02, 0x07] {
        let response = signatures_response(vec![response::SignatureEntry::Unknown {
            input_index: 0,
            kind,
            fields: vec![],
        }]);
        assert_eq!(
            encode_response(&response),
            Err(encode::Error::DefinedSignatureKind(kind))
        );
    }
}

#[test]
fn silent_payment_entries_round_trip() {
    for entries in [sp_global_send(), sp_per_input_send()] {
        let response = signatures_response(entries);
        let bytes = encode_response(&response).unwrap();
        assert_eq!(decode(&bytes), Ok(Message::Response(response)));
    }
}

#[test]
fn a_global_entry_carries_input_index_zero() {
    let mut bytes = encode_response(&signatures_response(sp_global_send())).unwrap();
    let share = FIRST_ENTRY_OFFSET + 2 * TAP_KEY_ENTRY_LEN;
    assert_eq!(bytes[share..share + 5], [0, 0, 0, 0, 0x06]);
    bytes[share + 3] = 0x01;
    assert_eq!(decode(&bytes), Err(decode::Error::GlobalInputIndex(1)));
}

#[test]
fn decode_rejects_a_global_byte_outside_bool() {
    let mut bytes = encode_response(&signatures_response(sp_global_send())).unwrap();
    let global = FIRST_ENTRY_OFFSET + 2 * TAP_KEY_ENTRY_LEN + ENTRY_HEADER_LEN;
    assert_eq!(bytes[global], 0x01);
    bytes[global] = 0x02;
    assert_eq!(
        decode(&bytes),
        Err(decode::Error::Read(reader::Error::InvalidBool(0x02)))
    );
}

#[test]
fn a_share_without_its_proof_is_refused() {
    let scan = aggregate(0x02, 0x5a);
    let response = signatures_response(vec![sp_share(SpScope::Input(0), scan, 0xa0)]);
    assert_eq!(
        encode_response(&response),
        Err(encode::Error::Sp(sp::Error::MissingProof))
    );

    // a proof for another input does not cover the share of input 0
    let paired = signatures_response(vec![
        sp_share(SpScope::Input(0), scan, 0xa0),
        sp_proof(SpScope::Input(0), scan, 0xb0),
    ]);
    let mut bytes = encode_response(&paired).unwrap();
    let proof = FIRST_ENTRY_OFFSET + SP_SHARE_ENTRY_LEN;
    assert_eq!(bytes[proof..proof + 5], [0, 0, 0, 0, 0x07]);
    bytes[proof + 3] = 0x01;
    assert_eq!(
        decode(&bytes),
        Err(decode::Error::Sp(sp::Error::MissingProof))
    );
}

#[test]
fn a_global_proof_does_not_cover_a_per_input_share() {
    let scan = aggregate(0x02, 0x5a);
    let response = signatures_response(vec![
        sp_share(SpScope::Input(0), scan, 0xa0),
        sp_proof(SpScope::Global, scan, 0xb0),
    ]);
    assert_eq!(
        encode_response(&response),
        Err(encode::Error::Sp(sp::Error::MissingProof))
    );
}

#[test]
fn a_proof_without_its_share_is_refused() {
    let scan = aggregate(0x02, 0x5a);
    let response = signatures_response(vec![sp_proof(SpScope::Global, scan, 0xb0)]);
    assert_eq!(
        encode_response(&response),
        Err(encode::Error::Sp(sp::Error::MissingShare))
    );
}

#[test]
fn a_second_share_or_proof_for_a_scan_key_is_refused() {
    let scan = aggregate(0x02, 0x5a);
    let mut entries = sp_per_input_send();
    entries.push(sp_share(SpScope::Input(2), scan, 0xa3));
    assert_eq!(
        encode_response(&signatures_response(entries)),
        Err(encode::Error::Sp(sp::Error::DuplicateShare))
    );

    let mut entries = sp_per_input_send();
    entries.push(sp_proof(SpScope::Input(0), scan, 0xb3));
    assert_eq!(
        encode_response(&signatures_response(entries)),
        Err(encode::Error::Sp(sp::Error::DuplicateProof))
    );
}

mod get_info_response {
    use bwk_qr_protocol::{
        decode, encode, encode_request, encode_response, get_info, reader, request, response,
        types::Fingerprint, Message, Request, Response, MAX_DESCRIPTOR_ALIAS,
    };

    use crate::{id, HEADER_LEN};

    const VENDOR: &str = "bwk";
    const MODEL: &str = "bwk-signer";
    // VENDOR, MODEL (each a one-byte LENGTH and its text), VERSION and CAPABILITIES
    // come before STATE
    const STATE_OFFSET: usize = HEADER_LEN + 1 + VENDOR.len() + 1 + MODEL.len() + 8 + 4;
    const NETWORKS_OFFSET: usize = STATE_OFFSET + 1;
    // NETWORKS and MAX_MESSAGE come before MAX_ALIAS
    const MAX_ALIAS_OFFSET: usize = NETWORKS_OFFSET + 1 + 4;

    fn info(state: response::State, fingerprint: Option<Fingerprint>) -> response::Info {
        response::Info {
            vendor: VENDOR.to_string(),
            model: MODEL.to_string(),
            version: response::FirmwareVersion {
                major: 1,
                minor: 7,
                patch: 0x00ab_cdef,
                flag: response::ReleaseFlag::Stable,
            },
            capabilities: response::Capabilities(0x0000_001f),
            state,
            networks: response::Networks(response::Networks::SIGNET),
            max_message: 0x0001_0000,
            max_alias: MAX_DESCRIPTOR_ALIAS as u8,
            max_keys: 20,
            slots: 0xffff,
            fingerprint,
        }
    }

    fn info_response(info: response::Info) -> Response {
        Response {
            id: id(),
            body: response::Body::Info(info),
        }
    }

    fn ready() -> response::Info {
        info(
            response::State::Ready,
            Some(Fingerprint([0xde, 0xad, 0xbe, 0xef])),
        )
    }

    #[test]
    fn the_request_has_an_empty_body() {
        let request = Request {
            id: id(),
            body: request::Body::GetInfo,
        };
        let bytes = encode_request(&request).unwrap();
        assert_eq!(bytes.len(), HEADER_LEN);
        assert_eq!(decode(&bytes), Ok(Message::Request(request)));
    }

    #[test]
    fn every_state_round_trips() {
        for info in [
            ready(),
            info(response::State::Ready, None),
            info(response::State::Locked, None),
            info(response::State::Uninitialized, None),
            info(response::State::Unknown(0x03), None),
            info(response::State::Unknown(0xff), None),
        ] {
            let response = info_response(info);
            let bytes = encode_response(&response).unwrap();
            assert_eq!(decode(&bytes), Ok(Message::Response(response)));
        }
    }

    #[test]
    fn encode_rejects_a_fingerprint_when_not_ready() {
        for state in [
            response::State::Locked,
            response::State::Uninitialized,
            response::State::Unknown(0x03),
        ] {
            let response = info_response(info(state, Some(Fingerprint([1, 2, 3, 4]))));
            assert_eq!(
                encode_response(&response),
                Err(encode::Error::GetInfo(
                    get_info::Error::FingerprintWhenNotReady
                ))
            );
        }
    }

    #[test]
    fn decode_rejects_a_fingerprint_when_not_ready() {
        let mut bytes = encode_response(&info_response(ready())).unwrap();
        for state in [0x01, 0x02, 0x03] {
            bytes[STATE_OFFSET] = state;
            assert_eq!(
                decode(&bytes),
                Err(decode::Error::GetInfo(
                    get_info::Error::FingerprintWhenNotReady
                ))
            );
        }
    }

    #[test]
    fn encode_rejects_a_max_alias_above_the_alias_bound() {
        let mut info = ready();
        info.max_alias = MAX_DESCRIPTOR_ALIAS as u8 + 1;
        assert_eq!(
            encode_response(&info_response(info)),
            Err(encode::Error::GetInfo(get_info::Error::MaxAliasTooLarge(
                33
            )))
        );
    }

    #[test]
    fn decode_rejects_a_max_alias_above_the_alias_bound() {
        let mut bytes = encode_response(&info_response(ready())).unwrap();
        assert_eq!(bytes[MAX_ALIAS_OFFSET], 32);
        bytes[MAX_ALIAS_OFFSET] = 33;
        assert_eq!(
            decode(&bytes),
            Err(decode::Error::GetInfo(get_info::Error::MaxAliasTooLarge(
                33
            )))
        );
    }

    #[test]
    fn encode_rejects_reserved_network_bits() {
        for reserved in [0x01, 0x20] {
            let mut info = ready();
            info.networks = response::Networks(reserved | response::Networks::MAINNET);
            assert_eq!(
                encode_response(&info_response(info)),
                Err(encode::Error::ReservedNetworkBits(
                    reserved | response::Networks::MAINNET
                ))
            );
        }
    }

    #[test]
    fn decode_ignores_reserved_network_bits() {
        let mut bytes = encode_response(&info_response(ready())).unwrap();
        assert_eq!(bytes[NETWORKS_OFFSET], response::Networks::SIGNET);
        // SIGNET with bit 0 and bits 5 to 7, all reserved, set
        bytes[NETWORKS_OFFSET] = 0xe9;
        let mut expected = ready();
        expected.networks = response::Networks(0xe9);
        assert_eq!(
            decode(&bytes),
            Ok(Message::Response(info_response(expected)))
        );
    }

    #[test]
    fn encode_rejects_an_unknown_state_of_a_defined_value() {
        for value in [0x00, 0x01, 0x02] {
            let response = info_response(info(response::State::Unknown(value), None));
            assert_eq!(
                encode_response(&response),
                Err(encode::Error::DefinedState(value))
            );
        }
    }

    #[test]
    fn decode_rejects_an_invalid_fingerprint_presence() {
        let mut bytes = encode_response(&info_response(ready())).unwrap();
        let presence = bytes.len() - 5;
        assert_eq!(bytes[presence], 0x01);
        bytes[presence] = 0x02;
        assert_eq!(
            decode(&bytes),
            Err(decode::Error::Read(reader::Error::InvalidPresence(0x02)))
        );
    }
}

mod shrincs_keys {
    use bwk_qr_protocol::{
        decode, encode, encode_request, reader, request,
        types::{DerivationPath, Fingerprint, ShrincsKey},
        Message, Request,
    };

    use crate::id;

    fn verification(shrincs_keys: Option<Vec<request::ShrincsKeyEntry>>) -> Request {
        Request {
            id: id(),
            body: request::Body::VerifyAddress(request::VerifyAddress {
                descriptor_alias: "main".to_string(),
                derivation_path: DerivationPath(vec![0, 5]),
                address: None,
                descriptor: None,
                proof: None,
                shrincs_keys,
            }),
        }
    }

    fn entries() -> Vec<request::ShrincsKeyEntry> {
        vec![
            request::ShrincsKeyEntry {
                fingerprint: Fingerprint([1, 2, 3, 4]),
                derivation_path: DerivationPath(vec![0x8000_0057, 2, 0, 5]),
                key: ShrincsKey([0x15; 48]),
            },
            request::ShrincsKeyEntry {
                fingerprint: Fingerprint([5, 6, 7, 8]),
                derivation_path: DerivationPath(vec![]),
                key: ShrincsKey([0x16; 48]),
            },
        ]
    }

    // alias "main", DERIV 0/5, then ADDRESS, DESCRIPTOR and POR absent
    fn raw_verification(version: u8) -> Vec<u8> {
        let mut bytes = b"BIPXXX".to_vec();
        bytes.extend_from_slice(&[version, 0x04]);
        bytes.extend_from_slice(&id().0);
        bytes.push(4);
        bytes.extend_from_slice(b"main");
        bytes.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0]);
        bytes
    }

    fn raw_entries(entries: &[request::ShrincsKeyEntry]) -> Vec<u8> {
        let mut bytes = vec![1, entries.len() as u8];
        for entry in entries {
            bytes.extend_from_slice(&entry.fingerprint.0);
            bytes.push(entry.derivation_path.0.len() as u8);
            for child in &entry.derivation_path.0 {
                bytes.extend_from_slice(&child.to_be_bytes());
            }
            bytes.extend_from_slice(&entry.key.0);
        }
        bytes
    }

    #[test]
    fn shrincs_keys_round_trip_at_version_two() {
        for entries in [entries(), vec![]] {
            let request = verification(Some(entries.clone()));
            let bytes = encode_request(&request).unwrap();
            assert_eq!(bytes, [raw_verification(2), raw_entries(&entries)].concat());
            assert_eq!(decode(&bytes).unwrap(), Message::Request(request));
        }
    }

    #[test]
    fn verification_without_shrincs_keys_stays_version_one() {
        let request = verification(None);
        let bytes = encode_request(&request).unwrap();
        assert_eq!(bytes, raw_verification(1));
        assert_eq!(decode(&bytes).unwrap(), Message::Request(request));
    }

    #[test]
    fn version_one_has_no_shrincs_keys() {
        let bytes = [raw_verification(1), raw_entries(&entries())].concat();
        assert_eq!(
            decode(&bytes).unwrap(),
            Message::Request(verification(None))
        );
    }

    #[test]
    fn version_two_reads_shrincs_keys_absent_or_followed_by_newer_fields() {
        let bytes = [raw_verification(2), vec![0]].concat();
        assert_eq!(
            decode(&bytes).unwrap(),
            Message::Request(verification(None))
        );
        let bytes = [raw_verification(3), raw_entries(&entries()), vec![0xaa]].concat();
        assert_eq!(
            decode(&bytes).unwrap(),
            Message::Request(verification(Some(entries())))
        );
    }

    #[test]
    fn version_two_rejects_missing_or_invalid_shrincs_keys() {
        assert_eq!(
            decode(&raw_verification(2)),
            Err(decode::Error::Read(reader::Error::Truncated))
        );
        assert_eq!(
            decode(&[raw_verification(2), vec![2]].concat()),
            Err(decode::Error::Read(reader::Error::InvalidPresence(2)))
        );
        let bytes = [raw_verification(2), raw_entries(&entries())].concat();
        for end in raw_verification(2).len()..bytes.len() {
            assert_eq!(
                decode(&bytes[..end]),
                Err(decode::Error::Read(reader::Error::Truncated)),
                "truncated at {end}"
            );
        }
    }

    #[test]
    fn encode_rejects_a_shrincs_key_path_over_255_steps() {
        let mut entries = entries();
        entries[0].derivation_path = DerivationPath(vec![0; 256]);
        assert_eq!(
            encode_request(&verification(Some(entries))),
            Err(encode::Error::PathTooLong(256))
        );
    }
}
