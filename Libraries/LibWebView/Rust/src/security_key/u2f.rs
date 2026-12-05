/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

//! CTAP1 / FIDO U2F over CTAPHID_MSG, for security keys that only implement the U2F protocol:
//! <https://fidoalliance.org/specs/fido-u2f-v1.2-ps-20170411/fido-u2f-raw-message-formats-v1.2-ps-20170411.html>
//! and <https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html#ctap1-interoperability>.

use super::ctap::{
    AUTHENTICATOR_DATA_FLAG_ATTESTED_CREDENTIAL_DATA_INCLUDED, AUTHENTICATOR_DATA_FLAG_USER_PRESENT, Assertion,
    Attestation, AttestationConveyancePreference, COSE_ALGORITHM_ES256, MakeCredentialRequest, Request,
    ResidentKeyRequirement, SecurityKeyError, UserVerificationRequirement,
};
use super::ctaphid::{self, Channel, ChannelError};
use super::Host;
use crate::cbor::{self, Value};
use libcrypto_rust::{ShaHashKind, ec_export_der, ec_key_from_coordinates, sha_digest};

pub const INS_REGISTER: u8 = 0x01;
pub const INS_AUTHENTICATE: u8 = 0x02;

pub const P1_ENFORCE_USER_PRESENCE_AND_SIGN: u8 = 0x03;
pub const P1_CHECK_ONLY: u8 = 0x07;

pub const SW_NO_ERROR: u16 = 0x9000;
pub const SW_CONDITIONS_NOT_SATISFIED: u16 = 0x6985;
pub const SW_WRONG_DATA: u16 = 0x6a80;

/// How often a U2F key is polled while waiting for the user to touch it.
pub const POLL_INTERVAL_IN_MILLISECONDS: u64 = 200;

/// Encodes an extended-length ISO 7816-4 command APDU for CTAPHID_MSG.
pub fn encode_apdu(ins: u8, p1: u8, p2: u8, data: &[u8]) -> Option<Vec<u8>> {
    let data_len = u16::try_from(data.len()).ok()?;
    let mut apdu = Vec::with_capacity(7 + data.len() + 2);
    apdu.push(0x00); // CLA
    apdu.push(ins);
    apdu.push(p1);
    apdu.push(p2);
    if data.is_empty() {
        apdu.extend_from_slice(&[0x00, 0x00, 0x00]); // Le = 65536
    } else {
        apdu.push(0x00); // Extended Lc indicator
        apdu.extend_from_slice(&data_len.to_be_bytes());
        apdu.extend_from_slice(data);
        apdu.extend_from_slice(&[0x00, 0x00]); // Extended Le = 65536
    }
    Some(apdu)
}

/// Parses a CTAPHID_MSG response APDU into `(response_data, status_word)`.
pub fn parse_apdu_response(message: &ctaphid::Message) -> Option<(&[u8], u16)> {
    if message.command != ctaphid::COMMAND_MSG || message.payload.len() < 2 {
        return None;
    }
    let split = message.payload.len() - 2;
    let sw = u16::from_be_bytes([message.payload[split], message.payload[split + 1]]);
    Some((&message.payload[..split], sw))
}

pub fn send_apdu(channel: &mut Channel, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Result<(), ChannelError> {
    let apdu = encode_apdu(ins, p1, p2, data).ok_or(ChannelError::MessageTooLong)?;
    channel.send(ctaphid::COMMAND_MSG, &apdu)
}

/// Sends a U2F APDU and waits synchronously for an immediate response (such as `check-only`).
pub fn transact_apdu(
    channel: &mut Channel,
    host: &mut dyn Host,
    ins: u8,
    p1: u8,
    p2: u8,
    data: &[u8],
) -> Result<(Vec<u8>, u16), ChannelError> {
    send_apdu(channel, ins, p1, p2, data)?;
    let deadline = host.now_in_milliseconds() + ctaphid::DEVICE_ANSWER_TIMEOUT_IN_MILLISECONDS;
    while host.now_in_milliseconds() < deadline {
        if let Some(message) = channel.poll(ctaphid::POLL_INTERVAL_IN_MILLISECONDS)? {
            let (payload, sw) = parse_apdu_response(&message).ok_or(ChannelError::Device)?;
            return Ok((payload.to_vec(), sw));
        }
    }
    Err(ChannelError::NoAnswer)
}

fn sha256(bytes: &[u8]) -> Result<Vec<u8>, SecurityKeyError> {
    sha_digest(ShaHashKind::Sha256, bytes).map_err(|_| SecurityKeyError::Failed)
}

/// Returns the byte length of a single ASN.1 DER TLV item starting at `bytes[0]`, or `None` if malformed.
fn der_element_length(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 2 || bytes[0] != 0x30 {
        return None;
    }
    let length_byte = bytes[1];
    let (header_len, content_len) = if length_byte & 0x80 == 0 {
        (2usize, usize::from(length_byte))
    } else {
        let count = usize::from(length_byte & 0x7f);
        if count == 0 || count > 4 || bytes.len() < 2 + count {
            return None;
        }
        let mut len = 0usize;
        for &byte in &bytes[2..2 + count] {
            len = (len << 8) | usize::from(byte);
        }
        (2 + count, len)
    };
    let total = header_len.checked_add(content_len)?;
    (total <= bytes.len()).then_some(total)
}

/// Converts a U2F registration response into a WebAuthn [`Attestation`].
/// <https://w3c.github.io/webauthn/#sctn-fido-u2f-attestation>
pub fn parse_register_response(data: &[u8], request: &MakeCredentialRequest) -> Option<Attestation> {
    // 0x05 (1) || 0x04 || x (32) || y (32) || keyHandleLen (1) || keyHandle (L) || cert (DER) || sig (DER)
    if data.len() < 67 || data[0] != 0x05 || data[1] != 0x04 {
        return None;
    }
    let x = &data[2..34];
    let y = &data[34..66];
    let key_handle_len = usize::from(data[66]);
    if key_handle_len == 0 {
        return None;
    }
    let rest = data.get(67..)?;
    let (credential_id, cert_and_sig) = rest.split_at_checked(key_handle_len)?;

    let cert_len = der_element_length(cert_and_sig)?;
    let (cert_der, signature) = cert_and_sig.split_at(cert_len);
    if signature.is_empty() {
        return None;
    }

    // Validate the P-256 public key and export its SubjectPublicKeyInfo DER bytes.
    let public_key = ec_key_from_coordinates(x, y, None).and_then(|key| ec_export_der(&key).ok())?;

    let rp_id_hash = sha_digest(ShaHashKind::Sha256, request.rp_id.as_bytes()).ok()?;
    let cose_public_key = cbor::encode(&Value::Map(vec![
        (Value::Integer(1), Value::Integer(2)),
        (Value::Integer(3), Value::Integer(COSE_ALGORITHM_ES256)),
        (Value::Integer(-1), Value::Integer(1)),
        (Value::Integer(-2), Value::Bytes(x.to_vec())),
        (Value::Integer(-3), Value::Bytes(y.to_vec())),
    ]));

    let mut authenticator_data = Vec::with_capacity(37 + 16 + 2 + credential_id.len() + cose_public_key.len());
    authenticator_data.extend_from_slice(&rp_id_hash);
    authenticator_data
        .push(AUTHENTICATOR_DATA_FLAG_USER_PRESENT | AUTHENTICATOR_DATA_FLAG_ATTESTED_CREDENTIAL_DATA_INCLUDED);
    authenticator_data.extend_from_slice(&[0; 4]); // signCount = 0
    authenticator_data.extend_from_slice(&[0; 16]); // U2F AAGUID is 16 zero bytes
    authenticator_data.extend_from_slice(&(u16::try_from(credential_id.len()).ok()?).to_be_bytes());
    authenticator_data.extend_from_slice(credential_id);
    authenticator_data.extend_from_slice(&cose_public_key);

    let convey_attestation =
        request.attestation != AttestationConveyancePreference::None && request.user_consented_to_attestation;
    let attestation_object = if convey_attestation {
        cbor::encode(&Value::Map(vec![
            (Value::from("fmt"), Value::from("fido-u2f")),
            (
                Value::from("attStmt"),
                Value::Map(vec![
                    (Value::from("x5c"), Value::Array(vec![Value::Bytes(cert_der.to_vec())])),
                    (Value::from("sig"), Value::Bytes(signature.to_vec())),
                ]),
            ),
            (Value::from("authData"), Value::Bytes(authenticator_data.clone())),
        ]))
    } else {
        cbor::encode(&Value::Map(vec![
            (Value::from("fmt"), Value::from("none")),
            (Value::from("attStmt"), Value::Map(Vec::new())),
            (Value::from("authData"), Value::Bytes(authenticator_data.clone())),
        ]))
    };

    Some(Attestation {
        credential_id: credential_id.to_vec(),
        authenticator_data,
        attestation_object,
        public_key: Some(public_key),
        public_key_algorithm: i32::try_from(COSE_ALGORITHM_ES256).ok()?,
        is_resident_key: false,
    })
}

/// Converts a U2F authentication response into a WebAuthn [`Assertion`].
pub fn parse_authenticate_response(data: &[u8], rp_id: &str, credential_id: Vec<u8>) -> Option<Assertion> {
    // userPresence (1) || counter (4) || signature (DER)
    if data.len() <= 5 || data[0] & AUTHENTICATOR_DATA_FLAG_USER_PRESENT == 0 {
        return None;
    }
    let rp_id_hash = sha_digest(ShaHashKind::Sha256, rp_id.as_bytes()).ok()?;
    let mut authenticator_data = Vec::with_capacity(37);
    authenticator_data.extend_from_slice(&rp_id_hash);
    authenticator_data.push(data[0] & AUTHENTICATOR_DATA_FLAG_USER_PRESENT);
    authenticator_data.extend_from_slice(&data[1..5]);

    Some(Assertion {
        credential_id,
        authenticator_data,
        signature: data[5..].to_vec(),
        user_handle: None,
        user_name: String::new(),
        user_display_name: String::new(),
    })
}

/// A prepared CTAP1/U2F operation waiting for user touch on a U2F-only security key.
pub enum Operation {
    /// Register a new credential using U2F_REGISTER.
    Register { challenge_and_app: Vec<u8> },
    /// An excluded credential was found on this key; wait for user touch via a bogus U2F_REGISTER before
    /// returning `CredentialExcluded` (so credential presence is not revealed without user interaction).
    ExcludedCredential { bogus_challenge_and_app: Vec<u8> },
    /// Sign an assertion for a matching credential in `allow_credential_ids`.
    Authenticate {
        credential_id: Vec<u8>,
        request_data: Vec<u8>,
    },
}

fn check_only_payload(client_data_hash: &[u8], rp_id_hash: &[u8], credential_id: &[u8]) -> Option<Vec<u8>> {
    if client_data_hash.len() != 32 || rp_id_hash.len() != 32 {
        return None;
    }
    let key_handle_len = u8::try_from(credential_id.len()).ok()?;
    let mut data = Vec::with_capacity(65 + credential_id.len());
    data.extend_from_slice(client_data_hash);
    data.extend_from_slice(rp_id_hash);
    data.push(key_handle_len);
    data.extend_from_slice(credential_id);
    Some(data)
}

impl Operation {
    /// Validates request compatibility with U2F, runs any `check-only` credential probes, and prepares the APDU
    /// to poll while waiting for user touch.
    pub fn prepare(channel: &mut Channel, host: &mut dyn Host, request: &Request) -> Result<Self, SecurityKeyError> {
        let rp_id_hash = sha256(request.rp_id().as_bytes())?;
        let client_data_hash = request.client_data_hash();
        if client_data_hash.len() != 32 {
            return Err(SecurityKeyError::Failed);
        }

        match request {
            Request::MakeCredential(make) => {
                // U2F keys cannot store discoverable credentials, cannot perform user verification, and only create
                // ES256 (P-256) credentials.
                if make.resident_key == ResidentKeyRequirement::Required
                    || make.user_verification == UserVerificationRequirement::Required
                    || !make
                        .public_key_algorithms
                        .iter()
                        .any(|algorithm| i64::from(*algorithm) == COSE_ALGORITHM_ES256)
                {
                    return Err(SecurityKeyError::NotSupported);
                }

                for excluded_id in &make.exclude_credential_ids {
                    if host.is_cancelled() {
                        return Err(SecurityKeyError::Failed);
                    }
                    let Some(payload) = check_only_payload(client_data_hash, &rp_id_hash, excluded_id) else {
                        continue;
                    };
                    let (_, sw) = transact_apdu(channel, host, INS_AUTHENTICATE, P1_CHECK_ONLY, 0x00, &payload)
                        .map_err(|_| SecurityKeyError::Failed)?;
                    if sw == SW_CONDITIONS_NOT_SATISFIED {
                        // The key recognizes an excluded credential; wait for touch with a bogus register command.
                        return Ok(Self::ExcludedCredential {
                            bogus_challenge_and_app: vec![0x42; 64],
                        });
                    }
                }

                let mut challenge_and_app = Vec::with_capacity(64);
                challenge_and_app.extend_from_slice(client_data_hash);
                challenge_and_app.extend_from_slice(&rp_id_hash);
                Ok(Self::Register { challenge_and_app })
            }
            Request::GetAssertion(get) => {
                if get.user_verification == UserVerificationRequirement::Required {
                    return Err(SecurityKeyError::NotSupported);
                }
                if get.allow_credential_ids.is_empty() {
                    return Err(SecurityKeyError::NoCredentials);
                }

                for allowed_id in &get.allow_credential_ids {
                    if host.is_cancelled() {
                        return Err(SecurityKeyError::Failed);
                    }
                    let Some(payload) = check_only_payload(client_data_hash, &rp_id_hash, allowed_id) else {
                        continue;
                    };
                    let (_, sw) = transact_apdu(channel, host, INS_AUTHENTICATE, P1_CHECK_ONLY, 0x00, &payload)
                        .map_err(|_| SecurityKeyError::Failed)?;
                    if sw == SW_CONDITIONS_NOT_SATISFIED {
                        return Ok(Self::Authenticate {
                            credential_id: allowed_id.clone(),
                            request_data: payload,
                        });
                    }
                }

                Err(SecurityKeyError::NoCredentials)
            }
        }
    }

    /// Sends one U2F command APDU to test/obtain user presence.
    pub fn send(&self, channel: &mut Channel) -> Result<(), ChannelError> {
        match self {
            Self::Register { challenge_and_app } => send_apdu(channel, INS_REGISTER, 0x00, 0x00, challenge_and_app),
            Self::ExcludedCredential {
                bogus_challenge_and_app,
            } => send_apdu(channel, INS_REGISTER, 0x00, 0x00, bogus_challenge_and_app),
            Self::Authenticate { request_data, .. } => {
                send_apdu(channel, INS_AUTHENTICATE, P1_ENFORCE_USER_PRESENCE_AND_SIGN, 0x00, request_data)
            }
        }
    }
}
