/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

//! One request to the security keys that are connected, or that the user connects while it waits. The request goes to
//! all of them, and the key that the user touches answers it.

use super::ctap::{
    self, Assertion, Attestation, HasPin, KeyInfo, ProbeOutcome, Request, Response, SecurityKeyError, parse_assertion,
    parse_attestation, status,
};
use super::ctaphid::{self, Channel, POLL_INTERVAL_IN_MILLISECONDS};
use super::u2f;
use super::{HidDevice, Host, Secret};
use crate::cbor::Value;
use std::collections::{HashMap, HashSet};

const ENUMERATION_INTERVAL_IN_MILLISECONDS: u64 = 500;
/// A device that did not answer in time when it was connected a moment ago gets a few more tries.
const MAXIMUM_ATTEMPTS_TO_OPEN_A_DEVICE: u8 = 3;

/// The PIN that the user gave for one key. No other key gets it: another key would count it as a wrong PIN, and a
/// device that only looks like a key would learn about it.
pub struct Pin {
    pub bytes: Secret,
    pub device_id: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Attestation(Attestation),
    /// The assertions of all the credentials of the key that fit the request.
    Assertions(Vec<Assertion>),
    Failed {
        error: SecurityKeyError,
        /// The key that the user chose, when it needs its PIN, needs a new PIN set, or did not take the PIN.
        device_that_wants_pin: Option<u64>,
    },
    Cancelled,
}

impl Outcome {
    fn failure(error: SecurityKeyError, device_id: u64) -> Self {
        let is_about_pin = matches!(
            error,
            SecurityKeyError::PinRequired | SecurityKeyError::PinNotSet | SecurityKeyError::PinInvalid
        );
        Self::Failed {
            error,
            device_that_wants_pin: is_about_pin.then_some(device_id),
        }
    }
}

/// What a CTAP2 key that got a command answers when the user touches it.
#[derive(Clone, Copy)]
enum Waiting {
    /// The request itself.
    ForRequest { is_resident_key: bool },
    /// The request with a pinUvAuthParam of zero length. A key that gets it waits for a touch, and then answers that
    /// the PIN is not valid or not set. The touch chooses the key, and the client then asks the user for its PIN.
    ToBeChosen,
    /// The next assertion of the key that the user chose, which has this many more after it. The key gives it
    /// without the user, so it has until the deadline.
    ForNextAssertion { remaining: i64, deadline: u64 },
}

type CredentialBatch = Vec<Vec<u8>>;

#[derive(Default)]
struct ResolvedCredentialBatches {
    selected: Option<CredentialBatch>,
    fallback: Vec<CredentialBatch>,
}

enum KeyProtocol {
    Ctap2 {
        info: KeyInfo,
        waiting: Waiting,
        /// Whether the key said that it needs a user verification for the request, though the request and what the key
        /// says about itself do not call for one.
        needs_user_verification: bool,
        /// When a credential list was filtered or batched, the specific list sent to the key.
        sent_credential_batch: Option<CredentialBatch>,
        /// Remaining batches to try sequentially if the key does not support silent `up: false` probing.
        fallback_batches: Vec<CredentialBatch>,
    },
    U2f {
        operation: u2f::Operation,
        /// Next timestamp at which to send a U2F poll APDU, or `None` while awaiting the reply to the last send.
        next_poll_at: Option<u64>,
    },
}

struct Key {
    channel: Channel,
    protocol: KeyProtocol,
}

/// What became of a device that the session opened.
enum Opened {
    Ctap2(Channel, KeyInfo),
    U2f(Channel),
    /// The device has no part in the session.
    NotAKey,
    /// The device did not answer. It can be one that the user connected a moment ago.
    NoAnswer,
}

/// Why a key that left the session gave no credential.
#[derive(Clone, Copy)]
struct Refusal {
    error: SecurityKeyError,
    device_id: u64,
}

pub struct Session<'a> {
    request: &'a Request,
    pin: Option<&'a Pin>,
    host: &'a mut dyn Host,
    known_device_ids: HashSet<u64>,
    /// The keys that got no request because the user gave the PIN of another key.
    device_ids_left_out_for_the_pin: HashSet<u64>,
    /// Whether keys that were left out are new to the session again, and no enumeration came after that yet.
    has_devices_to_take_in_again: bool,
    attempts_to_open: HashMap<u64, u8>,
    /// The keys that wait for the user.
    keys: Vec<Key>,
    assertions: Vec<Assertion>,
    /// What to tell the user when no key is left to wait for.
    refusal: Option<Refusal>,
    /// Whether the user chose a key with a touch. No other key gets the request after that.
    has_chosen_key: bool,
    /// Whether one device is connected, which is then the key that the user means.
    is_only_device: bool,
    /// Whether the key that the PIN is for is connected. A key that was connected again is another device, so the PIN
    /// that the user gave for it before is for no key that is there. The session then goes on as one without a PIN,
    /// and asks for it again.
    is_pin_usable: bool,
}

impl<'a> Session<'a> {
    pub fn new(request: &'a Request, pin: Option<&'a Pin>, host: &'a mut dyn Host) -> Self {
        Self {
            request,
            pin,
            host,
            known_device_ids: HashSet::new(),
            device_ids_left_out_for_the_pin: HashSet::new(),
            has_devices_to_take_in_again: false,
            attempts_to_open: HashMap::new(),
            keys: Vec::new(),
            assertions: Vec::new(),
            refusal: None,
            has_chosen_key: false,
            is_only_device: false,
            is_pin_usable: false,
        }
    }

    pub fn run(mut self) -> Outcome {
        let mut last_enumeration: Option<u64> = None;
        while !self.host.is_cancelled() {
            let now = self.host.now_in_milliseconds();
            let is_time_to_enumerate =
                last_enumeration.is_none_or(|last| now.saturating_sub(last) >= ENUMERATION_INTERVAL_IN_MILLISECONDS);
            if !self.has_chosen_key && is_time_to_enumerate {
                last_enumeration = Some(now);
                if let Some(outcome) = self.take_in_new_devices() {
                    return outcome;
                }
            }

            if self.keys.is_empty() {
                // NB: No key waits, so the key of the PIN does not either, and the keys that were left out for it get
                //     the request before the session ends for what another key said.
                if !self.device_ids_left_out_for_the_pin.is_empty() {
                    self.take_in_devices_left_out_for_the_pin();
                }
                // NB: The next enumeration takes those keys in, at the time that it is due.
                if self.has_devices_to_take_in_again && !self.has_chosen_key {
                    self.host.sleep(POLL_INTERVAL_IN_MILLISECONDS);
                    continue;
                }
                // NB: A key that cannot answer the request ends the session when no other key is there to wait for.
                if let Some(refusal) = self.refusal {
                    return Outcome::failure(refusal.error, refusal.device_id);
                }
                // NB: The key that the user chose is gone.
                if self.has_chosen_key {
                    return Outcome::Failed {
                        error: SecurityKeyError::Failed,
                        device_that_wants_pin: None,
                    };
                }
                self.host.sleep(POLL_INTERVAL_IN_MILLISECONDS);
                continue;
            }

            let mut index = 0;
            let mut polled_any_channel = false;
            while index < self.keys.len() {
                // For a U2F key waiting between touch polls, re-send once its interval has elapsed.
                let now = self.host.now_in_milliseconds();
                let u2f_send_failed = {
                    let key = &mut self.keys[index];
                    if let KeyProtocol::U2f {
                        operation,
                        next_poll_at,
                    } = &mut key.protocol
                        && let Some(due_at) = *next_poll_at
                    {
                        if now < due_at {
                            index += 1;
                            continue;
                        }
                        if operation.send(&mut key.channel).is_err() {
                            true
                        } else {
                            *next_poll_at = None;
                            false
                        }
                    } else {
                        false
                    }
                };
                if u2f_send_failed {
                    let key = self.keys.remove(index);
                    self.known_device_ids.remove(&key.channel.device_id());
                    continue;
                }

                polled_any_channel = true;
                let message = match self.keys[index].channel.poll(POLL_INTERVAL_IN_MILLISECONDS) {
                    Ok(Some(message)) => message,
                    Ok(None) => {
                        if let KeyProtocol::Ctap2 {
                            waiting: Waiting::ForNextAssertion { deadline, .. },
                            ..
                        } = self.keys[index].protocol
                            && self.host.now_in_milliseconds() >= deadline
                        {
                            let device_id = self.keys[index].channel.device_id();
                            self.cancel_all_keys();
                            return Outcome::failure(SecurityKeyError::Failed, device_id);
                        }
                        index += 1;
                        continue;
                    }
                    Err(_) => {
                        // NB: The user can connect the key again, so that it is gone is no error of the session.
                        let key = self.keys.remove(index);
                        self.known_device_ids.remove(&key.channel.device_id());
                        continue;
                    }
                };
                // NB: A ceremony that ended while the key answered sends the key no more commands.
                if self.host.is_cancelled() {
                    break;
                }
                let outcome = match self.keys[index].protocol {
                    KeyProtocol::Ctap2 { .. } => match ctap::parse_response(&message) {
                        Some(response) => self.handle_ctap2_response(index, &response),
                        None => self.remove_key(index, SecurityKeyError::Failed),
                    },
                    KeyProtocol::U2f { .. } => self.handle_u2f_message(index, &message),
                };
                if let Some(outcome) = outcome {
                    return outcome;
                }
            }

            if !polled_any_channel {
                self.host.sleep(POLL_INTERVAL_IN_MILLISECONDS);
            }
        }

        self.cancel_all_keys();
        Outcome::Cancelled
    }

    fn usable_pin(&self) -> Option<&'a Pin> {
        self.pin.filter(|_| self.is_pin_usable)
    }

    /// Makes the keys that were left out for the PIN of another key new to the session, for when that key is gone.
    fn take_in_devices_left_out_for_the_pin(&mut self) {
        self.is_pin_usable = false;
        for device_id in self.device_ids_left_out_for_the_pin.drain() {
            self.known_device_ids.remove(&device_id);
            self.has_devices_to_take_in_again = true;
        }
    }

    fn cancel_all_keys(&mut self) {
        for key in &mut self.keys {
            if matches!(key.protocol, KeyProtocol::Ctap2 { .. }) {
                key.channel.cancel();
            }
        }
    }

    /// Gives the request to the devices that were connected since the last time. This ends the session when the key
    /// that the user gave the PIN for refuses the request.
    fn take_in_new_devices(&mut self) -> Option<Outcome> {
        if !self.is_pin_usable {
            self.take_in_devices_left_out_for_the_pin();
        }
        let new_devices = self.host.open_new_devices(&self.known_device_ids);
        self.has_devices_to_take_in_again = false;
        self.is_only_device = self.known_device_ids.len() + new_devices.len() == 1;
        // NB: The PIN is of use while its key has the request, or is about to get it. A device with the ID of that
        //     key that the session could not open, or that is no key, is nothing to wait for.
        self.is_pin_usable = self.pin.is_some_and(|pin| {
            self.keys.iter().any(|key| key.channel.device_id() == pin.device_id)
                || new_devices.iter().any(|device| device.id() == pin.device_id)
        });

        for device in new_devices {
            // NB: Opening a device takes time, and a ceremony that ended has no use for another device.
            if self.host.is_cancelled() {
                return None;
            }
            let device_id = device.id();
            self.known_device_ids.insert(device_id);
            let mut key = match self.open(device) {
                Opened::Ctap2(channel, info) => Key {
                    channel,
                    protocol: KeyProtocol::Ctap2 {
                        info,
                        waiting: Waiting::ToBeChosen,
                        needs_user_verification: false,
                        sent_credential_batch: None,
                        fallback_batches: Vec::new(),
                    },
                },
                Opened::U2f(mut channel) => match u2f::Operation::prepare(&mut channel, self.host, self.request) {
                    Ok(operation) => {
                        if self.host.is_cancelled() {
                            return None;
                        }
                        if operation.send(&mut channel).is_err() {
                            if let Some(outcome) = self.refuse(SecurityKeyError::Failed, device_id) {
                                return Some(outcome);
                            }
                            continue;
                        }
                        self.keys.push(Key {
                            channel,
                            protocol: KeyProtocol::U2f {
                                operation,
                                next_poll_at: None,
                            },
                        });
                        continue;
                    }
                    Err(error) => {
                        if let Some(outcome) = self.refuse(error, device_id) {
                            return Some(outcome);
                        }
                        continue;
                    }
                },
                Opened::NotAKey => continue,
                Opened::NoAnswer => {
                    let attempts = self.attempts_to_open.entry(device_id).or_default();
                    *attempts += 1;
                    if *attempts < MAXIMUM_ATTEMPTS_TO_OPEN_A_DEVICE {
                        self.known_device_ids.remove(&device_id);
                    }
                    continue;
                }
            };
            match self.offer_request(&mut key) {
                Ok(true) => self.keys.push(key),
                Ok(false) => {}
                Err(error) => {
                    if let Some(outcome) = self.refuse(error, device_id) {
                        return Some(outcome);
                    }
                }
            }
        }
        None
    }

    fn open(&mut self, device: Box<dyn HidDevice>) -> Opened {
        let Ok(mut channel) = Channel::open(device, self.host) else {
            return Opened::NoAnswer;
        };
        if channel.supports_cbor() {
            let Ok(info) = ctap::get_info(&mut channel, self.host) else {
                return Opened::NoAnswer;
            };
            if info.is_ctap2 {
                return Opened::Ctap2(channel, info);
            }
            if info.is_u2f && channel.supports_msg() {
                return Opened::U2f(channel);
            }
            return Opened::NotAKey;
        }
        if channel.supports_msg() {
            return Opened::U2f(channel);
        }
        Opened::NotAKey
    }

    /// Resolves a potentially oversized excludeList or allowList into a single batch that fits the key's
    /// `maxCredentialCountInList`, `maxCredentialIdLength`, and `maxMsgSize` limits, probing silently with
    /// `up: false` when multiple batches are needed.
    fn resolve_credential_batch(
        &mut self,
        channel: &mut Channel,
        info: &KeyInfo,
        base_command_size: usize,
        pin_uv_auth: Option<(&[u8], super::pin_protocol::Version)>,
    ) -> Result<ResolvedCredentialBatches, SecurityKeyError> {
        let full_list = self.request.credential_list();
        if full_list.is_empty() {
            return Ok(ResolvedCredentialBatches::default());
        }

        let mut batches = ctap::batch_credential_ids(full_list, info, base_command_size);
        if batches.is_empty() {
            // Every credential ID exceeded maxCredentialIdLength for this authenticator.
            return match self.request {
                Request::MakeCredential(_) => Ok(ResolvedCredentialBatches {
                    selected: Some(Vec::new()),
                    fallback: Vec::new(),
                }),
                Request::GetAssertion(_) => Err(SecurityKeyError::NoCredentials),
            };
        }

        if batches.len() == 1 {
            let batch = batches.remove(0);
            let selected = (batch.len() != full_list.len()).then_some(batch);
            return Ok(ResolvedCredentialBatches {
                selected,
                fallback: Vec::new(),
            });
        }

        match self.request {
            Request::MakeCredential(make) => {
                // Silently probe all batches except the final one; the final batch is checked directly by MakeCredential.
                let last_index = batches.len() - 1;
                for batch in &batches[..last_index] {
                    if self.host.is_cancelled() {
                        return Err(SecurityKeyError::Failed);
                    }
                    match ctap::probe_credentials_without_user_presence(
                        channel,
                        self.host,
                        &make.rp_id,
                        &make.client_data_hash,
                        batch,
                        pin_uv_auth,
                    )
                    .map_err(|_| SecurityKeyError::Failed)?
                    {
                        ProbeOutcome::HasCredential => {
                            return Ok(ResolvedCredentialBatches {
                                selected: Some(batch.clone()),
                                fallback: Vec::new(),
                            });
                        }
                        ProbeOutcome::NoCredentials => continue,
                        ProbeOutcome::Unsupported => {
                            return Ok(ResolvedCredentialBatches {
                                selected: Some(batches.remove(0)),
                                fallback: Vec::new(),
                            });
                        }
                    }
                }
                Ok(ResolvedCredentialBatches {
                    selected: Some(batches.pop().unwrap()),
                    fallback: Vec::new(),
                })
            }
            Request::GetAssertion(get) => {
                for (index, batch) in batches.iter().enumerate() {
                    if self.host.is_cancelled() {
                        return Err(SecurityKeyError::Failed);
                    }
                    match ctap::probe_credentials_without_user_presence(
                        channel,
                        self.host,
                        &get.rp_id,
                        &get.client_data_hash,
                        batch,
                        pin_uv_auth,
                    )
                    .map_err(|_| SecurityKeyError::Failed)?
                    {
                        ProbeOutcome::HasCredential => {
                            return Ok(ResolvedCredentialBatches {
                                selected: Some(batch.clone()),
                                fallback: Vec::new(),
                            });
                        }
                        ProbeOutcome::NoCredentials => continue,
                        ProbeOutcome::Unsupported => {
                            let first = batches.remove(index);
                            let remaining = batches.split_off(index);
                            return Ok(ResolvedCredentialBatches {
                                selected: Some(first),
                                fallback: remaining,
                            });
                        }
                    }
                }
                Err(SecurityKeyError::NoCredentials)
            }
        }
    }

    /// Sends the request to a CTAP2 key, and says whether the key now waits for the user. A key that gets no request
    /// either has an error to tell the user, or is left out without one.
    fn offer_request(&mut self, key: &mut Key) -> Result<bool, SecurityKeyError> {
        // NB: Opening the key took time, and a ceremony that ended in that time asks no key for a touch.
        if self.host.is_cancelled() {
            return Ok(false);
        }
        let KeyProtocol::Ctap2 {
            info,
            waiting,
            needs_user_verification,
            sent_credential_batch,
            fallback_batches,
        } = &mut key.protocol
        else {
            return Ok(true);
        };
        let pin = self.usable_pin();
        let pin_for_key = pin.filter(|pin| pin.device_id == key.channel.device_id());
        let has_pin = if pin_for_key.is_some() { HasPin::Yes } else { HasPin::No };

        let empty_probe_command = self.request.command_for_with_list(info, has_pin, Some(&[]));
        let pin_error = match &empty_probe_command {
            Err(SecurityKeyError::PinRequired) => Some(SecurityKeyError::PinRequired),
            Err(SecurityKeyError::PinNotSet) => Some(SecurityKeyError::PinNotSet),
            _ if *needs_user_verification && pin_for_key.is_none() => Some(if info.client_pin == Some(false) {
                SecurityKeyError::PinNotSet
            } else {
                SecurityKeyError::PinRequired
            }),
            _ => None,
        };
        if let Some(pin_error) = pin_error {
            // NB: The user gave the PIN of another key, so this key has no part in the session.
            if pin.is_some() {
                self.device_ids_left_out_for_the_pin.insert(key.channel.device_id());
                return Ok(false);
            }
            // NB: With one key, that is the key that the user means. A device that asks for the PIN in its answer,
            //     when nothing that it said about itself called for one, gets the PIN only after a touch, like any
            //     key that the user did not choose yet.
            if self.is_only_device && !*needs_user_verification {
                return Err(pin_error);
            }
            // NB: With more keys, the user chooses one with a touch before the client asks for a PIN (or offers to
            //     set one), so that the PIN goes to that key. The pinUvAuthProtocol is one that the key has, also
            //     with a pinUvAuthParam of zero length.
            let base_size = self
                .request
                .command_for_with_list(info, HasPin::Yes, Some(&[]))?
                .encoded_size();
            let ResolvedCredentialBatches {
                selected: batch,
                fallback: remaining,
            } = self.resolve_credential_batch(&mut key.channel, info, base_size, None)?;
            if self.host.is_cancelled() {
                return Ok(false);
            }
            let mut command = self.request.command_for_with_list(info, HasPin::Yes, batch.as_deref())?;
            command.add_pin_uv_auth(&[], info.pin_uv_auth_protocol());
            command.send(&mut key.channel).map_err(|_| SecurityKeyError::Failed)?;
            *sent_credential_batch = batch;
            *fallback_batches = remaining;
            *waiting = Waiting::ToBeChosen;
            return Ok(true);
        }

        let base_command = empty_probe_command?;
        let base_size = base_command.encoded_size();
        let is_resident_key = base_command.is_resident_key;
        let needs_set_pin = base_command.needs_set_pin;
        let needs_pin_uv_auth_token = base_command.needs_pin_uv_auth_token;

        let mut pin_uv_auth = None;
        if needs_set_pin {
            let pin = pin_for_key.ok_or(SecurityKeyError::Failed)?;
            ctap::set_pin(&mut key.channel, self.host, info, &pin.bytes)?;
            info.client_pin = Some(true);
            if self.host.is_cancelled() {
                return Ok(false);
            }
        }
        if needs_pin_uv_auth_token {
            let pin = pin_for_key.ok_or(SecurityKeyError::Failed)?;
            // NB: The key gets a new token for every request, as it can drop a token that it has used.
            let token = ctap::get_pin_uv_auth_token(&mut key.channel, self.host, info, &pin.bytes, self.request)?;
            // NB: The exchange takes time, and a ceremony that ended in that time asks no key for a touch.
            if self.host.is_cancelled() {
                return Ok(false);
            }
            let param = ctap::pin_uv_auth_param(&token, self.request)?;
            pin_uv_auth = Some((param, token.version));
        }

        let pin_uv_auth_ref = pin_uv_auth.as_ref().map(|(param, version)| (param.as_slice(), *version));
        let ResolvedCredentialBatches {
            selected: batch,
            fallback: remaining,
        } = self.resolve_credential_batch(&mut key.channel, info, base_size, pin_uv_auth_ref)?;
        if self.host.is_cancelled() {
            return Ok(false);
        }

        let mut command = self.request.command_for_with_list(info, has_pin, batch.as_deref())?;
        if let Some((param, version)) = pin_uv_auth {
            command.add_pin_uv_auth(&param, version);
        }
        command.send(&mut key.channel).map_err(|_| SecurityKeyError::Failed)?;
        *sent_credential_batch = batch;
        *fallback_batches = remaining;
        *waiting = Waiting::ForRequest { is_resident_key };
        Ok(true)
    }

    /// Sends the next fallback allowList batch when a key does not support silent `up: false` probing.
    fn try_next_fallback_batch(&mut self, index: usize) -> Option<Outcome> {
        let device_id = self.keys[index].channel.device_id();
        let pin_for_key = self.usable_pin().filter(|pin| pin.device_id == device_id);
        let has_pin = if pin_for_key.is_some() { HasPin::Yes } else { HasPin::No };

        let result: Result<bool, SecurityKeyError> = (|| {
            let key = &mut self.keys[index];
            let KeyProtocol::Ctap2 {
                info,
                waiting,
                sent_credential_batch,
                fallback_batches,
                ..
            } = &mut key.protocol
            else {
                return Ok(false);
            };
            if fallback_batches.is_empty() {
                return Ok(false);
            }
            let next_batch = fallback_batches.remove(0);

            let mut command = self
                .request
                .command_for_with_list(info, has_pin, Some(next_batch.as_slice()))?;
            let is_resident_key = command.is_resident_key;
            if command.needs_pin_uv_auth_token {
                let pin = pin_for_key.ok_or(SecurityKeyError::Failed)?;
                let token = ctap::get_pin_uv_auth_token(&mut key.channel, self.host, info, &pin.bytes, self.request)?;
                if self.host.is_cancelled() {
                    return Ok(false);
                }
                let param = ctap::pin_uv_auth_param(&token, self.request)?;
                command.add_pin_uv_auth(&param, token.version);
            }
            command.send(&mut key.channel).map_err(|_| SecurityKeyError::Failed)?;
            *sent_credential_batch = Some(next_batch);
            *waiting = Waiting::ForRequest { is_resident_key };
            Ok(true)
        })();
        match result {
            Ok(_) => None,
            Err(error) => self.remove_key(index, error),
        }
    }

    /// Ends the part of a key whose answer is not one that the client can use. That ends the session when the key is
    /// the one that the user chose.
    fn remove_key_with_unusable_answer(&mut self, index: usize) -> Option<Outcome> {
        if self.has_chosen_key {
            let device_id = self.keys[index].channel.device_id();
            return Some(Outcome::failure(SecurityKeyError::Failed, device_id));
        }
        self.remove_key(index, SecurityKeyError::Failed)
    }

    /// Sends the request to the key again, such as after the key stopped waiting for a touch.
    fn offer_request_again(&mut self, index: usize) -> Option<Outcome> {
        // NB: The assertions that the key gave for the request before are not part of its answer to this one.
        self.assertions.clear();
        let mut key = self.keys.remove(index);
        match self.offer_request(&mut key) {
            Ok(true) => self.keys.insert(index, key),
            Ok(false) => {}
            Err(error) => return self.refuse(error, key.channel.device_id()),
        }
        None
    }

    /// Takes note of why a key that is no longer in the session gave no credential. The session ends with that when
    /// no key is left to wait for, or at once when the key is the one that the user gave the PIN for.
    fn refuse(&mut self, error: SecurityKeyError, device_id: u64) -> Option<Outcome> {
        if self.usable_pin().is_some_and(|pin| pin.device_id == device_id) {
            self.cancel_all_keys();
            return Some(Outcome::failure(error, device_id));
        }
        // NB: The error that says the most to the user wins.
        if self
            .refusal
            .is_none_or(|refusal| refusal.error == SecurityKeyError::Failed)
        {
            self.refusal = Some(Refusal { error, device_id });
        }
        None
    }

    fn remove_key(&mut self, index: usize, error: SecurityKeyError) -> Option<Outcome> {
        let key = self.keys.remove(index);
        self.refuse(error, key.channel.device_id())
    }

    /// The user chose the key with a touch, so the others no longer matter. The key is then the only one.
    fn choose_key(&mut self, index: usize) -> u64 {
        self.has_chosen_key = true;
        // NB: Why another key gave no credential says nothing about the key that the user chose.
        self.refusal = None;
        let chosen = self.keys.remove(index);
        self.cancel_all_keys();
        self.keys.clear();
        let device_id = chosen.channel.device_id();
        self.keys.push(chosen);
        device_id
    }

    fn handle_u2f_message(&mut self, index: usize, message: &ctaphid::Message) -> Option<Outcome> {
        let Some((data, sw)) = u2f::parse_apdu_response(message) else {
            return self.remove_key(index, SecurityKeyError::Failed);
        };
        if sw == u2f::SW_CONDITIONS_NOT_SATISFIED {
            let now = self.host.now_in_milliseconds();
            if let KeyProtocol::U2f { next_poll_at, .. } = &mut self.keys[index].protocol {
                *next_poll_at = Some(now + u2f::POLL_INTERVAL_IN_MILLISECONDS);
            }
            return None;
        }
        if sw != u2f::SW_NO_ERROR {
            return self.remove_key(index, SecurityKeyError::Failed);
        }

        let KeyProtocol::U2f { operation, .. } = &self.keys[index].protocol else {
            return None;
        };
        match operation {
            u2f::Operation::ExcludedCredential { .. } => {
                let device_id = self.choose_key(index);
                Some(Outcome::failure(SecurityKeyError::CredentialExcluded, device_id))
            }
            u2f::Operation::Register { .. } => {
                let Request::MakeCredential(make) = self.request else {
                    return self.remove_key_with_unusable_answer(index);
                };
                let Some(attestation) = u2f::parse_register_response(data, make) else {
                    return self.remove_key_with_unusable_answer(index);
                };
                self.choose_key(index);
                Some(Outcome::Attestation(attestation))
            }
            u2f::Operation::Authenticate { credential_id, .. } => {
                let Request::GetAssertion(get) = self.request else {
                    return self.remove_key_with_unusable_answer(index);
                };
                let Some(assertion) = u2f::parse_authenticate_response(data, &get.rp_id, credential_id.clone()) else {
                    return self.remove_key_with_unusable_answer(index);
                };
                self.choose_key(index);
                Some(Outcome::Assertions(vec![assertion]))
            }
        }
    }

    /// The outcome of the session, when the response of a CTAP2 key decides it.
    fn handle_ctap2_response(&mut self, index: usize, response: &Response) -> Option<Outcome> {
        let KeyProtocol::Ctap2 {
            info,
            waiting,
            needs_user_verification,
            sent_credential_batch,
            fallback_batches,
        } = &self.keys[index].protocol
        else {
            return None;
        };
        let waiting = *waiting;
        let client_pin = info.client_pin;
        let already_needs_uv = *needs_user_verification;
        let has_fallback_batches = !fallback_batches.is_empty();
        let sent_batch_clone = sent_credential_batch.clone();

        if matches!(waiting, Waiting::ToBeChosen) {
            let error = match response.status {
                // NB: The user chose this key with a touch, and the client now asks for its PIN.
                status::OK | status::PIN_INVALID | status::PIN_AUTH_INVALID => SecurityKeyError::PinRequired,
                status::PIN_BLOCKED | status::PIN_AUTH_BLOCKED => SecurityKeyError::PinBlocked,
                // NB: The user chose a key that has no PIN yet; offer to set one if the key supports clientPin.
                status::PIN_NOT_SET => {
                    if client_pin == Some(false) {
                        SecurityKeyError::PinNotSet
                    } else {
                        SecurityKeyError::NotSupported
                    }
                }
                // NB: A key can look at the request before it looks at the PIN.
                status::CREDENTIAL_EXCLUDED => SecurityKeyError::CredentialExcluded,
                status::NO_CREDENTIALS => return self.remove_key(index, SecurityKeyError::NoCredentials),
                status::USER_ACTION_TIMEOUT => return self.offer_request_again(index),
                _ => return self.remove_key(index, SecurityKeyError::Failed),
            };
            let device_id = self.choose_key(index);
            return Some(Outcome::failure(error, device_id));
        }

        // NB: The key gives its next assertion without the user, so there is nothing to ask it again for.
        if matches!(waiting, Waiting::ForNextAssertion { .. }) && response.status != status::OK {
            return self.remove_key_with_unusable_answer(index);
        }

        match response.status {
            status::OK => {}
            status::CREDENTIAL_EXCLUDED => {
                let device_id = self.choose_key(index);
                return Some(Outcome::failure(SecurityKeyError::CredentialExcluded, device_id));
            }
            status::PUAT_REQUIRED | status::UV_INVALID | status::UV_BLOCKED => {
                // NB: The key needs a user verification that the request did not ask for, or did not verify the user
                //     by itself, such as with a fingerprint. Its PIN (or setting a PIN) can do both. Any device can
                //     answer so at once, so the answer does not make it the key that the user chose: The user chooses
                //     it with a touch before the client asks for (or sets) its PIN.
                if already_needs_uv || client_pin.is_none() {
                    return self.remove_key(index, SecurityKeyError::NotSupported);
                }
                if let KeyProtocol::Ctap2 {
                    needs_user_verification,
                    ..
                } = &mut self.keys[index].protocol
                {
                    *needs_user_verification = true;
                }
                return self.offer_request_again(index);
            }
            status::PIN_NOT_SET => {
                // NB: The key needs a user verification, and has no PIN yet. If it can take a PIN, let the user
                //     choose it with a touch before offering to set one.
                if !already_needs_uv && client_pin == Some(false) {
                    if let KeyProtocol::Ctap2 {
                        needs_user_verification,
                        ..
                    } = &mut self.keys[index].protocol
                    {
                        *needs_user_verification = true;
                    }
                    return self.offer_request_again(index);
                }
                return self.remove_key(index, SecurityKeyError::NotSupported);
            }
            // NB: The key stops waiting for a touch after a while, and the session waits on.
            status::USER_ACTION_TIMEOUT => return self.offer_request_again(index),
            status::NO_CREDENTIALS if has_fallback_batches => {
                return self.try_next_fallback_batch(index);
            }
            other => {
                let error = match other {
                    status::NO_CREDENTIALS => SecurityKeyError::NoCredentials,
                    status::PIN_INVALID => SecurityKeyError::PinInvalid,
                    status::PIN_BLOCKED | status::PIN_AUTH_BLOCKED => SecurityKeyError::PinBlocked,
                    _ => SecurityKeyError::Failed,
                };
                return self.remove_key(index, error);
            }
        }

        // NB: Only an answer that the client can use chooses the key. After an answer that it cannot use, the other
        //     keys still wait for the user.
        match self.request {
            Request::MakeCredential(request) => {
                let is_resident_key = matches!(waiting, Waiting::ForRequest { is_resident_key: true });
                let Some(attestation) = parse_attestation(&response.value, request, is_resident_key) else {
                    return self.remove_key_with_unusable_answer(index);
                };
                self.choose_key(index);
                Some(Outcome::Attestation(attestation))
            }
            Request::GetAssertion(request) => {
                let Some(assertion) = parse_assertion(&response.value, request, sent_batch_clone.as_deref()) else {
                    return self.remove_key_with_unusable_answer(index);
                };
                // NB: Every assertion of a key is for another of its credentials.
                if self
                    .assertions
                    .iter()
                    .any(|earlier| earlier.credential_id == assertion.credential_id)
                {
                    return self.remove_key_with_unusable_answer(index);
                }
                let device_id = self.choose_key(index);
                self.assertions.push(assertion);

                let remaining = match waiting {
                    Waiting::ForNextAssertion { remaining, .. } => remaining - 1,
                    _ => {
                        let number_of_credentials = response.value.get(5).and_then(Value::as_integer).unwrap_or(1);
                        number_of_credentials.clamp(1, ctap::MAXIMUM_ASSERTIONS_OF_ONE_KEY) - 1
                    }
                };
                if remaining <= 0 {
                    return Some(Outcome::Assertions(std::mem::take(&mut self.assertions)));
                }
                let key = &mut self.keys[0];
                if ctap::send_command(&mut key.channel, ctap::AUTHENTICATOR_GET_NEXT_ASSERTION, None).is_err() {
                    return Some(Outcome::failure(SecurityKeyError::Failed, device_id));
                }
                let deadline = self.host.now_in_milliseconds() + ctaphid::DEVICE_ANSWER_TIMEOUT_IN_MILLISECONDS;
                if let KeyProtocol::Ctap2 { waiting, .. } = &mut key.protocol {
                    *waiting = Waiting::ForNextAssertion { remaining, deadline };
                }
                None
            }
        }
    }
}
