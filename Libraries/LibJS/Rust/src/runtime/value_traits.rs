/*
 * Copyright (c) 2026-present, the Ladybird developers.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

//! Hashing values the way Map and Set tell their keys apart.

use core::hash::{BuildHasher, Hash, Hasher};

use crate::layout::value::Value;
use crate::runtime::value::same_value;

/// A value as a hash key: hashed by its contents and compared with SameValue.
#[derive(Clone, Copy)]
pub struct ValueTraitsKey(pub Value);

impl Hash for ValueTraitsKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let value = self.0;
        assert!(!value.is_empty());
        if value.is_string() {
            for code_unit in value.as_string().utf16_string_view().code_units() {
                state.write_u16(code_unit);
            }
            return;
        }

        if value.is_bigint() {
            value.as_bigint().big_integer().hash(state);
            return;
        }

        // NB: A cell may move, so it is hashed by its identity, not its address.
        if value.is_cell() {
            state.write_u8(1);
            value.as_cell().hash(state);
            return;
        }

        // Hash all numbers (both Int32 and Double representations) via canonical IEEE-754 f64 bits so that equal
        // numbers always produce identical hashes regardless of boxing representation, while keeping +0.0 and -0.0
        // distinct as required by SameValue and collapsing all NaN payloads to a single canonical qNaN.
        if value.is_number() {
            state.write_u8(2);
            let bits = if value.is_nan() {
                f64::NAN.to_bits()
            } else {
                value.as_f64().to_bits()
            };
            state.write_u64(bits);
            return;
        }

        // Undefined, Null, and Boolean values each have a unique NaN-boxed bit pattern.
        state.write_u8(3);
        state.write_u64(value.0);
    }
}

impl PartialEq for ValueTraitsKey {
    fn eq(&self, other: &Self) -> bool {
        same_value(self.0, other.0)
    }
}

impl Eq for ValueTraitsKey {}

/// ValueTraits::hash(), for tables that keep their values elsewhere and only hold the hashes.
pub fn value_traits_hash(value: Value) -> u64 {
    foldhash::fast::FixedState::default().hash_one(ValueTraitsKey(value))
}
