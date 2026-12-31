// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The hash of a txid in a table. A txid is a hash already: eight of its bytes spread the keys as
//! well as thirty-two, once mixed with a secret. Without the secret, someone could choose
//! transactions whose txids all fall in the same place of the table, and make a block slow to pack.

use std::hash::{BuildHasher, Hasher, RandomState};

/// The multipliers and the shift that mix the bits: one bit changed in a word changes about half of
/// the bits of the result.
const FIRST_MULTIPLIER: u64 = 0xff51_afd7_ed55_8ccd;
const SECOND_MULTIPLIER: u64 = 0xc4ce_b9fe_1a85_ec53;
const SHIFT_BITS: u32 = 33;

/// Hashes the txids of one table, with a secret of its own.
#[derive(Clone)]
pub(crate) struct TxidHashState {
    secret: u64,
}

impl Default for TxidHashState {
    fn default() -> TxidHashState {
        TxidHashState {
            secret: RandomState::new().hash_one(0_u8),
        }
    }
}

impl BuildHasher for TxidHashState {
    type Hasher = TxidHasher;

    fn build_hasher(&self) -> TxidHasher {
        TxidHasher { state: self.secret }
    }
}

/// Mixes the first eight bytes of each part it is given: the txid, and the size that comes with it.
pub(crate) struct TxidHasher {
    state: u64,
}

impl Hasher for TxidHasher {
    fn write(&mut self, bytes: &[u8]) {
        let word = match bytes.first_chunk::<8>() {
            Some(first_bytes) => u64::from_le_bytes(*first_bytes),
            // Never a txid: a shorter part changes nothing but the size it had.
            None => u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        };
        self.state = mixed(self.state ^ word);
    }

    fn finish(&self) -> u64 {
        self.state
    }
}

fn mixed(mut value: u64) -> u64 {
    value ^= value >> SHIFT_BITS;
    value = value.wrapping_mul(FIRST_MULTIPLIER);
    value ^= value >> SHIFT_BITS;
    value = value.wrapping_mul(SECOND_MULTIPLIER);
    value ^ (value >> SHIFT_BITS)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use bitcoin2050_primitives::{Hash256, Txid};

    use super::*;

    fn txid(number: u64) -> Txid {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&number.to_le_bytes());
        Txid::from_hash(Hash256::from_bytes(bytes))
    }

    /// The bits that choose the place in a table of 4,096.
    fn place_of(state: &TxidHashState, number: u64) -> u64 {
        state.hash_one(txid(number)) % 4_096
    }

    #[test]
    fn neutral_a_table_finds_its_txids_with_one_secret() {
        let state = TxidHashState::default();
        for number in 0..100 {
            assert_eq!(state.hash_one(txid(number)), state.hash_one(txid(number)));
        }
    }

    /// Txids that differ in one byte only, the worst to spread, fill the table as random ones would:
    /// 4,096 of them take about 63 % of 4,096 places.
    #[test]
    fn derived_close_txids_spread_over_the_table() {
        let state = TxidHashState::default();
        for shift_bits in [0, 20, 52] {
            let places: HashSet<u64> = (0..4_096)
                .map(|number| place_of(&state, number << shift_bits))
                .collect();
            assert!(places.len() > 2_300, "{} places", places.len());
        }
    }

    /// Txids chosen to fall in one place of a table fall anywhere in another: they are of no use to
    /// who does not know its secret.
    #[test]
    fn breaking_txids_chosen_for_one_table_do_not_collide_in_another() {
        let known = TxidHashState::default();
        let chosen: Vec<u64> = (0..200_000)
            .filter(|number| place_of(&known, *number) == 0)
            .collect();
        assert!(chosen.len() > 20, "{} txids", chosen.len());
        let other = TxidHashState::default();
        let places: HashSet<u64> = chosen
            .iter()
            .map(|number| place_of(&other, *number))
            .collect();
        assert!(
            places.len() * 10 > chosen.len() * 9,
            "{} places",
            places.len()
        );
    }
}
