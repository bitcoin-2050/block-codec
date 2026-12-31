// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Values of one size, each written once: one that comes again is a distance back.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

/// The furthest a distance goes back: it is written on two bytes.
pub(super) const MAX_DISTANCE: usize = u16::MAX as usize;

/// The values of one stream.
///
/// Anyone chooses the hashes and the keys of a block, and could make many fall in one place of a
/// table to make the block slow to pack: the table keeps the hash of the standard library, whose
/// secret nobody knows.
#[derive(Default)]
pub(super) struct RepeatedValues<const SIZE: usize> {
    bytes: Vec<u8>,
    places: HashMap<[u8; SIZE], usize>,
}

impl<const SIZE: usize> RepeatedValues<SIZE> {
    /// Writes `value`, or gives how far back it was written, in values of this size.
    pub(super) fn write_once(&mut self, value: &[u8; SIZE]) -> Option<u16> {
        let next_place = self.bytes.len() / SIZE;
        match self.places.entry(*value) {
            Entry::Occupied(mut place) => {
                // Later distances count from its first place too.
                if let Ok(distance) = u16::try_from(next_place - *place.get()) {
                    return Some(distance);
                }
                place.insert(next_place);
            }
            Entry::Vacant(place) => {
                place.insert(next_place);
            }
        }
        self.bytes.extend_from_slice(value);
        None
    }

    pub(super) fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_a_value_that_comes_again_is_a_distance_to_its_first_place() {
        let mut values = RepeatedValues::<2>::default();
        assert_eq!(values.write_once(&[1, 1]), None);
        assert_eq!(values.write_once(&[2, 2]), None);
        assert_eq!(values.write_once(&[1, 1]), Some(2));
        assert_eq!(values.write_once(&[1, 1]), Some(2));
        assert_eq!(values.write_once(&[2, 2]), Some(1));
        assert_eq!(values.into_bytes(), [1, 1, 2, 2]);
    }

    /// Further back than two bytes can say, the value is written again, and found there afterwards.
    #[test]
    fn breaking_a_value_too_far_back_is_written_again() {
        let mut values = RepeatedValues::<4>::default();
        let value_of = |number: usize| u32::try_from(number).unwrap().to_le_bytes();
        for number in 0..=MAX_DISTANCE {
            assert_eq!(values.write_once(&value_of(number)), None);
        }
        assert_eq!(values.write_once(&value_of(1)), Some(u16::MAX));
        assert_eq!(values.write_once(&value_of(0)), None);
        assert_eq!(values.write_once(&value_of(0)), Some(1));
    }
}
