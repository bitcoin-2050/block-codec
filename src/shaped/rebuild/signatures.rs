// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Writes a signature from its two numbers, as DER frames them.

use super::super::signature_numbers::{NUMBER_SIZE_BYTES, NumberFraming, NumberSizes};
use super::super::window::{Window, put};
use super::cursors::NumbersAndSlack;

const DER_SEQUENCE_TAG: u8 = 0x30;
const DER_INTEGER_TAG: u8 = 0x02;
/// The size of the signature, the tag and the size of the sequence, the tag and the size of `r`.
const BYTES_BEFORE_R: usize = 5;
/// The tag and the size of `s`.
const BYTES_BEFORE_S: usize = 2;
/// What the size of a signature counts around its numbers: three tags, three sizes, the sighash.
const FRAMING_SIZE_BYTES: usize = 7;
/// What the size of the sequence leaves out: its own tag and size, and the sighash.
const OUTSIDE_SEQUENCE_BYTES: usize = 3;

/// Writes the size of the signature, then the signature, from `start`, 0 or 1; gives where it ends.
///
/// The zero that DER writes before a number whose first bit is set is under the number when there is
/// none: no branch, for nothing foretells it.
#[inline(always)]
pub(super) fn write_signature(
    window: &mut Window,
    start: usize,
    numbers: &NumbersAndSlack,
    sizes: NumberSizes,
    sighash: u8,
) -> usize {
    let start = start & 1;
    let r_framing = framing_at::<0>(numbers, sizes);
    let s_framing = framing_at::<NUMBER_SIZE_BYTES>(numbers, sizes);
    let (r_size, s_size) = (r_framing.size_bytes(), s_framing.size_bytes());
    let size = FRAMING_SIZE_BYTES + r_size + s_size;
    let before_r = [
        byte_of(size),
        DER_SEQUENCE_TAG,
        byte_of(size - OUTSIDE_SEQUENCE_BYTES),
        DER_INTEGER_TAG,
        byte_of(r_size),
        0,
        0,
        0,
    ];
    put(window, start, &before_r);
    let r_start = start + BYTES_BEFORE_R;
    let r_bytes = number_bytes::<0>(numbers, r_framing);
    put(window, r_start + r_framing.sign_byte, r_bytes);
    let s_tag = r_start + r_size;
    put(window, s_tag, &[DER_INTEGER_TAG, byte_of(s_size), 0, 0]);
    let s_start = s_tag + BYTES_BEFORE_S;
    let s_bytes = number_bytes::<NUMBER_SIZE_BYTES>(numbers, s_framing);
    put(window, s_start + s_framing.sign_byte, s_bytes);
    let sighash_position = s_start + s_size;
    put(window, sighash_position, &[sighash]);
    sighash_position + 1
}

/// How DER frames the number at `START`.
#[inline(always)]
fn framing_at<const START: usize>(numbers: &NumbersAndSlack, sizes: NumberSizes) -> NumberFraming {
    let mut first_bytes = [0; 8];
    for (target, byte) in first_bytes.iter_mut().zip(numbers.iter().skip(START)) {
        *target = *byte;
    }
    match sizes {
        // Its first byte is not zero: only the sign is left to know.
        NumberSizes::Full => NumberFraming {
            skipped_zeros: 0,
            sign_byte: usize::from(first_bytes[0] >> 7),
        },
        NumberSizes::Short => NumberFraming::from_first_bytes(first_bytes),
    }
}

/// The 32 bytes from the first one of the number that DER writes.
#[inline(always)]
fn number_bytes<const START: usize>(
    numbers: &NumbersAndSlack,
    framing: NumberFraming,
) -> &[u8; NUMBER_SIZE_BYTES] {
    // At most 7 zeros are skipped, and 8 bytes follow the numbers: always there.
    numbers
        .get(START + (framing.skipped_zeros & 7)..)
        .and_then(<[u8]>::first_chunk)
        .unwrap_or(&[0; NUMBER_SIZE_BYTES])
}

/// A size of at most 73 bytes, as a byte.
#[inline(always)]
#[expect(
    clippy::cast_possible_truncation,
    reason = "the sum of the two numbers and of their framing is at most 73"
)]
fn byte_of(size: usize) -> u8 {
    size as u8
}
