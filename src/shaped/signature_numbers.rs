// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! An ECDSA signature as its two numbers, 32 bytes each: the DER bytes around them follow from them.
//!
//! ```text
//! 30 | size | 02 | size of r | r | 02 | size of s | s | sighash
//! ```
//!
//! DER writes a number without the zeros before it, and with one when its first bit is set. So the
//! first bytes of a number give its size, and nothing else is stored. A signature that is not written
//! the one way DER allows is stored with its sizes.

use crate::stack_item::EcdsaSignatureParts;

/// Bytes of `r`, and of `s`.
pub(crate) const NUMBER_SIZE_BYTES: usize = 32;
/// Bytes of the two numbers.
pub(crate) const NUMBERS_SIZE_BYTES: usize = 2 * NUMBER_SIZE_BYTES;
/// The zeros counted before a number: it is found from its first eight bytes, and seven zeros leave
/// one byte that is not. A shorter number is one signature in 2^56, and is stored with its sizes.
const MAX_LEADING_ZERO_BYTES: usize = 7;
/// The first bit of a byte: set, DER writes a zero before the number.
const SIGN_BIT: u8 = 0x80;

/// The two numbers of a signature.
pub(crate) type SignatureNumbers = [u8; NUMBERS_SIZE_BYTES];

/// Whether each number takes its 32 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NumberSizes {
    /// Both do, as in 99 signatures of 100.
    Full,
    /// One of them starts with zeros: some wallets look for such a signature, a byte shorter.
    Short,
}

/// The numbers of a signature whose framing they give back.
pub(crate) fn numbers_of(
    parts: &EcdsaSignatureParts<'_>,
) -> Option<(SignatureNumbers, NumberSizes)> {
    let r_value = unsigned_number(parts.r_value)?;
    let s_value = unsigned_number(parts.s_value)?;
    let mut numbers = [0; NUMBERS_SIZE_BYTES];
    let (r_slot, s_slot) = numbers.split_at_mut(NUMBER_SIZE_BYTES);
    write_right_aligned(r_value, r_slot);
    write_right_aligned(s_value, s_slot);
    let is_full = r_value.len() == NUMBER_SIZE_BYTES && s_value.len() == NUMBER_SIZE_BYTES;
    let sizes = if is_full {
        NumberSizes::Full
    } else {
        NumberSizes::Short
    };
    Some((numbers, sizes))
}

/// The number that DER writes as `value`, without the zero before a first bit set; `None` when DER
/// would write it otherwise, or when it is too short or too long.
fn unsigned_number(value: &[u8]) -> Option<&[u8]> {
    let (&first_byte, rest) = value.split_first()?;
    let number = match rest.first() {
        Some(second_byte) if first_byte == 0 && second_byte & SIGN_BIT != 0 => rest,
        _ if first_byte != 0 && first_byte & SIGN_BIT == 0 => value,
        _ => return None,
    };
    let shortest_size = NUMBER_SIZE_BYTES - MAX_LEADING_ZERO_BYTES;
    (shortest_size..=NUMBER_SIZE_BYTES)
        .contains(&number.len())
        .then_some(number)
}

fn write_right_aligned(number: &[u8], slot: &mut [u8]) {
    let zeros = slot.len().saturating_sub(number.len());
    for (target, byte) in slot.iter_mut().skip(zeros).zip(number) {
        *target = *byte;
    }
}

/// What DER does with a number of 32 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NumberFraming {
    /// The zeros before it, that are not written.
    pub(crate) skipped_zeros: usize,
    /// 1 when a zero is written before it, 0 otherwise.
    pub(crate) sign_byte: usize,
}

impl NumberFraming {
    /// From the first eight bytes of a number.
    #[inline]
    pub(crate) fn from_first_bytes(first_bytes: [u8; 8]) -> NumberFraming {
        // At most 64: exact on every target.
        let leading_zero_bits = u64::from_be_bytes(first_bytes).leading_zeros() as usize;
        NumberFraming {
            skipped_zeros: (leading_zero_bits / 8) & MAX_LEADING_ZERO_BYTES,
            sign_byte: usize::from(leading_zero_bits.is_multiple_of(8)),
        }
    }

    /// Bytes that DER writes for the number.
    #[inline]
    pub(crate) fn size_bytes(self) -> usize {
        NUMBER_SIZE_BYTES - self.skipped_zeros + self.sign_byte
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts<'item>(r_value: &'item [u8], s_value: &'item [u8]) -> EcdsaSignatureParts<'item> {
        EcdsaSignatureParts {
            r_value,
            s_value,
            sighash: 1,
        }
    }

    /// A number of `size` bytes as DER writes it, its first byte `first`.
    fn der_number(first: u8, size: usize) -> Vec<u8> {
        let mut number = vec![0x5a; size];
        number[0] = first;
        if first & SIGN_BIT != 0 {
            number.insert(0, 0);
        }
        number
    }

    #[test]
    fn passing_numbers_of_32_bytes_are_full_with_or_without_a_sign_byte() {
        for (r_first, s_first) in [(0x7f, 0x01), (0x80, 0x7f), (0xff, 0x80)] {
            let (r_value, s_value) = (der_number(r_first, 32), der_number(s_first, 32));
            let (numbers, sizes) = numbers_of(&parts(&r_value, &s_value)).unwrap();
            assert_eq!(sizes, NumberSizes::Full);
            assert_eq!((numbers[0], numbers[32]), (r_first, s_first));
        }
    }

    /// Every size a short number can have, on each side, with and without a sign byte.
    #[test]
    fn inverse_the_framing_gives_back_the_size_of_each_number() {
        for size in NUMBER_SIZE_BYTES - MAX_LEADING_ZERO_BYTES..=NUMBER_SIZE_BYTES {
            for first in [0x01, 0x7f, 0x80, 0xff] {
                let value = der_number(first, size);
                let other = der_number(0x42, 32);
                let (numbers, sizes) = numbers_of(&parts(&value, &other)).unwrap();
                assert_eq!(sizes == NumberSizes::Full, size == NUMBER_SIZE_BYTES);
                let framing = NumberFraming::from_first_bytes(*numbers.first_chunk().unwrap());
                assert_eq!(
                    framing.size_bytes(),
                    value.len(),
                    "{size} bytes, {first:#x}"
                );
                assert_eq!(framing.skipped_zeros, NUMBER_SIZE_BYTES - size);
            }
        }
    }

    /// Seven bytes shorter still takes the 64 bytes, without its sizes; eight do not.
    #[test]
    fn neutral_the_shortest_number_kept_without_its_size_has_25_bytes() {
        let full = der_number(0x42, 32);
        let shortest = der_number(0x42, 25);
        let too_short = der_number(0x42, 24);
        let sizes_with = |value: &[u8]| numbers_of(&parts(value, &full)).map(|(_, sizes)| sizes);
        assert_eq!(sizes_with(&shortest), Some(NumberSizes::Short));
        assert_eq!(sizes_with(&too_short), None);
    }

    #[test]
    fn breaking_what_der_writes_otherwise_has_no_numbers() {
        let good = der_number(0x42, 32);
        let negative = vec![0x80; 32];
        let needless_zero = [vec![0], der_number(0x42, 31)].concat();
        let too_long = der_number(0x42, 33);
        let too_short = der_number(0x42, 24);
        for wrong in [
            &negative,
            &needless_zero,
            &too_long,
            &too_short,
            &vec![0],
            &vec![],
        ] {
            assert_eq!(numbers_of(&parts(wrong, &good)), None, "{wrong:x?}");
            assert_eq!(numbers_of(&parts(&good, wrong)), None, "{wrong:x?}");
        }
    }
}
