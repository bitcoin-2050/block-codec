// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The next value of each stream.

use bitcoin2050_primitives::constants::MAX_MONEY_SATS;

use super::super::error::{Rebuilt, ShapeError, ShapedStream, past_the_end, refused};
use super::super::shape_codes::{HashSize, Presence, WIDE_VALUE};
use super::super::signature_numbers::NUMBERS_SIZE_BYTES;
use super::super::streams::{READ_SLACK_BYTES, StreamPlaces};
use super::super::window::read;

/// The largest amount of an output, in satoshis.
const MAX_AMOUNT_SATS: u64 = MAX_MONEY_SATS.cast_unsigned();
/// Flags are read 32 at a time.
const FLAG_WORD_SIZE_BYTES: u32 = 4;
/// Above the flags of a word: when it is the last bit left, the word is used up.
const FLAG_WORD_END: u64 = 1 << 32;
const NO_FLAG_LEFT: u64 = 1;
pub(super) const SHORT_HASH_SIZE_BYTES: u32 = 20;
pub(super) const LONG_VALUE_SIZE_BYTES: u32 = 32;
/// Bytes of a distance, and of a value that is not in a stream of small ones.
const DISTANCE_SIZE_BYTES: u32 = 2;
const WIDE_VALUE_SIZE_BYTES: u32 = 4;
/// The numbers of a signature, with the bytes read after them.
pub(super) type NumbersAndSlack = [u8; NUMBERS_SIZE_BYTES + 8];

const _: () = assert!(
    size_of::<NumbersAndSlack>() <= READ_SLACK_BYTES,
    "the longest read goes no farther than the room after the last stream"
);

/// The two buffers the streams lie in, each with room to read past its last one.
#[derive(Clone, Copy)]
pub(super) struct Buffers<'packed> {
    /// The streams stored as they are.
    pub(super) uncompressed: &'packed [u8],
    /// The others.
    pub(super) decoded: &'packed [u8],
}

/// How far each stream is read.
///
/// The compiler keeps the busiest in registers, as long as no function that is not inlined takes a
/// reference to them: such a function takes a copy, and gives it back.
#[derive(Clone, Copy)]
pub(super) struct Cursors {
    txids: u32,
    short_hashes: u32,
    long_hashes: u32,
    public_keys: u32,
    signatures: u32,
    amounts: u32,
    /// The flags of the current word that are not read yet, the next one in the lowest bit.
    flags: u64,
    next_flags: u32,
    output_indexes: u32,
    pub(super) shapes: u32,
    distances: u32,
    sizes: u32,
    wide_values: u32,
    verbatim: u32,
}

impl Cursors {
    pub(super) fn at_the_start_of(places: &StreamPlaces) -> Cursors {
        Cursors {
            txids: places.start_of(ShapedStream::Txids),
            short_hashes: places.start_of(ShapedStream::ShortHashes),
            long_hashes: places.start_of(ShapedStream::LongHashes),
            public_keys: places.start_of(ShapedStream::PublicKeys),
            signatures: places.start_of(ShapedStream::Signatures),
            amounts: places.start_of(ShapedStream::Amounts),
            flags: NO_FLAG_LEFT,
            next_flags: places.start_of(ShapedStream::Flags),
            output_indexes: places.start_of(ShapedStream::OutputIndexes),
            shapes: places.start_of(ShapedStream::SingleShapes),
            distances: places.start_of(ShapedStream::Distances),
            sizes: places.start_of(ShapedStream::Sizes),
            wide_values: places.start_of(ShapedStream::WideValues),
            verbatim: places.start_of(ShapedStream::Verbatim),
        }
    }

    /// Every stream must end where its last value does. Compared once, at the end: a value read past
    /// its stream is read in the next one, never outside the buffers.
    pub(super) fn expect_all_used_up(&self, places: &StreamPlaces) -> Rebuilt<()> {
        // Flags left in the last word are zeros: only its end mark remains.
        let unread_flag_bytes = u32::from(!self.flags.is_power_of_two());
        let positions = [
            (ShapedStream::Txids, self.txids),
            (ShapedStream::ShortHashes, self.short_hashes),
            (ShapedStream::LongHashes, self.long_hashes),
            (ShapedStream::PublicKeys, self.public_keys),
            (ShapedStream::Signatures, self.signatures),
            (
                ShapedStream::Flags,
                self.next_flags.saturating_sub(unread_flag_bytes),
            ),
            (ShapedStream::Amounts, self.amounts),
            (ShapedStream::OutputIndexes, self.output_indexes),
            (ShapedStream::SingleShapes, self.shapes),
            (ShapedStream::Distances, self.distances),
            (ShapedStream::Sizes, self.sizes),
            (ShapedStream::WideValues, self.wide_values),
            (ShapedStream::Verbatim, self.verbatim),
        ];
        for (stream, position) in positions {
            expect_end(places, stream, position)?;
        }
        Ok(())
    }

    #[inline(always)]
    pub(super) fn next_code(&mut self, buffers: Buffers<'_>) -> Rebuilt<u8> {
        let [code] = *read(buffers.decoded, self.shapes)?;
        self.shapes += 1;
        Ok(code)
    }

    /// A count of a shape, in LEB128.
    #[inline(always)]
    pub(super) fn next_count(&mut self, buffers: Buffers<'_>) -> Rebuilt<u32> {
        let (count, position) = read_count(buffers.decoded, self.shapes)?;
        self.shapes = position;
        Ok(count)
    }

    /// The next flag when it is there, 0 otherwise. A word is read for a flag that is there only: after the
    /// last one, there may be no more.
    #[inline(always)]
    fn next_flag(&mut self, buffers: Buffers<'_>, presence: Presence) -> Rebuilt<u32> {
        if self.flags == NO_FLAG_LEFT {
            if presence == Presence::Absent {
                return Ok(0);
            }
            let word = u32::from_le_bytes(*read(buffers.uncompressed, self.next_flags)?);
            self.flags = u64::from(word) | FLAG_WORD_END;
            self.next_flags += FLAG_WORD_SIZE_BYTES;
        }
        let flag = u32::from(self.flags & presence as u64 != 0);
        self.flags >>= presence as u32;
        Ok(flag)
    }

    /// The next distance when `is_there` is 1, 0 when it is 0.
    #[inline(always)]
    fn next_distance(&mut self, buffers: Buffers<'_>, is_there: u32) -> Rebuilt<u32> {
        let distance = u32::from(u16::from_le_bytes(*read(buffers.decoded, self.distances)?));
        self.distances += DISTANCE_SIZE_BYTES * is_there;
        Ok(distance * is_there)
    }

    /// The txid an input names: the next one written, or an earlier one. For an input that names none,
    /// any 32 bytes.
    #[inline(always)]
    pub(super) fn next_txid<'packed>(
        &mut self,
        buffers: Buffers<'packed>,
        written: Presence,
    ) -> Rebuilt<&'packed [u8; 32]> {
        let is_repeated = self.next_flag(buffers, written)?;
        let distance = self.next_distance(buffers, is_repeated)?;
        let position = self.txids.wrapping_sub(LONG_VALUE_SIZE_BYTES * distance);
        self.txids += LONG_VALUE_SIZE_BYTES * (written as u32 & !is_repeated);
        read(buffers.uncompressed, position)
    }

    /// The distance to the transaction of the block that an input spends, when it does.
    #[inline(always)]
    pub(super) fn next_spend_distance(
        &mut self,
        buffers: Buffers<'_>,
        in_block: Presence,
    ) -> Rebuilt<u32> {
        self.next_distance(buffers, in_block as u32)
    }

    /// The next hash of one size or the other, when it is there; the bytes after a short one do not
    /// count. The size is chosen without a branch: nothing foretells it.
    #[inline(always)]
    pub(super) fn next_hash<'packed>(
        &mut self,
        buffers: Buffers<'packed>,
        size: HashSize,
        presence: Presence,
    ) -> Rebuilt<&'packed [u8; 32]> {
        let is_repeated = self.next_flag(buffers, presence)?;
        let distance = self.next_distance(buffers, is_repeated)?;
        let is_new = presence as u32 & !is_repeated;
        let is_long = size == HashSize::Long;
        let (last, size_bytes) = if is_long {
            (self.long_hashes, LONG_VALUE_SIZE_BYTES)
        } else {
            (self.short_hashes, SHORT_HASH_SIZE_BYTES)
        };
        let new_long_bytes = if is_long {
            LONG_VALUE_SIZE_BYTES * is_new
        } else {
            0
        };
        let new_short_bytes = if is_long {
            0
        } else {
            SHORT_HASH_SIZE_BYTES * is_new
        };
        self.long_hashes += new_long_bytes;
        self.short_hashes += new_short_bytes;
        read(
            buffers.uncompressed,
            last.wrapping_sub(size_bytes * distance),
        )
    }

    /// A hash of 20 bytes, with the twelve that follow it.
    #[inline(always)]
    pub(super) fn next_short_hash<'packed>(
        &mut self,
        buffers: Buffers<'packed>,
    ) -> Rebuilt<&'packed [u8; 32]> {
        self.next_hash(buffers, HashSize::Short, Presence::Present)
    }

    #[inline(always)]
    pub(super) fn next_long_hash<'packed>(
        &mut self,
        buffers: Buffers<'packed>,
    ) -> Rebuilt<&'packed [u8; 32]> {
        self.next_hash(buffers, HashSize::Long, Presence::Present)
    }

    /// The x coordinate of a compressed key, and 1 when its y is odd.
    #[inline(always)]
    pub(super) fn next_key<'packed>(
        &mut self,
        buffers: Buffers<'packed>,
    ) -> Rebuilt<(&'packed [u8; 32], u8)> {
        let is_repeated = self.next_flag(buffers, Presence::Present)?;
        let is_odd = self.next_flag(buffers, Presence::Present)?;
        let distance = self.next_distance(buffers, is_repeated)?;
        let position = self
            .public_keys
            .wrapping_sub(LONG_VALUE_SIZE_BYTES * distance);
        self.public_keys += LONG_VALUE_SIZE_BYTES * (1 - is_repeated);
        Ok((read(buffers.uncompressed, position)?, u8::from(is_odd != 0)))
    }

    /// The numbers of a signature, or a signature of 64 bytes; the bytes after them do not count.
    #[inline(always)]
    pub(super) fn next_numbers<'packed>(
        &mut self,
        buffers: Buffers<'packed>,
    ) -> Rebuilt<&'packed NumbersAndSlack> {
        let numbers = read(buffers.uncompressed, self.signatures)?;
        self.signatures += 2 * LONG_VALUE_SIZE_BYTES;
        Ok(numbers)
    }

    /// `size_bytes` of the stream of signatures, 72 at most, with the bytes after them.
    pub(super) fn next_number_bytes<'packed>(
        &mut self,
        buffers: Buffers<'packed>,
        size_bytes: u32,
    ) -> Rebuilt<&'packed NumbersAndSlack> {
        let numbers = read(buffers.uncompressed, self.signatures)?;
        self.signatures += size_bytes;
        Ok(numbers)
    }

    #[inline(always)]
    pub(super) fn next_output_index(&mut self, buffers: Buffers<'_>) -> Rebuilt<u32> {
        let [small] = *read(buffers.uncompressed, self.output_indexes)?;
        self.output_indexes += 1;
        self.small_or_wide(buffers, small)
    }

    /// The size of a script or of an item.
    #[inline(always)]
    pub(super) fn next_size(&mut self, buffers: Buffers<'_>) -> Rebuilt<u32> {
        let small = self.next_small_value(buffers)?;
        self.small_or_wide(buffers, small)
    }

    /// A byte of the stream of sizes: a sighash, or the size of a number.
    #[inline(always)]
    pub(super) fn next_small_value(&mut self, buffers: Buffers<'_>) -> Rebuilt<u8> {
        let [small] = *read(buffers.decoded, self.sizes)?;
        self.sizes += 1;
        Ok(small)
    }

    #[inline(always)]
    fn small_or_wide(&mut self, buffers: Buffers<'_>, small: u8) -> Rebuilt<u32> {
        if small == WIDE_VALUE {
            return self.next_wide_value(buffers);
        }
        Ok(u32::from(small))
    }

    #[inline(always)]
    pub(super) fn next_wide_value(&mut self, buffers: Buffers<'_>) -> Rebuilt<u32> {
        let value = u32::from_le_bytes(*read(buffers.decoded, self.wide_values)?);
        self.wide_values += WIDE_VALUE_SIZE_BYTES;
        Ok(value)
    }

    /// Where the next `size_bytes` of what matches no template start.
    #[inline(always)]
    pub(super) fn next_verbatim(&mut self, size_bytes: u32) -> Rebuilt<u32> {
        let start = self.verbatim;
        let end = start.checked_add(size_bytes);
        self.verbatim = end.ok_or_else(past_the_end)?;
        Ok(start)
    }

    /// An amount in satoshis, in LEB128: at most eight bytes, read together.
    #[inline(always)]
    pub(super) fn next_amount(&mut self, buffers: Buffers<'_>) -> Rebuilt<u64> {
        let word = u64::from_le_bytes(*read(buffers.uncompressed, self.amounts)?);
        let (amount_sats, size_bytes) =
            leb128_of_word(word).ok_or_else(|| refused(ShapeError::AmountAboveMaxMoney))?;
        self.amounts += size_bytes;
        if amount_sats > MAX_AMOUNT_SATS {
            return Err(refused(ShapeError::AmountAboveMaxMoney));
        }
        Ok(amount_sats)
    }
}

/// A count in LEB128, and the position after it. One byte for nearly all of them.
#[inline(always)]
pub(super) fn read_count(decoded: &[u8], position: u32) -> Rebuilt<(u32, u32)> {
    const CONTINUATION_BIT: u8 = 0x80;
    let [first_byte] = *read(decoded, position)?;
    if first_byte < CONTINUATION_BIT {
        return Ok((u32::from(first_byte), position + 1));
    }
    read_long_count(decoded, position)
}

#[cold]
#[inline(never)]
fn read_long_count(decoded: &[u8], position: u32) -> Rebuilt<(u32, u32)> {
    let word = u64::from_le_bytes(*read(decoded, position)?);
    let (count, size_bytes) = leb128_of_word(word).ok_or_else(past_the_end)?;
    let count = u32::try_from(count).map_err(|_| past_the_end())?;
    Ok((count, position + size_bytes))
}

/// The LEB128 number that starts a word of eight bytes, and its size; `None` when it is longer.
///
/// Without a loop, because nothing foretells the size: the first byte without its high bit ends the
/// number, and its groups of seven bits are brought together two by two.
#[inline(always)]
fn leb128_of_word(word: u64) -> Option<(u64, u32)> {
    const HIGH_BITS: u64 = 0x8080_8080_8080_8080;
    let last_bytes = !word & HIGH_BITS;
    if last_bytes == 0 {
        return None;
    }
    let size_bits = last_bytes.trailing_zeros() + 1;
    let groups = word & (u64::MAX >> (u64::BITS - size_bits)) & !HIGH_BITS;
    let pairs = (groups & 0x007f_007f_007f_007f) | ((groups & 0x7f00_7f00_7f00_7f00) >> 1);
    let quads = (pairs & 0x0000_3fff_0000_3fff) | ((pairs & 0x3fff_0000_3fff_0000) >> 2);
    let number = (quads & 0x0fff_ffff) | ((quads & 0x0fff_ffff_0000_0000) >> 4);
    Some((number, size_bits / u8::BITS))
}

fn expect_end(places: &StreamPlaces, stream: ShapedStream, position: u32) -> Rebuilt<()> {
    let (start, end) = (places.start_of(stream), places.end_of(stream));
    if position == end {
        return Ok(());
    }
    Err(refused(ShapeError::StreamSize {
        stream,
        size_bytes: super::super::window::in_memory(end - start),
        used_bytes: super::super::window::in_memory(position.saturating_sub(start)),
    }))
}

#[cfg(test)]
mod tests {
    use bitcoin2050_compact_encoding::write_leb128;

    use super::*;

    #[test]
    fn inverse_a_number_of_up_to_eight_bytes_is_read_from_its_word() {
        for shift in 0..56 {
            for number in [1_u64 << shift, (1 << shift) - 1, (1 << shift) | 1] {
                let mut bytes = Vec::new();
                write_leb128(&mut bytes, number);
                let size_bytes = u32::try_from(bytes.len()).unwrap();
                // What follows the number does not count.
                bytes.resize(8, 0xff);
                let word = u64::from_le_bytes(bytes.try_into().unwrap());
                assert_eq!(leb128_of_word(word), Some((number, size_bytes)));
            }
        }
    }

    #[test]
    fn breaking_a_number_longer_than_eight_bytes_is_refused() {
        assert_eq!(leb128_of_word(u64::MAX), None);
    }

    #[test]
    fn derived_the_largest_amount_takes_eight_bytes_at_most() {
        const { assert!(MAX_AMOUNT_SATS < 1 << 56) };
    }
}
