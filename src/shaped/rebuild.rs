// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Gives back a block packed by its shapes.
//!
//! The bytes may be damaged, or made to harm: every read and write compares a bound, the block stops
//! at the size announced, 4,000,000 bytes at most, and every stream must end where its last value
//! does.
//!
//! What makes it fast is how few instructions each value takes. The streams lie in two buffers, so
//! that few addresses and limits are held; each copy has a fixed size ([`super::window`]); and what
//! nothing foretells is computed rather than branched on.

#![expect(
    clippy::inline_always,
    reason = "the functions of the loop over the transactions: called, each would keep the cursors in memory"
)]

mod cursors;
mod items;
mod signatures;

use bitcoin2050_primitives::constants::{BLOCK_HEADER_SIZE_BYTES, COMPACT_SIZE_U16_PREFIX};
use bitcoin2050_primitives::{OutPoint, write_compact_size};

use self::cursors::{Buffers, Cursors, read_count};
use self::signatures::write_signature;
use super::error::{Rebuilt, ShapeError, ShapedStream, past_the_end, refused};
use super::in_block_txids::{InBlockSpend, RebuiltTransaction, write_in_block_txids};
use super::shape_codes::{
    HAS_LOCK_TIME_FLAG, HAS_WITNESS_FLAG, INPUT_READS, InputReads, InputScriptForm, KNOWN_FLAGS,
    MAX_SHARED_SHAPES, OUTPUT_FORMS, OutputForm, OutputPayload, Presence, SINGLE_SHAPE,
    USUAL_SIGHASH, VERSION_MASK, WitnessForm,
};
use super::signature_numbers::NumberSizes;
use super::streams::{StreamPlaces, StreamSizes};
use super::window::{WINDOW_SIZE_BYTES, Window, in_memory, put, read, window};
use crate::format::MAX_BLOCK_SIZE_BYTES;

/// Where the size of the block and its transaction count are, after its header.
const BLOCK_SIZE_POSITION: u32 = 80;
const TRANSACTION_COUNT_POSITION: u32 = 84;
const HEADER_STREAM_SIZE_BYTES: u32 = 88;
const _: () = assert!(BLOCK_SIZE_POSITION as usize == BLOCK_HEADER_SIZE_BYTES);

/// The flags of a shape, and its two counts.
const MIN_SHAPE_SIZE_BYTES: u32 = 3;
/// Bytes of fixed fields of a transaction.
const VERSION_SIZE_BYTES: u32 = 4;
const MARKER_AND_FLAG_SIZE_BYTES: u32 = 2;
const LOCK_TIME_SIZE_BYTES: u32 = 4;
const TXID_SIZE_BYTES: usize = 32;
const OUTPOINT_SIZE_BYTES: u32 = 36;
const SEQUENCE_SIZE_BYTES: u32 = 4;
const AMOUNT_SIZE_BYTES: usize = 8;

/// The block that the streams of `sizes` stand for. `uncompressed` holds the first of them, one after
/// the other, and `decoded` the others; each then goes on for 72 bytes or more that do not count.
pub(crate) fn rebuild_block(
    sizes: &StreamSizes,
    uncompressed: &[u8],
    decoded: &[u8],
) -> Rebuilt<Vec<u8>> {
    let places = StreamPlaces::from_sizes(sizes).ok_or_else(past_the_end)?;
    let buffers = Buffers {
        uncompressed,
        decoded,
    };
    expect_header_size(&places)?;
    let block_size_bytes = announced_block_size(uncompressed)?;
    let shape_numbers = shape_numbers_of(&places, uncompressed)?;
    let shapes = shared_shapes(&places, decoded)?;

    let mut block = vec![0; in_memory(block_size_bytes) + WINDOW_SIZE_BYTES];
    if let Some(header) = block.first_chunk_mut::<BLOCK_HEADER_SIZE_BYTES>() {
        *header = *read(uncompressed, 0)?;
    }
    let rebuilder = Rebuilder {
        buffers,
        block: &mut block,
        block_size_bytes,
    };
    let mut cursors = Cursors::at_the_start_of(&places);
    let mut rebuilt = RebuiltParts {
        transactions: Vec::with_capacity(shape_numbers.len()),
        spends: vec![InBlockSpend::default(); most_spends(&places)],
    };
    let end = rebuilder.rebuild_transactions(shape_numbers, &shapes, &mut cursors, &mut rebuilt)?;
    if end != block_size_bytes {
        return Err(refused(ShapeError::BlockSize {
            announced_bytes: block_size_bytes,
            rebuilt_bytes: end,
        }));
    }
    cursors.expect_all_used_up(&places)?;
    block.truncate(in_memory(block_size_bytes));
    write_in_block_txids(&mut block, &rebuilt.transactions, &rebuilt.spends)?;
    Ok(block)
}

/// What rebuilding leaves to finish: the txids of the transactions spent in the block.
struct RebuiltParts {
    transactions: Vec<RebuiltTransaction>,
    spends: Vec<InBlockSpend>,
}

/// No more spends inside the block than distances, of two bytes each; and one more, that is written
/// for every input and kept for a spend only.
fn most_spends(places: &StreamPlaces) -> usize {
    let stream = ShapedStream::Distances;
    in_memory(places.end_of(stream) - places.start_of(stream)) / 2 + 1
}

/// The header of the block, its size and its transaction count, and nothing else.
fn expect_header_size(places: &StreamPlaces) -> Rebuilt<()> {
    let stream = ShapedStream::Header;
    let size_bytes = places.end_of(stream) - places.start_of(stream);
    if size_bytes == HEADER_STREAM_SIZE_BYTES {
        return Ok(());
    }
    Err(refused(ShapeError::StreamSize {
        stream,
        size_bytes: in_memory(size_bytes),
        used_bytes: in_memory(HEADER_STREAM_SIZE_BYTES),
    }))
}

fn announced_block_size(uncompressed: &[u8]) -> Rebuilt<u32> {
    let announced_bytes = u32::from_le_bytes(*read(uncompressed, BLOCK_SIZE_POSITION)?);
    if in_memory(announced_bytes) > MAX_BLOCK_SIZE_BYTES {
        return Err(refused(ShapeError::BlockAboveSizeLimit { announced_bytes }));
    }
    Ok(announced_bytes)
}

/// The number of the shape of each transaction: as many as the header says.
fn shape_numbers_of<'packed>(
    places: &StreamPlaces,
    uncompressed: &'packed [u8],
) -> Rebuilt<&'packed [u8]> {
    let stream = ShapedStream::ShapeNumbers;
    let numbers = in_memory(places.start_of(stream))..in_memory(places.end_of(stream));
    let shape_numbers = uncompressed.get(numbers).ok_or_else(past_the_end)?;
    let transaction_count = in_memory(u32::from_le_bytes(*read(
        uncompressed,
        TRANSACTION_COUNT_POSITION,
    )?));
    if transaction_count != shape_numbers.len() {
        return Err(refused(ShapeError::StreamSize {
            stream,
            size_bytes: shape_numbers.len(),
            used_bytes: transaction_count,
        }));
    }
    Ok(shape_numbers)
}

/// Where a shape starts and ends.
#[derive(Clone, Copy)]
struct SharedShape {
    start: u32,
    end: u32,
}

fn shared_shapes(places: &StreamPlaces, decoded: &[u8]) -> Rebuilt<Vec<SharedShape>> {
    let stream = ShapedStream::SharedShapes;
    let stream_end = places.end_of(stream);
    let mut shapes = Vec::with_capacity(MAX_SHARED_SHAPES);
    let mut position = places.start_of(stream);
    while position < stream_end && shapes.len() < MAX_SHARED_SHAPES {
        let (size_bytes, start) = read_count(decoded, position)?;
        let end = start.checked_add(size_bytes).ok_or_else(past_the_end)?;
        shapes.push(SharedShape { start, end });
        if size_bytes < MIN_SHAPE_SIZE_BYTES {
            // At most 255 shapes: always a byte.
            let number = u8::try_from(shapes.len()).unwrap_or(u8::MAX);
            return Err(refused(ShapeError::ShapeSize { number }));
        }
        position = end;
    }
    if position != stream_end {
        let stream_start = places.start_of(stream);
        return Err(refused(ShapeError::StreamSize {
            stream,
            size_bytes: in_memory(stream_end - stream_start),
            used_bytes: in_memory(position - stream_start),
        }));
    }
    Ok(shapes)
}

/// What the loop over the transactions reads and writes.
struct Rebuilder<'block, 'packed> {
    buffers: Buffers<'packed>,
    /// The block, then room for one window.
    block: &'block mut [u8],
    block_size_bytes: u32,
}

impl<'packed> Rebuilder<'_, 'packed> {
    /// The same, for a function that is not inlined: this one then stays in registers.
    #[inline(always)]
    fn lent(&mut self) -> Rebuilder<'_, 'packed> {
        Rebuilder {
            buffers: self.buffers,
            block: &mut *self.block,
            block_size_bytes: self.block_size_bytes,
        }
    }

    /// Rebuilds every transaction but the txids of those of the block; gives where the last one ends.
    ///
    /// Never inlined: the loop then has all the registers, whatever its caller does. Without that, one
    /// more check in the caller made it a tenth slower.
    #[inline(never)]
    fn rebuild_transactions(
        mut self,
        shape_numbers: &[u8],
        shapes: &[SharedShape],
        used_cursors: &mut Cursors,
        rebuilt: &mut RebuiltParts,
    ) -> Rebuilt<u32> {
        let mut cursors = *used_cursors;
        let mut spend_count = 0;
        // At most the bytes of a block: always on 32 bits.
        let transaction_count = u32::try_from(shape_numbers.len()).unwrap_or(u32::MAX);
        let mut position = self.write_size(BLOCK_SIZE_POSITION, transaction_count)?;
        for (place, &number) in (0..).zip(shape_numbers) {
            let mut spends = SpendWriter {
                spends: &mut rebuilt.spends,
                count: spend_count,
                spending_place: place,
            };
            let transaction = if number == SINGLE_SHAPE {
                self.rebuild_transaction(position, &mut cursors, &mut spends)?
            } else {
                let next_single_shape = cursors.shapes;
                let shape = shared_shape(shapes, number)?;
                cursors.shapes = shape.start;
                let transaction = self.rebuild_transaction(position, &mut cursors, &mut spends)?;
                if cursors.shapes != shape.end {
                    return Err(refused(ShapeError::ShapeSize { number }));
                }
                cursors.shapes = next_single_shape;
                transaction
            };
            spend_count = transaction.end_spend;
            position = transaction.end;
            rebuilt.transactions.push(transaction);
        }
        *used_cursors = cursors;
        Ok(position)
    }

    /// Writes a count or a size as a transaction does (`CompactSize`); gives where it ends.
    #[inline(always)]
    fn write_size(&mut self, position: u32, size: u32) -> Rebuilt<u32> {
        let window = window(self.block, position)?;
        match u8::try_from(size) {
            Ok(single_byte) if single_byte < COMPACT_SIZE_U16_PREFIX => {
                put(window, 0, &[single_byte]);
                Ok(position + 1)
            }
            Ok(_) | Err(_) => Ok(position + write_long_size(window, size)),
        }
    }

    #[inline(always)]
    fn rebuild_transaction(
        &mut self,
        start: u32,
        cursors: &mut Cursors,
        spends: &mut SpendWriter<'_>,
    ) -> Rebuilt<RebuiltTransaction> {
        let first_spend = spends.count;
        let flags = cursors.next_code(self.buffers)?;
        if flags & !KNOWN_FLAGS != 0 {
            return Err(refused(ShapeError::UnknownCode { code: flags }));
        }
        let has_witness = flags & HAS_WITNESS_FLAG != 0;
        let after_version = self.write_version(start, flags, cursors)?;
        let input_count = cursors.next_count(self.buffers)?;
        let mut position = self.write_size(after_version, input_count)?;
        for _ in 0..input_count {
            position = self.rebuild_input(position, cursors, spends)?;
        }
        let output_count = cursors.next_count(self.buffers)?;
        position = self.write_size(position, output_count)?;
        for _ in 0..output_count {
            position = self.rebuild_output(position, cursors)?;
        }
        let witness_start = has_witness.then_some(position);
        if has_witness {
            for _ in 0..input_count {
                position = self.rebuild_witness(position, cursors)?;
            }
        }
        let lock_time = if flags & HAS_LOCK_TIME_FLAG == 0 {
            0
        } else {
            cursors.next_wide_value(self.buffers)?
        };
        put(window(self.block, position)?, 0, &lock_time.to_le_bytes());
        Ok(RebuiltTransaction {
            start,
            end: position + LOCK_TIME_SIZE_BYTES,
            witness_start,
            first_spend,
            end_spend: spends.count,
        })
    }

    /// The version, and the marker and flag of BIP144 when there are witnesses.
    #[inline(always)]
    fn write_version(&mut self, start: u32, flags: u8, cursors: &mut Cursors) -> Rebuilt<u32> {
        let version = match flags & VERSION_MASK {
            0 => cursors.next_wide_value(self.buffers)?,
            usual_version => u32::from(usual_version),
        };
        let [byte_0, byte_1, byte_2, byte_3] = version.to_le_bytes();
        let window = window(self.block, start)?;
        // The marker and the flag are written over when there are none.
        put(window, 0, &[byte_0, byte_1, byte_2, byte_3, 0, 1]);
        let has_witness = u32::from(flags & HAS_WITNESS_FLAG != 0);
        Ok(start + VERSION_SIZE_BYTES + MARKER_AND_FLAG_SIZE_BYTES * has_witness)
    }

    #[inline(always)]
    fn rebuild_input(
        &mut self,
        position: u32,
        cursors: &mut Cursors,
        spends: &mut SpendWriter<'_>,
    ) -> Rebuilt<u32> {
        let code = cursors.next_code(self.buffers)?;
        let reads = INPUT_READS
            .get(usize::from(code))
            .copied()
            .ok_or_else(|| refused(ShapeError::UnknownCode { code }))?;
        self.write_previous_output(position, reads, cursors, spends)?;
        let sequence = if reads.is_unusual {
            self.finish_unusual_input(position, reads, cursors)?
        } else {
            reads.sequence
        };
        let script_start = position + OUTPOINT_SIZE_BYTES;
        if reads.script == InputScriptForm::Empty {
            let [byte_0, byte_1, byte_2, byte_3] = sequence.to_le_bytes();
            let window = window(self.block, script_start)?;
            put(window, 0, &[0, byte_0, byte_1, byte_2, byte_3]);
            return Ok(script_start + 1 + SEQUENCE_SIZE_BYTES);
        }
        let script_end = self.rebuild_input_script(script_start, reads.script, cursors)?;
        put(window(self.block, script_end)?, 0, &sequence.to_le_bytes());
        Ok(script_end + SEQUENCE_SIZE_BYTES)
    }

    /// The txid and the index of the output spent. The txid of a transaction of the block is written
    /// later: its place is noted, and other bytes hold it meanwhile.
    #[inline(always)]
    fn write_previous_output(
        &mut self,
        position: u32,
        reads: InputReads,
        cursors: &mut Cursors,
        spends: &mut SpendWriter<'_>,
    ) -> Rebuilt<()> {
        let spend_distance = cursors.next_spend_distance(self.buffers, reads.spend_distance)?;
        spends.note(position, spend_distance, reads.spend_distance)?;
        let txid = cursors.next_txid(self.buffers, reads.written_txid)?;
        let output_index = cursors.next_output_index(self.buffers)?;
        let window = window(self.block, position)?;
        put(window, 0, txid);
        put(window, TXID_SIZE_BYTES, &output_index.to_le_bytes());
        Ok(())
    }

    /// Writes the null previous output of a coinbase, and gives the sequence, written or not.
    #[inline(always)]
    fn finish_unusual_input(
        &mut self,
        position: u32,
        reads: InputReads,
        cursors: &mut Cursors,
    ) -> Rebuilt<u32> {
        if (reads.written_txid, reads.spend_distance) == (Presence::Absent, Presence::Absent) {
            let window = window(self.block, position)?;
            put(window, 0, OutPoint::NULL.txid.as_hash().as_bytes());
            let null_index = OutPoint::NULL.output_index.to_le_bytes();
            put(window, TXID_SIZE_BYTES, &null_index);
        }
        cursors.next_wide_value(self.buffers)
    }

    #[inline(always)]
    fn rebuild_input_script(
        &mut self,
        position: u32,
        form: InputScriptForm,
        cursors: &mut Cursors,
    ) -> Rebuilt<u32> {
        match form {
            InputScriptForm::SignatureAndKey => {
                self.write_signature_and_key(position, NumberSizes::Full, FirstByte::Size, cursors)
            }
            InputScriptForm::ShortSignatureAndKey => {
                self.write_signature_and_key(position, NumberSizes::Short, FirstByte::Size, cursors)
            }
            InputScriptForm::Empty
            | InputScriptForm::KeyHashProgram
            | InputScriptForm::Pushes
            | InputScriptForm::Verbatim => {
                let (end, moved) = self.lent().rebuild_other_script(position, form, *cursors)?;
                *cursors = moved;
                Ok(end)
            }
        }
    }

    /// `<signature> <compressed key>`, each after its size: the witness of a P2WPKH input, and the
    /// script of a P2PKH one.
    #[inline(always)]
    fn write_signature_and_key(
        &mut self,
        position: u32,
        sizes: NumberSizes,
        first_byte: FirstByte,
        cursors: &mut Cursors,
    ) -> Rebuilt<u32> {
        const KEY_SIZE_BYTES: u8 = 33;
        const EVEN_KEY_PREFIX: u8 = 0x02;
        let numbers = cursors.next_numbers(self.buffers)?;
        let (x_coordinate, is_odd) = cursors.next_key(self.buffers)?;
        let window = window(self.block, position)?;
        let key_start = write_signature(window, 1, numbers, sizes, USUAL_SIGHASH);
        put(
            window,
            key_start,
            &[KEY_SIZE_BYTES, EVEN_KEY_PREFIX + is_odd],
        );
        put(window, key_start + 2, x_coordinate);
        let end = key_start + 1 + usize::from(KEY_SIZE_BYTES);
        let first = match first_byte {
            FirstByte::ItemCount => 2,
            // At most 107: always a byte.
            FirstByte::Size => u8::try_from(end - 1).unwrap_or(u8::MAX),
        };
        put(window, 0, &[first]);
        Ok(position + offset_of(end))
    }

    #[inline(always)]
    fn rebuild_output(&mut self, position: u32, cursors: &mut Cursors) -> Rebuilt<u32> {
        let amount_sats = cursors.next_amount(self.buffers)?;
        let code = cursors.next_code(self.buffers)?;
        let form = OUTPUT_FORMS
            .get(usize::from(code))
            .ok_or_else(|| refused(ShapeError::UnknownCode { code }))?;
        match form.payload {
            OutputPayload::Absent | OutputPayload::ShortHash | OutputPayload::LongHash => {}
            OutputPayload::TwoCoordinates | OutputPayload::WholeScript => {
                put(window(self.block, position)?, 0, &amount_sats.to_le_bytes());
                let script_position = position + offset_of(AMOUNT_SIZE_BYTES);
                return self.rebuild_long_script(script_position, form, cursors);
            }
        }
        let hash = cursors.next_hash(self.buffers, form.hash_size, form.hash)?;
        let window = window(self.block, position)?;
        put(window, 0, &amount_sats.to_le_bytes());
        put(window, AMOUNT_SIZE_BYTES, &form.prefix);
        let hash_start = AMOUNT_SIZE_BYTES + usize::from(form.prefix_size_bytes & 7);
        put(window, hash_start, hash);
        let suffix_start = hash_start + usize::from(form.hash_size_bytes & 63);
        put(window, suffix_start, &form.suffix);
        Ok(position + offset_of(suffix_start) + u32::from(form.suffix_size_bytes))
    }

    /// A script that matches no template, or that holds an uncompressed key.
    #[inline(always)]
    fn rebuild_long_script(
        &mut self,
        position: u32,
        form: &OutputForm,
        cursors: &mut Cursors,
    ) -> Rebuilt<u32> {
        if form.payload == OutputPayload::WholeScript {
            let size_bytes = cursors.next_size(self.buffers)?;
            let script_start = self.write_size(position, size_bytes)?;
            return self.copy_verbatim(script_start, size_bytes, cursors);
        }
        let (end, moved) = self
            .lent()
            .write_uncompressed_key_script(position, form, *cursors)?;
        *cursors = moved;
        Ok(end)
    }

    /// The script that pays to an uncompressed key: rare since 2012.
    #[cold]
    #[inline(never)]
    fn write_uncompressed_key_script(
        self,
        position: u32,
        form: &OutputForm,
        mut cursors: Cursors,
    ) -> Rebuilt<(u32, Cursors)> {
        let x_coordinate = cursors.next_long_hash(self.buffers)?;
        let y_coordinate = cursors.next_long_hash(self.buffers)?;
        let window = window(self.block, position)?;
        put(window, 0, &form.prefix);
        let x_start = usize::from(form.prefix_size_bytes);
        let y_start = x_start + x_coordinate.len();
        let suffix_start = y_start + y_coordinate.len();
        put(window, x_start, x_coordinate);
        put(window, y_start, y_coordinate);
        put(window, suffix_start, &form.suffix);
        let end = position + offset_of(suffix_start) + u32::from(form.suffix_size_bytes);
        Ok((end, cursors))
    }

    #[inline(always)]
    fn rebuild_witness(&mut self, position: u32, cursors: &mut Cursors) -> Rebuilt<u32> {
        let code = cursors.next_code(self.buffers)?;
        let form = WitnessForm::from_code(code)
            .ok_or_else(|| refused(ShapeError::UnknownCode { code }))?;
        match form {
            WitnessForm::SignatureAndKey => {
                let count = FirstByte::ItemCount;
                self.write_signature_and_key(position, NumberSizes::Full, count, cursors)
            }
            WitnessForm::ShortSignatureAndKey => {
                let count = FirstByte::ItemCount;
                self.write_signature_and_key(position, NumberSizes::Short, count, cursors)
            }
            WitnessForm::Schnorr => {
                let signature = cursors.next_numbers(self.buffers)?;
                let window = window(self.block, position)?;
                // One item, of 64 bytes.
                put(window, 0, &[1, 64]);
                put(window, 2, signature);
                Ok(position + 2 + 64)
            }
            WitnessForm::Empty => {
                put(window(self.block, position)?, 0, &[0]);
                Ok(position + 1)
            }
            WitnessForm::Items => {
                let (end, moved) = self.lent().rebuild_witness_items(position, *cursors)?;
                *cursors = moved;
                Ok(end)
            }
        }
    }
}

/// What comes before a signature and a key.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FirstByte {
    /// In a witness, the number of items.
    ItemCount,
    /// In an input script, its size.
    Size,
}

/// The list of the spends inside the block, and the next one.
struct SpendWriter<'list> {
    spends: &'list mut [InBlockSpend],
    count: u32,
    /// The place in the block of the transaction that spends.
    spending_place: u32,
}

impl SpendWriter<'_> {
    /// Writes the spend in every case, and keeps it when it is there.
    #[inline(always)]
    fn note(&mut self, txid_position: u32, distance: u32, presence: Presence) -> Rebuilt<()> {
        let slot = self
            .spends
            .get_mut(in_memory(self.count))
            .ok_or_else(past_the_end)?;
        *slot = InBlockSpend {
            txid_position,
            // A distance that goes too far wraps: no transaction is at that place, and it is refused
            // when the levels are found.
            spent_place: self.spending_place.wrapping_sub(distance),
        };
        self.count += presence as u32;
        Ok(())
    }
}

fn shared_shape(shapes: &[SharedShape], number: u8) -> Rebuilt<SharedShape> {
    let shape = shapes.get(usize::from(number).wrapping_sub(1));
    shape.copied().ok_or_else(|| {
        refused(ShapeError::UnknownShape {
            number,
            shared_shape_count: shapes.len(),
        })
    })
}

/// A place in a window as an offset between positions.
#[inline(always)]
#[expect(
    clippy::cast_possible_truncation,
    reason = "at most the 128 bytes of a window"
)]
fn offset_of(place_in_window: usize) -> u32 {
    place_in_window as u32
}

#[cold]
#[inline(never)]
fn write_long_size(window: &mut Window, size: u32) -> u32 {
    let mut bytes = Vec::with_capacity(size_of::<u32>() + 1);
    write_compact_size(&mut bytes, u64::from(size));
    for (slot, byte) in window.iter_mut().zip(&bytes) {
        *slot = *byte;
    }
    offset_of(bytes.len())
}

#[cfg(test)]
mod tests;
