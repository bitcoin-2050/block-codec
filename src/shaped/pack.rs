// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Packs a block by its shapes. `rebuild` reads each value in the order it is written here.

mod items;

use std::cmp::Reverse;
use std::collections::HashMap;

use bitcoin2050_compact_encoding::{classify_output_script, compress_amount, write_leb128};
use bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
use bitcoin2050_primitives::{BlockView, InputView, OutPoint, OutputView, TransactionView};

use self::items::{ShapedItem, shape_of_item};
use super::repeated_values::RepeatedValues;
use super::shape_codes::{
    HAS_LOCK_TIME_FLAG, HAS_WITNESS_FLAG, InputForm, InputScriptForm, ItemForm, MAX_SHARED_SHAPES,
    PreviousOutputForm, SINGLE_SHAPE, WIDE_VALUE, WitnessForm,
};
use super::signature_numbers::NumberSizes;
use super::spent_in_block::InBlockSpends;
use super::streams::ShapedBlock;
use crate::encode::BlockEncodeError;
use crate::format::SequenceCode;
use crate::script_pushes::{canonical_push_items, count_canonical_pushes};
use crate::sizes::size_as_u64;

/// Flags are written 32 at a time.
const FLAGS_PER_WORD: usize = 32;
/// The versions that the flags of a shape hold.
const USUAL_VERSIONS: std::ops::RangeInclusive<u32> = 1..=3;

/// Packs one serialized block. What it gives is not checked here:
/// [`store_block`](crate::store_block) rebuilds it and compares.
///
/// # Errors
///
/// [`BlockEncodeError::NotABlock`] or [`BlockEncodeError::AmountOutOfRange`].
pub(crate) fn pack_block(block_bytes: &[u8]) -> Result<ShapedBlock, BlockEncodeError> {
    let block = BlockView::decode_exact(block_bytes).map_err(BlockEncodeError::NotABlock)?;
    let mut writer = ShapeWriter::default();
    writer.write_header(block_bytes, block.transactions.len());
    let mut spend_distances = InBlockSpends::find(&block, block_bytes.len()).into_distances();
    let mut shapes = Vec::with_capacity(block.transactions.len());
    for transaction in &block.transactions {
        shapes.push(writer.write_transaction(transaction, &mut spend_distances)?);
    }
    writer.write_shapes(&shapes);
    Ok(writer.finish())
}

/// The streams being written.
#[derive(Default)]
struct ShapeWriter {
    header: Vec<u8>,
    txids: RepeatedValues<32>,
    short_hashes: RepeatedValues<20>,
    long_hashes: RepeatedValues<32>,
    /// A key by its x coordinate: one that comes again with the other parity is still a repeat.
    public_keys: RepeatedValues<32>,
    signatures: Vec<u8>,
    flags: FlagWriter,
    amounts: Vec<u8>,
    shape_numbers: Vec<u8>,
    output_indexes: Vec<u8>,
    shared_shapes: Vec<u8>,
    single_shapes: Vec<u8>,
    distances: Vec<u8>,
    sizes: Vec<u8>,
    wide_values: Vec<u8>,
    verbatim: Vec<u8>,
}

impl ShapeWriter {
    fn write_header(&mut self, block_bytes: &[u8], transaction_count: usize) {
        let header = block_bytes.get(..BLOCK_HEADER_SIZE_BYTES);
        self.header.extend_from_slice(header.unwrap_or_default());
        for value in [block_bytes.len(), transaction_count] {
            self.header
                .extend_from_slice(&on_four_bytes(value).to_le_bytes());
        }
    }

    /// Writes the values of a transaction to their streams, and gives its shape.
    fn write_transaction(
        &mut self,
        transaction: &TransactionView<'_>,
        spend_distances: &mut impl Iterator<Item = Option<u16>>,
    ) -> Result<Vec<u8>, BlockEncodeError> {
        let version = transaction.version().cast_unsigned();
        let lock_time = transaction.lock_time();
        let mut flags = 0;
        match u8::try_from(version) {
            Ok(usual_version) if USUAL_VERSIONS.contains(&version) => flags |= usual_version,
            Ok(_) | Err(_) => self.write_wide_value(version),
        }
        if transaction.has_witness() {
            flags |= HAS_WITNESS_FLAG;
        }
        if lock_time != 0 {
            flags |= HAS_LOCK_TIME_FLAG;
        }
        let mut shape = vec![flags];
        write_count(&mut shape, transaction.inputs().len());
        for input in transaction.inputs() {
            let spend_distance = spend_distances.next().flatten();
            self.write_input(&mut shape, input, spend_distance);
        }
        write_count(&mut shape, transaction.outputs().len());
        for output in transaction.outputs() {
            self.write_output(&mut shape, output)?;
        }
        if transaction.has_witness() {
            for input in transaction.inputs() {
                self.write_witness(&mut shape, input);
            }
        }
        if lock_time != 0 {
            self.write_wide_value(lock_time);
        }
        Ok(shape)
    }

    fn write_input(&mut self, shape: &mut Vec<u8>, input: &InputView<'_>, distance: Option<u16>) {
        let previous_output = self.write_previous_output(input.previous_output(), distance);
        let sequence = SequenceCode::for_sequence(input.sequence());
        // An input that spends nothing writes its sequence in every case: the reader branches once.
        if sequence == SequenceCode::Other || previous_output == PreviousOutputForm::Null {
            self.write_wide_value(input.sequence());
        }
        let script_sig = input.script_sig();
        let push_count = count_canonical_pushes(script_sig);
        let items: Vec<ShapedItem<'_>> = match push_count {
            Some(_) => canonical_push_items(script_sig)
                .map(shape_of_item)
                .collect(),
            None => Vec::new(),
        };
        let script = script_form(script_sig, &items);
        let form = InputForm {
            previous_output,
            script,
            sequence,
        };
        shape.push(form.code());
        match script {
            InputScriptForm::Empty => {}
            InputScriptForm::Verbatim => self.write_verbatim(script_sig),
            InputScriptForm::Pushes => {
                write_count(shape, items.len());
                self.write_items(shape, &items);
            }
            InputScriptForm::SignatureAndKey
            | InputScriptForm::ShortSignatureAndKey
            | InputScriptForm::KeyHashProgram => {
                for item in &items {
                    self.write_item_values(item);
                }
            }
        }
    }

    fn write_previous_output(
        &mut self,
        previous_output: OutPoint,
        distance: Option<u16>,
    ) -> PreviousOutputForm {
        if previous_output == OutPoint::NULL {
            // Read as every other index, then covered.
            self.output_indexes.push(0);
            return PreviousOutputForm::Null;
        }
        let form = if let Some(distance) = distance {
            self.write_distance(distance);
            PreviousOutputForm::InBlock
        } else {
            let txid = previous_output.txid.as_hash().as_bytes();
            let repeated = self.txids.write_once(txid);
            self.write_repeat(repeated);
            PreviousOutputForm::WrittenTxid
        };
        let output_index = self.small_or_wide(previous_output.output_index);
        self.output_indexes.push(output_index);
        form
    }

    fn write_output(
        &mut self,
        shape: &mut Vec<u8>,
        output: &OutputView<'_>,
    ) -> Result<(), BlockEncodeError> {
        let serialized_amount = output.value().0;
        let out_of_range = BlockEncodeError::AmountOutOfRange { serialized_amount };
        let amount_sats = u64::try_from(serialized_amount).map_err(|_| out_of_range.clone())?;
        // Only its bounds: the amount is written as it is, smaller than the compressed one.
        compress_amount(amount_sats).map_err(|_| out_of_range)?;
        write_leb128(&mut self.amounts, amount_sats);
        let classified = classify_output_script(output.script_pubkey());
        shape.push(classified.kind.code());
        if classified.kind.payload_size_bytes().is_none() {
            self.write_verbatim(classified.stored_bytes);
            return Ok(());
        }
        if let Ok(short_hash) = classified.stored_bytes.try_into() {
            self.write_short_hash(short_hash);
            return Ok(());
        }
        // One hash or key of 32 bytes, the two coordinates of a key, or nothing.
        let (long_values, _) = classified.stored_bytes.as_chunks::<32>();
        for long_value in long_values {
            self.write_long_hash(long_value);
        }
        Ok(())
    }

    fn write_witness(&mut self, shape: &mut Vec<u8>, input: &InputView<'_>) {
        let items: Vec<ShapedItem<'_>> = input.witness().items().map(shape_of_item).collect();
        let form = witness_form(&items);
        shape.push(form as u8);
        if form == WitnessForm::Items {
            write_count(shape, items.len());
            self.write_items(shape, &items);
            return;
        }
        for item in &items {
            self.write_item_values(item);
        }
    }

    fn write_items(&mut self, shape: &mut Vec<u8>, items: &[ShapedItem<'_>]) {
        for item in items {
            shape.push(item.form() as u8);
            self.write_item_values(item);
        }
    }

    fn write_item_values(&mut self, item: &ShapedItem<'_>) {
        match item {
            ShapedItem::Empty => {}
            ShapedItem::Verbatim(bytes) => self.write_verbatim(bytes),
            ShapedItem::Signature { numbers, .. } => self.signatures.extend_from_slice(numbers),
            ShapedItem::SignatureWithSighash { numbers, sighash } => {
                self.signatures.extend_from_slice(numbers);
                self.sizes.push(*sighash);
            }
            ShapedItem::FramedSignature {
                r_value,
                s_value,
                sizes_and_sighash,
            } => {
                self.sizes.extend_from_slice(sizes_and_sighash);
                self.signatures.extend_from_slice(r_value);
                self.signatures.extend_from_slice(s_value);
            }
            ShapedItem::CompressedKey {
                is_odd,
                x_coordinate,
            } => {
                let repeated = self.public_keys.write_once(x_coordinate);
                self.flags.push(repeated.is_some());
                self.flags.push(*is_odd);
                if let Some(distance) = repeated {
                    self.write_distance(distance);
                }
            }
            ShapedItem::Schnorr(signature) => self.signatures.extend_from_slice(*signature),
            ShapedItem::SchnorrWithSighash { signature, sighash } => {
                self.signatures.extend_from_slice(*signature);
                self.sizes.push(*sighash);
            }
            ShapedItem::KeyHashProgram(hash) => self.write_short_hash(hash),
            ShapedItem::ScriptHashProgram(hash) => self.write_long_hash(hash),
        }
    }

    fn write_short_hash(&mut self, hash: &[u8; 20]) {
        let repeated = self.short_hashes.write_once(hash);
        self.write_repeat(repeated);
    }

    fn write_long_hash(&mut self, hash: &[u8; 32]) {
        let repeated = self.long_hashes.write_once(hash);
        self.write_repeat(repeated);
    }

    fn write_repeat(&mut self, repeated: Option<u16>) {
        self.flags.push(repeated.is_some());
        if let Some(distance) = repeated {
            self.write_distance(distance);
        }
    }

    fn write_distance(&mut self, distance: u16) {
        self.distances.extend_from_slice(&distance.to_le_bytes());
    }

    fn write_verbatim(&mut self, bytes: &[u8]) {
        let size = self.small_or_wide(on_four_bytes(bytes.len()));
        self.sizes.push(size);
        self.verbatim.extend_from_slice(bytes);
    }

    /// The byte that holds `value`, or the one that says that it is written on four bytes.
    fn small_or_wide(&mut self, value: u32) -> u8 {
        match u8::try_from(value) {
            Ok(small) if small != WIDE_VALUE => small,
            Ok(_) | Err(_) => {
                self.write_wide_value(value);
                WIDE_VALUE
            }
        }
    }

    fn write_wide_value(&mut self, value: u32) {
        self.wide_values.extend_from_slice(&value.to_le_bytes());
    }

    /// Numbers the shapes that several transactions share, the most common first, and writes for each
    /// transaction the number of its own, or its shape when it is alone to have it.
    fn write_shapes(&mut self, shapes: &[Vec<u8>]) {
        let mut use_counts: HashMap<&[u8], usize> = HashMap::new();
        for shape in shapes {
            *use_counts.entry(shape).or_default() += 1;
        }
        let mut shared: Vec<(&[u8], usize)> = use_counts.into_iter().collect();
        shared.retain(|(_, use_count)| *use_count > 1);
        // The order of the bytes among equals: a block has one packed form.
        shared.sort_unstable_by_key(|(shape, use_count)| (Reverse(*use_count), *shape));
        shared.truncate(MAX_SHARED_SHAPES);
        let mut numbers: HashMap<&[u8], u8> = HashMap::with_capacity(shared.len());
        for (number, (shape, _)) in (SINGLE_SHAPE + 1..=u8::MAX).zip(&shared) {
            numbers.insert(shape, number);
            write_count(&mut self.shared_shapes, shape.len());
            self.shared_shapes.extend_from_slice(shape);
        }
        for shape in shapes {
            let number = numbers.get(shape.as_slice()).copied();
            self.shape_numbers.push(number.unwrap_or(SINGLE_SHAPE));
            if number.is_none() {
                self.single_shapes.extend_from_slice(shape);
            }
        }
    }

    fn finish(self) -> ShapedBlock {
        let uncompressed = [
            self.header,
            self.txids.into_bytes(),
            self.short_hashes.into_bytes(),
            self.long_hashes.into_bytes(),
            self.public_keys.into_bytes(),
            self.signatures,
            self.flags.bytes,
            self.amounts,
            self.shape_numbers,
            self.output_indexes,
        ];
        let codes = [
            self.shared_shapes,
            self.single_shapes,
            self.distances,
            self.sizes,
            self.wide_values,
        ];
        let streams = uncompressed.iter().chain(&codes).chain([&self.verbatim]);
        let mut sizes = [0; super::streams::STREAM_COUNT];
        for (size, stream) in sizes.iter_mut().zip(streams) {
            *size = stream.len();
        }
        ShapedBlock {
            sizes,
            uncompressed: uncompressed.concat(),
            codes: codes.concat(),
            verbatim: self.verbatim,
        }
    }
}

/// Flags, the first one in the lowest bit of the first byte, in whole words of 32.
#[derive(Default)]
struct FlagWriter {
    bytes: Vec<u8>,
    count: usize,
}

impl FlagWriter {
    fn push(&mut self, flag: bool) {
        if self.count.is_multiple_of(FLAGS_PER_WORD) {
            self.bytes.extend_from_slice(&[0; FLAGS_PER_WORD / 8]);
        }
        if let Some(byte) = self.bytes.get_mut(self.count / 8) {
            *byte |= u8::from(flag) << (self.count % 8);
        }
        self.count += 1;
    }
}

fn script_form(script_sig: &[u8], items: &[ShapedItem<'_>]) -> InputScriptForm {
    if script_sig.is_empty() {
        return InputScriptForm::Empty;
    }
    match items {
        [] => InputScriptForm::Verbatim,
        [ShapedItem::KeyHashProgram(_)] => InputScriptForm::KeyHashProgram,
        [
            ShapedItem::Signature { sizes, .. },
            ShapedItem::CompressedKey { .. },
        ] => match sizes {
            NumberSizes::Full => InputScriptForm::SignatureAndKey,
            NumberSizes::Short => InputScriptForm::ShortSignatureAndKey,
        },
        _ => InputScriptForm::Pushes,
    }
}

fn witness_form(items: &[ShapedItem<'_>]) -> WitnessForm {
    match items {
        [] => WitnessForm::Empty,
        [ShapedItem::Schnorr(_)] => WitnessForm::Schnorr,
        [
            ShapedItem::Signature { sizes, .. },
            ShapedItem::CompressedKey { .. },
        ] => match sizes {
            NumberSizes::Full => WitnessForm::SignatureAndKey,
            NumberSizes::Short => WitnessForm::ShortSignatureAndKey,
        },
        _ => WitnessForm::Items,
    }
}

impl ShapedItem<'_> {
    fn form(&self) -> ItemForm {
        match self {
            ShapedItem::Empty => ItemForm::Empty,
            ShapedItem::Verbatim(_) => ItemForm::Verbatim,
            ShapedItem::Signature { sizes, .. } => match sizes {
                NumberSizes::Full => ItemForm::Signature,
                NumberSizes::Short => ItemForm::ShortSignature,
            },
            ShapedItem::SignatureWithSighash { .. } => ItemForm::SignatureWithSighash,
            ShapedItem::FramedSignature { .. } => ItemForm::FramedSignature,
            ShapedItem::CompressedKey { .. } => ItemForm::CompressedKey,
            ShapedItem::Schnorr(_) => ItemForm::Schnorr,
            ShapedItem::SchnorrWithSighash { .. } => ItemForm::SchnorrWithSighash,
            ShapedItem::KeyHashProgram(_) => ItemForm::KeyHashProgram,
            ShapedItem::ScriptHashProgram(_) => ItemForm::ScriptHashProgram,
        }
    }
}

fn write_count(shape: &mut Vec<u8>, count: usize) {
    write_leb128(shape, size_as_u64(count));
}

/// A size on 32 bits: exact, for no part of a block is larger than the 32 MiB that decode.
fn on_four_bytes(size: usize) -> u32 {
    u32::try_from(size).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests;
