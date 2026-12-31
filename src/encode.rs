// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Packs a serialized block.
//!
//! Each field goes to its stream; the result is then decoded and compared with the block: a
//! packed form that would not give back the exact bytes is never returned.

use std::collections::HashMap;
use std::fmt;

use bitcoin2050_compact_encoding::{
    classify_output_script, compress_amount, write_container, write_leb128,
};
use bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES;
use bitcoin2050_primitives::{
    BlockView, DecodeError, InputView, OutPoint, OutputView, TransactionView, Txid,
};

use crate::decode::{BlockDecodeError, decode_block};
use crate::format::{
    InputShape, MAX_BLOCK_SIZE_BYTES, PACKED_FORMAT_VERSION, PrevoutForm, ScriptSigForm,
    SequenceCode, TRANSACTION_WITH_WITNESS, TRANSACTION_WITHOUT_WITNESS,
};
use crate::record::RecordError;
use crate::script_pushes::{canonical_push_items, count_canonical_pushes};
use crate::sizes::size_as_u64;
use crate::stack_item::{ClassifiedItem, StackItemShape, classify_stack_item};
use crate::txid_hash::TxidHashState;

/// The position of each transaction already packed, by its txid.
type EarlierPositions = HashMap<Txid, usize, TxidHashState>;

/// Why a block was not packed. Keep its raw bytes then: [`store_block`](crate::store_block)
/// does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockEncodeError {
    /// The bytes are not one serialized block.
    NotABlock(DecodeError),
    /// The block is larger than any that a node takes, 4,000,000 bytes: it could be packed, and not opened.
    AboveSizeLimit {
        /// Its size.
        size_bytes: usize,
    },
    /// An output amount is negative or above 21 million coins: no valid block holds one.
    AmountOutOfRange {
        /// The amount as serialized.
        serialized_amount: i64,
    },
    /// The packed block does not decode to the same bytes: a defect of this crate, caught
    /// before anything is returned.
    RoundTripMismatch,
    /// The packed block does not decode at all: a defect of this crate.
    RoundTripFailed(BlockDecodeError),
    /// The record of the packed block does not open: a defect of this crate.
    RecordUnreadable(RecordError),
}

impl fmt::Display for BlockEncodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlockEncodeError::NotABlock(error) => write!(formatter, "not a block: {error}"),
            BlockEncodeError::AboveSizeLimit { size_bytes } => write!(
                formatter,
                "a block of {size_bytes} bytes, and no block has more than {MAX_BLOCK_SIZE_BYTES}"
            ),
            BlockEncodeError::AmountOutOfRange { serialized_amount } => write!(
                formatter,
                "an output of {serialized_amount} satoshis, which no valid block holds"
            ),
            BlockEncodeError::RoundTripMismatch => {
                formatter.write_str("the packed block does not give the block back")
            }
            BlockEncodeError::RoundTripFailed(error) => {
                write!(formatter, "the packed block does not decode: {error}")
            }
            BlockEncodeError::RecordUnreadable(error) => {
                write!(formatter, "the record made does not open: {error}")
            }
        }
    }
}

impl std::error::Error for BlockEncodeError {}

/// The streams being written.
struct BlockStreamWriter {
    header: Vec<u8>,
    structure: Vec<u8>,
    txids: Vec<u8>,
    amounts: Vec<u8>,
    script_payloads: Vec<u8>,
    signatures: Vec<u8>,
    public_keys: Vec<u8>,
    verbatim: Vec<u8>,
}

impl BlockStreamWriter {
    /// Empty streams, each with room for a quarter of the block: the largest seldom takes more, and
    /// what is not written takes no memory.
    fn for_block(block_size_bytes: usize) -> BlockStreamWriter {
        let stream = || Vec::with_capacity(block_size_bytes / 4);
        BlockStreamWriter {
            header: Vec::with_capacity(BLOCK_HEADER_SIZE_BYTES),
            structure: stream(),
            txids: stream(),
            amounts: stream(),
            script_payloads: stream(),
            signatures: stream(),
            public_keys: stream(),
            verbatim: stream(),
        }
    }

    fn finish(&self) -> Vec<u8> {
        write_container(
            PACKED_FORMAT_VERSION,
            &[
                &self.header,
                &self.structure,
                &self.txids,
                &self.amounts,
                &self.script_payloads,
                &self.signatures,
                &self.public_keys,
                &self.verbatim,
            ],
        )
    }

    fn write_structure_value(&mut self, value: u64) {
        write_leb128(&mut self.structure, value);
    }

    fn write_structure_size(&mut self, size: usize) {
        self.write_structure_value(size_as_u64(size));
    }

    fn write_verbatim(&mut self, bytes: &[u8]) {
        self.write_structure_size(bytes.len());
        self.verbatim.extend_from_slice(bytes);
    }
}

/// Packs one serialized block, and checks that it decodes back to the same bytes.
///
/// # Errors
///
/// [`BlockEncodeError::NotABlock`], [`BlockEncodeError::AboveSizeLimit`] or
/// [`BlockEncodeError::AmountOutOfRange`]: nothing a valid chain holds. The other errors are defects of this crate.
pub fn encode_block(block_bytes: &[u8]) -> Result<Vec<u8>, BlockEncodeError> {
    let view = BlockView::decode_exact(block_bytes).map_err(BlockEncodeError::NotABlock)?;
    let size_bytes = block_bytes.len();
    if size_bytes > MAX_BLOCK_SIZE_BYTES {
        return Err(BlockEncodeError::AboveSizeLimit { size_bytes });
    }
    let mut writer = BlockStreamWriter::for_block(block_bytes.len());
    let header_bytes = block_bytes
        .get(..BLOCK_HEADER_SIZE_BYTES)
        .unwrap_or_default();
    writer.header.extend_from_slice(header_bytes);
    writer.write_structure_size(view.transactions.len());
    let mut earlier_positions = EarlierPositions::with_capacity_and_hasher(
        view.transactions.len(),
        TxidHashState::default(),
    );
    for (position, (transaction, txid)) in view.transactions.iter().zip(view.txids()).enumerate() {
        encode_transaction(&mut writer, transaction, &earlier_positions)?;
        earlier_positions.entry(txid).or_insert(position);
    }
    let packed_block = writer.finish();
    let decoded = decode_block(&packed_block).map_err(BlockEncodeError::RoundTripFailed)?;
    if decoded != block_bytes {
        return Err(BlockEncodeError::RoundTripMismatch);
    }
    Ok(packed_block)
}

fn encode_transaction(
    writer: &mut BlockStreamWriter,
    transaction: &TransactionView<'_>,
    earlier_positions: &EarlierPositions,
) -> Result<(), BlockEncodeError> {
    writer.write_structure_value(u64::from(transaction.version().cast_unsigned()));
    let witness_flag = if transaction.has_witness() {
        TRANSACTION_WITH_WITNESS
    } else {
        TRANSACTION_WITHOUT_WITNESS
    };
    writer.structure.push(witness_flag);
    writer.write_structure_size(transaction.inputs().len());
    for input in transaction.inputs() {
        encode_input(writer, input, earlier_positions);
    }
    writer.write_structure_size(transaction.outputs().len());
    for output in transaction.outputs() {
        encode_output(writer, output)?;
    }
    if transaction.has_witness() {
        for input in transaction.inputs() {
            encode_witness(writer, input);
        }
    }
    writer.write_structure_value(u64::from(transaction.lock_time()));
    Ok(())
}

fn encode_input(
    writer: &mut BlockStreamWriter,
    input: &InputView<'_>,
    earlier_positions: &EarlierPositions,
) {
    let previous_output = input.previous_output();
    let earlier_position = earlier_positions.get(&previous_output.txid).copied();
    let script_sig = input.script_sig();
    let push_count = count_canonical_pushes(script_sig);
    let shape = InputShape {
        prevout: prevout_form(previous_output, earlier_position),
        script_sig: script_sig_form(script_sig, push_count),
        sequence: SequenceCode::for_sequence(input.sequence()),
    };
    writer.structure.push(shape.code());
    encode_previous_output(writer, shape.prevout, previous_output, earlier_position);
    encode_script_sig(writer, shape.script_sig, script_sig, push_count);
    if shape.sequence == SequenceCode::Other {
        writer.write_structure_value(u64::from(input.sequence()));
    }
}

fn prevout_form(previous_output: OutPoint, earlier_position: Option<usize>) -> PrevoutForm {
    if previous_output == OutPoint::NULL {
        return PrevoutForm::Null;
    }
    match earlier_position {
        Some(_) => PrevoutForm::InBlock,
        None => PrevoutForm::External,
    }
}

fn script_sig_form(script_sig: &[u8], push_count: Option<usize>) -> ScriptSigForm {
    if script_sig.is_empty() {
        return ScriptSigForm::Empty;
    }
    match push_count {
        Some(_) => ScriptSigForm::Pushes,
        None => ScriptSigForm::Verbatim,
    }
}

fn encode_previous_output(
    writer: &mut BlockStreamWriter,
    prevout: PrevoutForm,
    previous_output: OutPoint,
    earlier_position: Option<usize>,
) {
    match (prevout, earlier_position) {
        (PrevoutForm::Null, _) => return,
        (PrevoutForm::InBlock, Some(position)) => writer.write_structure_size(position),
        (PrevoutForm::External | PrevoutForm::InBlock, _) => writer
            .txids
            .extend_from_slice(previous_output.txid.as_hash().as_bytes()),
    }
    writer.write_structure_value(u64::from(previous_output.output_index));
}

fn encode_script_sig(
    writer: &mut BlockStreamWriter,
    form: ScriptSigForm,
    script_sig: &[u8],
    push_count: Option<usize>,
) {
    match (form, push_count) {
        (ScriptSigForm::Pushes, Some(count)) => {
            writer.write_structure_size(count);
            for item in canonical_push_items(script_sig) {
                encode_item(writer, item);
            }
        }
        (ScriptSigForm::Verbatim, _) => writer.write_verbatim(script_sig),
        (ScriptSigForm::Empty | ScriptSigForm::Pushes, _) => {}
    }
}

fn encode_output(
    writer: &mut BlockStreamWriter,
    output: &OutputView<'_>,
) -> Result<(), BlockEncodeError> {
    let serialized_amount = output.value().0;
    let out_of_range = BlockEncodeError::AmountOutOfRange { serialized_amount };
    let amount_sats = u64::try_from(serialized_amount).map_err(|_| out_of_range.clone())?;
    let compressed = compress_amount(amount_sats).map_err(|_| out_of_range)?;
    write_leb128(&mut writer.amounts, compressed);
    let classified = classify_output_script(output.script_pubkey());
    writer.structure.push(classified.kind.code());
    match classified.kind.payload_size_bytes() {
        Some(_) => writer
            .script_payloads
            .extend_from_slice(classified.stored_bytes),
        None => writer.write_verbatim(classified.stored_bytes),
    }
    Ok(())
}

fn encode_witness(writer: &mut BlockStreamWriter, input: &InputView<'_>) {
    let witness = input.witness();
    writer.write_structure_size(witness.item_count());
    for item in witness.items() {
        encode_item(writer, item);
    }
}

fn encode_item(writer: &mut BlockStreamWriter, item: &[u8]) {
    match classify_stack_item(item) {
        ClassifiedItem::Verbatim(bytes) => {
            writer.structure.push(StackItemShape::Verbatim.code());
            writer.write_verbatim(bytes);
        }
        ClassifiedItem::EcdsaSignature(parts) => {
            writer.structure.push(StackItemShape::EcdsaSignature.code());
            // Each part fits a DER one-byte length, so these sizes are bytes.
            let r_size = u8::try_from(parts.r_value.len()).unwrap_or(u8::MAX);
            let s_size = u8::try_from(parts.s_value.len()).unwrap_or(u8::MAX);
            writer
                .structure
                .extend_from_slice(&[r_size, s_size, parts.sighash]);
            writer.signatures.extend_from_slice(parts.r_value);
            writer.signatures.extend_from_slice(parts.s_value);
        }
        ClassifiedItem::CompressedKey {
            parity,
            x_coordinate,
        } => {
            writer.structure.push(parity.shape().code());
            writer.public_keys.extend_from_slice(x_coordinate);
        }
        ClassifiedItem::Schnorr { shape, signature } => {
            writer.structure.push(shape.code());
            writer.signatures.extend_from_slice(signature);
        }
    }
}
