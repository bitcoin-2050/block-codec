// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Gives a packed block back.
//!
//! The bytes may be damaged, or made to harm. Every count is compared with the bytes left in its
//! stream before any loop, no length can pass the end of its stream, and the block stops growing
//! at the largest one consensus allows, [`MAX_BLOCK_SIZE_BYTES`].

use std::fmt;

use bitcoin2050_compact_encoding::{
    AmountError, ContainerError, OutputScriptKind, PayloadSizeMismatch, StreamCursor,
    StreamReadError, append_output_script, decompress_amount, open_container,
};
use bitcoin2050_primitives::constants::{
    BLOCK_HEADER_SIZE_BYTES, COMPACT_SIZE_U16_PREFIX, SEGWIT_MARKER, SEGWIT_WITNESS_FLAG,
};
use bitcoin2050_primitives::{
    ByteReader, ByteSink, DecodeError, OutPoint, TransactionView, Txid, write_compact_size,
};

use crate::format::{
    BLOCK_STREAM_COUNT, BlockStream, InputShape, MAX_BLOCK_SIZE_BYTES, PACKED_FORMAT_VERSION,
    PrevoutForm, ScriptSigForm, TRANSACTION_WITH_WITNESS, TRANSACTION_WITHOUT_WITNESS,
    TXID_SIZE_BYTES,
};
use crate::script_pushes::{PushError, append_push_opcode};
use crate::shaped::ShapeError;
use crate::sizes::size_as_u64;
use crate::stack_item::{
    COMPRESSED_KEY_SIZE_BYTES, ClassifiedItem, EcdsaSignatureParts, KeyParity,
    SCHNORR_SIGNATURE_SIZE_BYTES, SCHNORR_SIGNATURE_WITH_SIGHASH_SIZE_BYTES, StackItemError,
    StackItemShape,
};
use crate::txid::txid_of;

/// Bytes of the x coordinate of a compressed key.
const X_COORDINATE_SIZE_BYTES: usize = COMPRESSED_KEY_SIZE_BYTES - 1;

/// Why a packed block could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockDecodeError {
    /// The streams cannot be told apart.
    Container(ContainerError),
    /// A stream is truncated, holds a malformed value, or is not used up.
    Stream(StreamReadError<BlockStream>),
    /// The witness flag of a transaction is neither 0 nor 1.
    UnknownTransactionFlag {
        /// The flag read.
        flag: u8,
    },
    /// An input shape code that is none of the 45 defined.
    UnknownInputShape {
        /// The code read.
        code: u8,
    },
    /// An output script kind code that no kind uses.
    UnknownOutputScriptKind {
        /// The code read.
        code: u8,
    },
    /// A stack item shape code that no shape uses.
    UnknownItemShape {
        /// The code read.
        code: u8,
    },
    /// An input refers to a transaction that is not before it in the block.
    ReferenceToLaterTransaction {
        /// The position referred to.
        referenced_position: usize,
        /// The position of the transaction that refers to it.
        current_position: usize,
    },
    /// The transaction an input refers to does not decode, so it has no txid.
    ReferencedTransactionUndecodable {
        /// The position referred to.
        referenced_position: usize,
        /// Why it does not decode.
        error: DecodeError,
    },
    /// The payload of an output script has not the size of its kind.
    OutputScript(PayloadSizeMismatch),
    /// An amount above 21 million coins.
    Amount(AmountError),
    /// A pushed item is too long to push.
    Push(PushError),
    /// An ECDSA signature's parts do not fit its DER lengths.
    StackItem(StackItemError),
    /// The block was packed by its shapes, and they do not give it back.
    Shape(ShapeError),
    /// The decoded block would exceed the consensus size of a block.
    BlockAboveSizeLimit {
        /// The limit, in bytes.
        limit_bytes: usize,
    },
}

impl fmt::Display for BlockDecodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlockDecodeError::Container(error) => write!(formatter, "{error}"),
            BlockDecodeError::Stream(error) => write!(formatter, "{error}"),
            BlockDecodeError::UnknownTransactionFlag { flag } => {
                write!(formatter, "unknown transaction flag {flag}")
            }
            BlockDecodeError::UnknownInputShape { code } => {
                write!(formatter, "unknown input code {code}")
            }
            BlockDecodeError::UnknownOutputScriptKind { code } => {
                write!(formatter, "unknown output script code {code}")
            }
            BlockDecodeError::UnknownItemShape { code } => {
                write!(formatter, "unknown stack item code {code}")
            }
            BlockDecodeError::ReferenceToLaterTransaction {
                referenced_position,
                current_position,
            } => write!(
                formatter,
                "transaction {current_position} spends transaction {referenced_position}, which is not before it"
            ),
            BlockDecodeError::ReferencedTransactionUndecodable {
                referenced_position,
                error,
            } => write!(
                formatter,
                "transaction {referenced_position}, spent in the block, does not decode: {error}"
            ),
            BlockDecodeError::OutputScript(error) => write!(formatter, "{error}"),
            BlockDecodeError::Amount(error) => write!(formatter, "{error}"),
            BlockDecodeError::Push(error) => write!(formatter, "{error}"),
            BlockDecodeError::StackItem(error) => write!(formatter, "{error}"),
            BlockDecodeError::Shape(error) => write!(formatter, "{error}"),
            BlockDecodeError::BlockAboveSizeLimit { limit_bytes } => {
                write!(formatter, "a block of more than {limit_bytes} bytes")
            }
        }
    }
}

impl std::error::Error for BlockDecodeError {}

impl From<StreamReadError<BlockStream>> for BlockDecodeError {
    fn from(error: StreamReadError<BlockStream>) -> Self {
        BlockDecodeError::Stream(error)
    }
}

/// One cursor per stream.
struct BlockStreamCursors<'container> {
    header: StreamCursor<'container, BlockStream>,
    structure: StreamCursor<'container, BlockStream>,
    txids: StreamCursor<'container, BlockStream>,
    amounts: StreamCursor<'container, BlockStream>,
    script_payloads: StreamCursor<'container, BlockStream>,
    signatures: StreamCursor<'container, BlockStream>,
    public_keys: StreamCursor<'container, BlockStream>,
    verbatim: StreamCursor<'container, BlockStream>,
}

impl<'container> BlockStreamCursors<'container> {
    fn new(streams: [&'container [u8]; BLOCK_STREAM_COUNT]) -> Self {
        let [
            header,
            structure,
            txids,
            amounts,
            script_payloads,
            signatures,
            public_keys,
            verbatim,
        ] = streams;
        BlockStreamCursors {
            header: StreamCursor::new(BlockStream::Header, header),
            structure: StreamCursor::new(BlockStream::Structure, structure),
            txids: StreamCursor::new(BlockStream::Txids, txids),
            amounts: StreamCursor::new(BlockStream::Amounts, amounts),
            script_payloads: StreamCursor::new(BlockStream::ScriptPayloads, script_payloads),
            signatures: StreamCursor::new(BlockStream::Signatures, signatures),
            public_keys: StreamCursor::new(BlockStream::PublicKeys, public_keys),
            verbatim: StreamCursor::new(BlockStream::Verbatim, verbatim),
        }
    }

    fn expect_all_consumed(&self) -> Result<(), BlockDecodeError> {
        for cursor in [
            &self.header,
            &self.structure,
            &self.txids,
            &self.amounts,
            &self.script_payloads,
            &self.signatures,
            &self.public_keys,
            &self.verbatim,
        ] {
            cursor.expect_end()?;
        }
        Ok(())
    }
}

/// The block being rebuilt, which never grows past its limit: a write that would cross it
/// is dropped and remembered, and the caller checks after each transaction.
struct BoundedOutput {
    bytes: Vec<u8>,
    limit_bytes: usize,
    is_over_limit: bool,
}

impl ByteSink for BoundedOutput {
    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) {
        if let Some(output) = self.room_for(bytes.len()) {
            output.extend_from_slice(bytes);
        }
    }
}

impl BoundedOutput {
    /// An empty output, with room for the usual block: about a third larger than `packed_size_bytes`.
    fn for_packed_block(packed_size_bytes: usize) -> BoundedOutput {
        let usual_size_bytes = packed_size_bytes.saturating_add(packed_size_bytes / 3);
        BoundedOutput {
            bytes: Vec::with_capacity(usual_size_bytes.min(MAX_BLOCK_SIZE_BYTES)),
            limit_bytes: MAX_BLOCK_SIZE_BYTES,
            is_over_limit: false,
        }
    }

    /// The bytes written so far, to append `size_bytes` more; `None`, remembered, when they would
    /// cross the limit.
    #[inline]
    fn room_for(&mut self, size_bytes: usize) -> Option<&mut Vec<u8>> {
        let room_bytes = self.limit_bytes.saturating_sub(self.bytes.len());
        if self.is_over_limit || size_bytes > room_bytes {
            self.is_over_limit = true;
            return None;
        }
        Some(&mut self.bytes)
    }

    fn check_within_limit(&self) -> Result<(), BlockDecodeError> {
        if self.is_over_limit {
            return Err(BlockDecodeError::BlockAboveSizeLimit {
                limit_bytes: self.limit_bytes,
            });
        }
        Ok(())
    }

    /// Writes a count or a length: one byte for nearly all of them.
    #[inline]
    fn write_size(&mut self, size: usize) {
        match u8::try_from(size) {
            Ok(single_byte) if single_byte < COMPACT_SIZE_U16_PREFIX => {
                self.write_bytes(&[single_byte]);
            }
            Ok(_) | Err(_) => write_compact_size(self, size_as_u64(size)),
        }
    }

    fn write_length_prefixed(&mut self, bytes: &[u8]) {
        self.write_size(bytes.len());
        self.write_bytes(bytes);
    }
}

/// Everything decoding accumulates besides the streams.
struct DecodingState {
    output: BoundedOutput,
    transactions: Vec<RebuiltTransaction>,
    /// An input script being rebuilt: its length, written first, is known at its end.
    script: Vec<u8>,
}

/// Where a rebuilt transaction is in the output, and what its txid needs.
struct RebuiltTransaction {
    start: usize,
    end: usize,
    /// `None` when it is serialized without witnesses.
    witness_size_bytes: Option<usize>,
    /// Whether its bytes may not read back as this very transaction: without an input, or with
    /// witnesses that are all empty (BIP144).
    may_read_as_another: bool,
    /// Once a later transaction needed it.
    txid: Option<Txid>,
}

/// The serialized block a packed one stands for, byte for byte what
/// [`encode_block`](crate::encode_block) was given.
///
/// A packed block has no checksum: when a byte of it changed, this may give another block, without an error. Keep one
/// beside it, as zstd can do, or use [`store_block`](crate::store_block), whose records have theirs.
///
/// # Errors
///
/// Any [`BlockDecodeError`].
pub fn decode_block(packed_block: &[u8]) -> Result<Vec<u8>, BlockDecodeError> {
    let streams = open_container::<BLOCK_STREAM_COUNT>(packed_block, PACKED_FORMAT_VERSION)
        .map_err(BlockDecodeError::Container)?;
    let mut cursors = BlockStreamCursors::new(streams);
    let mut state = DecodingState {
        output: BoundedOutput::for_packed_block(packed_block.len()),
        transactions: Vec::new(),
        script: Vec::new(),
    };
    let header = cursors.header.read_bytes(BLOCK_HEADER_SIZE_BYTES)?;
    state.output.write_bytes(header);
    let transaction_count = cursors.structure.read_count()?;
    state.output.write_size(transaction_count);
    for _ in 0..transaction_count {
        let transaction = decode_transaction(&mut cursors, &mut state)?;
        state.output.check_within_limit()?;
        state.transactions.push(transaction);
    }
    cursors.expect_all_consumed()?;
    state.output.check_within_limit()?;
    Ok(state.output.bytes)
}

fn decode_transaction(
    cursors: &mut BlockStreamCursors<'_>,
    state: &mut DecodingState,
) -> Result<RebuiltTransaction, BlockDecodeError> {
    let start = state.output.bytes.len();
    let version = cursors.structure.read_leb128_u32()?;
    state.output.write_bytes(&version.to_le_bytes());
    let has_witness = match cursors.structure.read_byte()? {
        TRANSACTION_WITHOUT_WITNESS => false,
        TRANSACTION_WITH_WITNESS => true,
        flag => return Err(BlockDecodeError::UnknownTransactionFlag { flag }),
    };
    if has_witness {
        state
            .output
            .write_bytes(&[SEGWIT_MARKER, SEGWIT_WITNESS_FLAG]);
    }
    let input_count = cursors.structure.read_count()?;
    state.output.write_size(input_count);
    for _ in 0..input_count {
        decode_input(cursors, state)?;
    }
    let output_count = cursors.structure.read_count()?;
    state.output.write_size(output_count);
    for _ in 0..output_count {
        decode_output(cursors, &mut state.output)?;
    }
    let witness_start = state.output.bytes.len();
    let mut item_count = 0;
    if has_witness {
        for _ in 0..input_count {
            item_count += decode_witness(cursors, &mut state.output)?;
        }
    }
    let witness_size_bytes = state.output.bytes.len() - witness_start;
    let lock_time = cursors.structure.read_leb128_u32()?;
    state.output.write_bytes(&lock_time.to_le_bytes());
    Ok(RebuiltTransaction {
        start,
        end: state.output.bytes.len(),
        witness_size_bytes: has_witness.then_some(witness_size_bytes),
        may_read_as_another: input_count == 0 || (has_witness && item_count == 0),
        txid: None,
    })
}

fn decode_input(
    cursors: &mut BlockStreamCursors<'_>,
    state: &mut DecodingState,
) -> Result<(), BlockDecodeError> {
    let code = cursors.structure.read_byte()?;
    let shape = InputShape::from_code(code).ok_or(BlockDecodeError::UnknownInputShape { code })?;
    decode_previous_output(cursors, state, shape.prevout)?;
    match shape.script_sig {
        ScriptSigForm::Empty => state.output.write_length_prefixed(&[]),
        ScriptSigForm::Pushes => decode_pushes(cursors, state)?,
        ScriptSigForm::Verbatim => {
            let script_sig = read_verbatim(cursors)?;
            state.output.write_length_prefixed(script_sig);
        }
    }
    let sequence = match shape.sequence.implied_sequence() {
        Some(implied) => implied,
        None => cursors.structure.read_leb128_u32()?,
    };
    state.output.write_bytes(&sequence.to_le_bytes());
    Ok(())
}

fn decode_previous_output(
    cursors: &mut BlockStreamCursors<'_>,
    state: &mut DecodingState,
    prevout: PrevoutForm,
) -> Result<(), BlockDecodeError> {
    match prevout {
        PrevoutForm::Null => {
            state
                .output
                .write_bytes(OutPoint::NULL.txid.as_hash().as_bytes());
            state
                .output
                .write_bytes(&OutPoint::NULL.output_index.to_le_bytes());
            return Ok(());
        }
        PrevoutForm::External => {
            let txid = cursors.txids.read_array::<TXID_SIZE_BYTES>()?;
            state.output.write_bytes(&txid);
        }
        PrevoutForm::InBlock => {
            let referenced_position = cursors.structure.read_leb128_usize()?;
            let txid = resolve_in_block_txid(state, referenced_position)?;
            state.output.write_bytes(txid.as_hash().as_bytes());
        }
    }
    let output_index = cursors.structure.read_leb128_u32()?;
    state.output.write_bytes(&output_index.to_le_bytes());
    Ok(())
}

/// The txid of an earlier transaction of the block, hashed from its rebuilt bytes once.
fn resolve_in_block_txid(
    state: &mut DecodingState,
    referenced_position: usize,
) -> Result<Txid, BlockDecodeError> {
    let current_position = state.transactions.len();
    let Some(referenced) = state.transactions.get_mut(referenced_position) else {
        return Err(BlockDecodeError::ReferenceToLaterTransaction {
            referenced_position,
            current_position,
        });
    };
    if let Some(txid) = referenced.txid {
        return Ok(txid);
    }
    // Its bytes are already written: the range always exists.
    let transaction_bytes = state
        .output
        .bytes
        .get(referenced.start..referenced.end)
        .unwrap_or_default();
    let computed_txid = if referenced.may_read_as_another {
        None
    } else {
        txid_of(transaction_bytes, referenced.witness_size_bytes)
    };
    let txid = match computed_txid {
        Some(txid) => txid,
        None => txid_as_read(transaction_bytes, referenced_position)?,
    };
    referenced.txid = Some(txid);
    Ok(txid)
}

/// The txid of the transaction that a reader finds in `transaction_bytes`, if it finds one.
fn txid_as_read(
    transaction_bytes: &[u8],
    referenced_position: usize,
) -> Result<Txid, BlockDecodeError> {
    let mut reader = ByteReader::new(transaction_bytes);
    let transaction = TransactionView::decode(&mut reader).map_err(|error| {
        BlockDecodeError::ReferencedTransactionUndecodable {
            referenced_position,
            error,
        }
    })?;
    Ok(transaction.identifiers().txid)
}

fn decode_pushes(
    cursors: &mut BlockStreamCursors<'_>,
    state: &mut DecodingState,
) -> Result<(), BlockDecodeError> {
    let push_count = cursors.structure.read_count()?;
    state.script.clear();
    for _ in 0..push_count {
        let item = read_item(cursors)?;
        let size_bytes = item.size_bytes().map_err(BlockDecodeError::StackItem)?;
        append_push_opcode(size_bytes, &mut state.script).map_err(BlockDecodeError::Push)?;
        item.append_to(&mut state.script)
            .map_err(BlockDecodeError::StackItem)?;
    }
    state.output.write_length_prefixed(&state.script);
    Ok(())
}

fn decode_output(
    cursors: &mut BlockStreamCursors<'_>,
    output: &mut BoundedOutput,
) -> Result<(), BlockDecodeError> {
    let compressed_amount = cursors.amounts.read_leb128()?;
    let amount_sats = decompress_amount(compressed_amount).map_err(BlockDecodeError::Amount)?;
    output.write_bytes(&amount_sats.to_le_bytes());
    let code = cursors.structure.read_byte()?;
    let kind = OutputScriptKind::from_code(code)
        .ok_or(BlockDecodeError::UnknownOutputScriptKind { code })?;
    let stored_bytes = match kind.payload_size_bytes() {
        Some(payload_size_bytes) => cursors.script_payloads.read_bytes(payload_size_bytes)?,
        None => read_verbatim(cursors)?,
    };
    let script_size_bytes = kind.script_size_bytes().unwrap_or(stored_bytes.len());
    output.write_size(script_size_bytes);
    if let Some(bytes) = output.room_for(script_size_bytes) {
        append_output_script(kind, stored_bytes, bytes).map_err(BlockDecodeError::OutputScript)?;
    }
    Ok(())
}

/// The witness of one input; returns how many items it has.
fn decode_witness(
    cursors: &mut BlockStreamCursors<'_>,
    output: &mut BoundedOutput,
) -> Result<usize, BlockDecodeError> {
    let item_count = cursors.structure.read_count()?;
    output.write_size(item_count);
    for _ in 0..item_count {
        let item = read_item(cursors)?;
        let size_bytes = item.size_bytes().map_err(BlockDecodeError::StackItem)?;
        output.write_size(size_bytes);
        if let Some(bytes) = output.room_for(size_bytes) {
            item.append_to(bytes).map_err(BlockDecodeError::StackItem)?;
        }
    }
    Ok(item_count)
}

fn read_verbatim<'container>(
    cursors: &mut BlockStreamCursors<'container>,
) -> Result<&'container [u8], BlockDecodeError> {
    let size_bytes = cursors.structure.read_leb128_usize()?;
    Ok(cursors.verbatim.read_bytes(size_bytes)?)
}

/// The next item, its parts still in their streams: nothing is copied before its place is known.
fn read_item<'container>(
    cursors: &mut BlockStreamCursors<'container>,
) -> Result<ClassifiedItem<'container>, BlockDecodeError> {
    let code = cursors.structure.read_byte()?;
    let shape =
        StackItemShape::from_code(code).ok_or(BlockDecodeError::UnknownItemShape { code })?;
    Ok(match shape {
        StackItemShape::Verbatim => ClassifiedItem::Verbatim(read_verbatim(cursors)?),
        StackItemShape::EcdsaSignature => {
            ClassifiedItem::EcdsaSignature(read_ecdsa_parts(cursors)?)
        }
        StackItemShape::EvenCompressedKey => ClassifiedItem::CompressedKey {
            parity: KeyParity::Even,
            x_coordinate: cursors.public_keys.read_bytes(X_COORDINATE_SIZE_BYTES)?,
        },
        StackItemShape::OddCompressedKey => ClassifiedItem::CompressedKey {
            parity: KeyParity::Odd,
            x_coordinate: cursors.public_keys.read_bytes(X_COORDINATE_SIZE_BYTES)?,
        },
        StackItemShape::SchnorrSignature => ClassifiedItem::Schnorr {
            shape,
            signature: cursors
                .signatures
                .read_bytes(SCHNORR_SIGNATURE_SIZE_BYTES)?,
        },
        StackItemShape::SchnorrSignatureWithSighash => ClassifiedItem::Schnorr {
            shape,
            signature: cursors
                .signatures
                .read_bytes(SCHNORR_SIGNATURE_WITH_SIGHASH_SIZE_BYTES)?,
        },
    })
}

fn read_ecdsa_parts<'container>(
    cursors: &mut BlockStreamCursors<'container>,
) -> Result<EcdsaSignatureParts<'container>, BlockDecodeError> {
    let r_size = cursors.structure.read_byte()?;
    let s_size = cursors.structure.read_byte()?;
    let sighash = cursors.structure.read_byte()?;
    let r_value = cursors.signatures.read_bytes(usize::from(r_size))?;
    let s_value = cursors.signatures.read_bytes(usize::from(s_size))?;
    Ok(EcdsaSignatureParts {
        r_value,
        s_value,
        sighash,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output_of_at_most(limit_bytes: usize) -> BoundedOutput {
        BoundedOutput {
            bytes: Vec::new(),
            limit_bytes,
            is_over_limit: false,
        }
    }

    /// The last byte a block may have is written; the one after is not, and the block is refused.
    #[test]
    fn breaking_one_byte_past_the_limit_is_dropped_and_remembered() {
        let mut output = output_of_at_most(4);
        output.write_bytes(&[1, 2]);
        output.write_bytes(&[3, 4]);
        assert_eq!(output.check_within_limit(), Ok(()));
        output.write_bytes(&[5]);
        let expected = BlockDecodeError::BlockAboveSizeLimit { limit_bytes: 4 };
        assert_eq!(output.check_within_limit(), Err(expected));
        assert_eq!(output.bytes, [1, 2, 3, 4]);
    }

    /// Room for a third more than the packed block, and never for more than the largest one.
    #[test]
    fn derived_the_room_made_beforehand_follows_the_packed_size() {
        let room_for = |size_bytes| BoundedOutput::for_packed_block(size_bytes).bytes.capacity();
        assert!((4_000..5_000).contains(&room_for(3_000)));
        assert!((MAX_BLOCK_SIZE_BYTES..2 * MAX_BLOCK_SIZE_BYTES).contains(&room_for(usize::MAX)));
    }
}
