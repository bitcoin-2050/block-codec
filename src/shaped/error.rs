// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Why a block packed by its shapes does not read back, and the names of its streams.

use std::fmt;

use crate::format::MAX_BLOCK_SIZE_BYTES;

/// The streams of a block packed by its shapes, in the order they are written. The first ten are
/// stored as they are: random bytes, and two lists of codes that zstd would shrink too little for
/// the time it takes to read them back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ShapedStream {
    /// The 80 bytes of the header, the size of the block and its transaction count.
    Header,
    /// Txids of the outputs spent.
    Txids,
    /// Hashes of 20 bytes, of keys and of scripts.
    ShortHashes,
    /// Hashes and output keys of 32 bytes.
    LongHashes,
    /// The x coordinates of the compressed keys.
    PublicKeys,
    /// The two numbers of each signature.
    Signatures,
    /// One bit for each value that may repeat an earlier one, and for the parity of each key.
    Flags,
    /// Output amounts, in satoshis.
    Amounts,
    /// For each transaction, the number of its shape.
    ShapeNumbers,
    /// The index of each output spent.
    OutputIndexes,
    /// The shapes that several transactions share, each after its size.
    SharedShapes,
    /// The shapes of the other transactions.
    SingleShapes,
    /// How far back the repeated values and the transactions spent in the block are.
    Distances,
    /// Sizes of scripts and items, and the small values that go with a signature.
    Sizes,
    /// Values that do not fit where most of their kind do, on four bytes.
    WideValues,
    /// Scripts and items that match no template.
    Verbatim,
}

/// Why a block packed by its shapes does not read back. What was written by this crate and is not
/// damaged gives none of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShapeError {
    /// A stream is read past the bytes stored.
    ReadPastTheEnd,
    /// A stream is not of the size its values take.
    StreamSize {
        /// The stream.
        stream: ShapedStream,
        /// Its size.
        size_bytes: usize,
        /// What its values take.
        used_bytes: usize,
    },
    /// A transaction names a shape that is not written.
    UnknownShape {
        /// The number read.
        number: u8,
        /// How many shapes are shared.
        shared_shape_count: usize,
    },
    /// A shared shape goes on after its transaction, or ends before it.
    ShapeSize {
        /// Its number.
        number: u8,
    },
    /// A code of an input, an output, a witness or an item that means nothing.
    UnknownCode {
        /// The code read.
        code: u8,
    },
    /// An input spends a transaction that is not before its own in the block.
    SpendOfLaterTransaction {
        /// The place in the block of the transaction that spends.
        spending_position: usize,
    },
    /// An amount above 21 million coins.
    AmountAboveMaxMoney,
    /// An item too long for the push it is said to be in.
    PushTooLong {
        /// Bytes of the item.
        size_bytes: u32,
    },
    /// A signature too long for the push it is in.
    SignatureTooLong {
        /// Bytes of the signature.
        size_bytes: usize,
    },
    /// The block is larger than consensus allows.
    BlockAboveSizeLimit {
        /// The size announced.
        announced_bytes: u32,
    },
    /// The transactions do not fill the size announced.
    BlockSize {
        /// The size announced.
        announced_bytes: u32,
        /// The size rebuilt.
        rebuilt_bytes: u32,
    },
}

/// What each step of the rebuilding gives. The error is behind a pointer, made when there is one: a
/// result then stays in registers, in a loop that gives thousands of them.
pub(super) type Rebuilt<Value> = Result<Value, Box<ShapeError>>;

/// The refusal of a read or of a write past the end, out of the way of the loop.
#[expect(clippy::unnecessary_box_returns, reason = "what `Rebuilt` holds")]
#[cold]
#[inline(never)]
pub(super) fn past_the_end() -> Box<ShapeError> {
    Box::new(ShapeError::ReadPastTheEnd)
}

/// Any other refusal.
#[expect(clippy::unnecessary_box_returns, reason = "what `Rebuilt` holds")]
#[cold]
#[inline(never)]
pub(super) fn refused(error: ShapeError) -> Box<ShapeError> {
    Box::new(error)
}

impl fmt::Display for ShapeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ShapeError::ReadPastTheEnd => formatter.write_str("a stream ends early"),
            ShapeError::StreamSize {
                stream,
                size_bytes,
                used_bytes,
            } => write!(
                formatter,
                "{used_bytes} bytes used of the {size_bytes} of the stream {stream:?}"
            ),
            ShapeError::UnknownShape {
                number,
                shared_shape_count,
            } => write!(
                formatter,
                "a transaction of shape {number}, where {shared_shape_count} are written"
            ),
            ShapeError::ShapeSize { number } => {
                write!(formatter, "the shape {number} is not of the size written")
            }
            ShapeError::UnknownCode { code } => write!(formatter, "unknown code {code} in a shape"),
            ShapeError::SpendOfLaterTransaction { spending_position } => write!(
                formatter,
                "transaction {spending_position} spends one that is not before it"
            ),
            ShapeError::AmountAboveMaxMoney => {
                formatter.write_str("an amount above 21 million coins")
            }
            ShapeError::PushTooLong { size_bytes } => {
                write!(formatter, "an item of {size_bytes} bytes in a push")
            }
            ShapeError::SignatureTooLong { size_bytes } => {
                write!(formatter, "a signature of {size_bytes} bytes in a push")
            }
            ShapeError::BlockAboveSizeLimit { announced_bytes } => write!(
                formatter,
                "a block of {announced_bytes} bytes, above {MAX_BLOCK_SIZE_BYTES}"
            ),
            ShapeError::BlockSize {
                announced_bytes,
                rebuilt_bytes,
            } => write!(
                formatter,
                "a block of {rebuilt_bytes} bytes where {announced_bytes} are announced"
            ),
        }
    }
}

impl std::error::Error for ShapeError {}
