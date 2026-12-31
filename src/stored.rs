// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What to write on disk for a block, and how to read it back.

use std::fmt;

use crate::decode::{BlockDecodeError, decode_block};
use crate::encode::{BlockEncodeError, encode_block};
use crate::format::MAX_BLOCK_SIZE_BYTES;
use crate::record::{BlockCompression, RecordContent, RecordError, open_record, seal_record};
use crate::shaped::pack_block;
use crate::shaped_record::{SHAPED_RECORD_VERSION, read_shaped_record, seal_shaped_block};

/// Below this size, the sizes written around a block packed by its shapes can cost more than they save. The
/// block is then stored in each form, the packed form of the first version included, whose record has two
/// sizes and not sixteen, and the smallest record is kept.
const STORED_IN_EACH_FORM_BELOW_BYTES: usize = 4_096;

/// The form a block is stored in, before compression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockLayout {
    /// The serialized block, as it is.
    Serialized,
    /// The packed block when packing makes it smaller, the serialized block otherwise. They are compared before
    /// compression: only the one that is kept is compressed. The blocks of the main network that we measured
    /// were all smaller so.
    PackedWhenSmaller,
    /// The smaller of the two records, both made: it takes twice the time. It differs from
    /// [`BlockLayout::PackedWhenSmaller`] on unusual blocks, thousands of transactions that are the same but for
    /// a few bytes for example, a tenth smaller when they are compressed as they are.
    Smallest,
}

/// Why a block was stored as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SerializedReason {
    /// You asked for it.
    Requested,
    /// The block could not be packed.
    PackingRefused(BlockEncodeError),
    /// The packed block, or its record, was not smaller.
    PackedNotSmaller,
}

impl fmt::Display for SerializedReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SerializedReason::Requested => formatter.write_str("you asked for it"),
            SerializedReason::PackingRefused(error) => {
                write!(formatter, "it could not be packed, {error}")
            }
            SerializedReason::PackedNotSmaller => {
                formatter.write_str("the packed block is not smaller")
            }
        }
    }
}

/// The form a block was stored in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredLayout {
    /// Packed.
    Packed,
    /// As serialized, and why.
    Serialized(SerializedReason),
}

impl fmt::Display for StoredLayout {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoredLayout::Packed => formatter.write_str("packed"),
            StoredLayout::Serialized(reason) => write!(formatter, "stored as it was: {reason}"),
        }
    }
}

/// A block ready to write, and the form it is in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBlock {
    /// The bytes to write.
    pub record: Vec<u8>,
    /// The form chosen.
    pub layout: StoredLayout,
}

/// Makes the record to write for a serialized block: packed or not, compressed or not, with a
/// checksum. A block that cannot be packed is stored as it is, so every block has a record.
///
/// # Errors
///
/// [`RecordError::ContentSizeAboveBound`] for bytes larger than any block, 4,000,000.
pub fn store_block(
    block_bytes: &[u8],
    layout: BlockLayout,
    compression: BlockCompression,
) -> Result<StoredBlock, RecordError> {
    let packed = match layout {
        BlockLayout::Serialized => Err(SerializedReason::Requested),
        BlockLayout::PackedWhenSmaller | BlockLayout::Smallest
            if block_bytes.len() < STORED_IN_EACH_FORM_BELOW_BYTES =>
        {
            pack_small_block(block_bytes, compression)
        }
        BlockLayout::PackedWhenSmaller => pack_when_smaller(block_bytes, compression),
        BlockLayout::Smallest => pack_when_smaller(block_bytes, compression)
            .and_then(|record| unless_serialized_is_smaller(record, block_bytes, compression)),
    };
    match packed {
        Ok(record) => Ok(StoredBlock {
            record,
            layout: StoredLayout::Packed,
        }),
        Err(reason) => Ok(StoredBlock {
            record: seal_record(RecordContent::SerializedBlock, block_bytes, compression)?,
            layout: StoredLayout::Serialized(reason),
        }),
    }
}

/// The smaller record of a small block, among its two packed forms, or why the serialized one is
/// stored. A form that does not give the block back is a defect: it is said, and never hidden by the
/// other one.
fn pack_small_block(
    block_bytes: &[u8],
    compression: BlockCompression,
) -> Result<Vec<u8>, SerializedReason> {
    let first_form = encode_block(block_bytes).map_err(SerializedReason::PackingRefused)?;
    let in_the_first_form = seal(RecordContent::PackedBlock, &first_form, compression)?;
    let packed = match pack_when_smaller(block_bytes, compression) {
        Ok(by_shapes) if by_shapes.len() <= in_the_first_form.len() => by_shapes,
        Err(SerializedReason::PackingRefused(defect)) => {
            return Err(SerializedReason::PackingRefused(defect));
        }
        Ok(_) | Err(SerializedReason::PackedNotSmaller | SerializedReason::Requested) => {
            in_the_first_form
        }
    };
    let serialized = seal(RecordContent::SerializedBlock, block_bytes, compression)?;
    if packed.len() < serialized.len() {
        Ok(packed)
    } else {
        Err(SerializedReason::PackedNotSmaller)
    }
}

/// `packed_record`, or why the serialized block is stored: compressed as it is, it is smaller.
fn unless_serialized_is_smaller(
    packed_record: Vec<u8>,
    block_bytes: &[u8],
    compression: BlockCompression,
) -> Result<Vec<u8>, SerializedReason> {
    let serialized = seal(RecordContent::SerializedBlock, block_bytes, compression)?;
    if packed_record.len() < serialized.len() {
        Ok(packed_record)
    } else {
        Err(SerializedReason::PackedNotSmaller)
    }
}

/// The record of a form of a small block. Only a content larger than any block has none.
fn seal(
    kind: RecordContent,
    content: &[u8],
    compression: BlockCompression,
) -> Result<Vec<u8>, SerializedReason> {
    seal_record(kind, content, compression).map_err(|_| SerializedReason::PackedNotSmaller)
}

/// The record of the packed block, read back once to check it, or why the serialized one is stored.
fn pack_when_smaller(
    block_bytes: &[u8],
    compression: BlockCompression,
) -> Result<Vec<u8>, SerializedReason> {
    if block_bytes.len() > MAX_BLOCK_SIZE_BYTES {
        // No block: it is refused where a serialized one is.
        return Err(SerializedReason::PackedNotSmaller);
    }
    let shaped = pack_block(block_bytes).map_err(SerializedReason::PackingRefused)?;
    if shaped.size_bytes() >= block_bytes.len() {
        return Err(SerializedReason::PackedNotSmaller);
    }
    let record = seal_shaped_block(&shaped, compression);
    let defect = match read_shaped_record(&record) {
        Ok(read_back) if read_back == block_bytes => return Ok(record),
        Ok(_) => BlockEncodeError::RoundTripMismatch,
        Err(StoredBlockError::Record(error)) => BlockEncodeError::RecordUnreadable(error),
        Err(StoredBlockError::Packed(error)) => BlockEncodeError::RoundTripFailed(error),
    };
    Err(SerializedReason::PackingRefused(defect))
}

/// Why a stored block could not be read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredBlockError {
    /// The record is damaged.
    Record(RecordError),
    /// The packed block inside does not decode.
    Packed(BlockDecodeError),
}

impl fmt::Display for StoredBlockError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoredBlockError::Record(error) => write!(formatter, "stored block: {error}"),
            StoredBlockError::Packed(error) => write!(formatter, "packed block: {error}"),
        }
    }
}

impl std::error::Error for StoredBlockError {}

/// The serialized block of a record made by [`store_block`], byte for byte.
///
/// # Errors
///
/// Any [`StoredBlockError`]: the record is damaged, or is not one.
pub fn read_stored_block(record: &[u8]) -> Result<Vec<u8>, StoredBlockError> {
    if record.first() == Some(&SHAPED_RECORD_VERSION) {
        return read_shaped_record(record);
    }
    let opened = open_record(record).map_err(StoredBlockError::Record)?;
    match opened.kind {
        RecordContent::SerializedBlock => Ok(opened.content),
        RecordContent::PackedBlock => {
            decode_block(&opened.content).map_err(StoredBlockError::Packed)
        }
    }
}
