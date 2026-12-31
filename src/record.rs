// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The envelope of a stored block: what it holds, how it is compressed, and a checksum. A block is
//! written in it as it is serialized, or in the packed form of the first version when it is small. One
//! packed by its shapes has a record of its own (`shaped_record`).
//!
//! ```text
//! version (1) | content (1) | compression (1) | content size (LEB128) | payload size (LEB128)
//! payload | XXH64 (8, little-endian)
//! ```
//!
//! The content is the block, serialized or packed; the payload is the content, or its zstd
//! frame. The checksum is that of the envelope, from the version to the sizes, then of the
//! content: a damaged code that still names something would give other bytes than the block.
//!
//! A record read back may be damaged: every size is compared with the largest block before
//! anything is allocated, the frame must give exactly the size announced and use the whole
//! payload, and the checksum must match.

use std::fmt;
use std::hash::Hasher;

use bitcoin2050_compact_encoding::{Leb128Error, MAX_LEB128_SIZE_BYTES, read_leb128, write_leb128};
use bitcoin2050_primitives::ByteReader;
use bitcoin2050_zstd::error::DecodeError as ZstdError;
use bitcoin2050_zstd::frame_info::frame_compressed_size;
use bitcoin2050_zstd::{
    ChecksumOption, CompressionLevel, DecoderLimits, EncoderOptions, compress, decompress,
};
use twox_hash::XxHash64;

use crate::format::MAX_BLOCK_SIZE_BYTES;
use crate::sizes::size_as_u64;

/// First byte of a record.
pub(crate) const RECORD_FORMAT_VERSION: u8 = 1;
/// Seed of the checksum.
const CHECKSUM_SEED: u64 = 0;
/// Bytes of the checksum.
const CHECKSUM_SIZE_BYTES: usize = 8;
/// The most bytes around a payload: three codes, two sizes, the checksum.
const MAX_ENVELOPE_SIZE_BYTES: usize = 3 + 2 * MAX_LEB128_SIZE_BYTES + CHECKSUM_SIZE_BYTES;
/// The largest window a frame may ask for: the smallest power of two that holds any block.
pub(crate) const MAX_FRAME_WINDOW_BYTES: u64 = MAX_BLOCK_SIZE_BYTES.next_power_of_two() as u64;

/// The most bytes a record of [`store_block`](crate::store_block) takes: to refuse a length above it before you read.
///
/// A block that nothing shrinks is stored as it is. Around it come the envelope, at most 200 bytes, and what zstd
/// writes around bytes that it leaves alone: 18 bytes for each of two frames, then 3 for each 128 KiB.
pub const MAX_RECORD_SIZE_BYTES: usize = MAX_BLOCK_SIZE_BYTES + 1_024;

/// What a record holds. The discriminant is the stored code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum RecordContent {
    /// The serialized block.
    SerializedBlock = 0,
    /// The packed block.
    PackedBlock = 1,
}

impl RecordContent {
    fn from_code(code: u8) -> Option<RecordContent> {
        match code {
            0 => Some(RecordContent::SerializedBlock),
            1 => Some(RecordContent::PackedBlock),
            _ => None,
        }
    }
}

/// How a stored block is compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockCompression {
    /// It is not.
    None,
    /// zstd, at this level.
    Zstd(CompressionLevel),
}

pub(crate) const COMPRESSION_NONE: u8 = 0;
pub(crate) const COMPRESSION_ZSTD: u8 = 1;

/// Why a record was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    /// The record ends before a field.
    Truncated {
        /// Bytes the field needs.
        needed_bytes: usize,
        /// Bytes left.
        available_bytes: usize,
    },
    /// The first byte is not that of a record.
    UnknownRecordVersion {
        /// The byte found.
        found: u8,
    },
    /// The record holds neither a serialized block nor a packed one.
    UnknownContent {
        /// The code found.
        code: u8,
    },
    /// The compression code is unknown.
    UnknownCompression {
        /// The code found.
        code: u8,
    },
    /// A size field is malformed.
    SizeField(Leb128Error),
    /// The content is larger than any block.
    ContentSizeAboveBound {
        /// The size announced.
        announced_bytes: u64,
        /// The largest block.
        bound_bytes: usize,
    },
    /// An uncompressed payload whose size is not the size announced.
    UncompressedSizeMismatch {
        /// The size announced.
        announced_bytes: usize,
        /// The size of the payload.
        payload_bytes: usize,
    },
    /// Bytes follow the checksum.
    TrailingBytes {
        /// Bytes after the checksum.
        unread_bytes: usize,
    },
    /// The zstd frame is damaged, or gives more than the size announced.
    Zstd(ZstdError),
    /// The zstd frame gives less than the size announced.
    DecompressedSizeMismatch {
        /// The size announced.
        announced_bytes: usize,
        /// The bytes given.
        decompressed_bytes: usize,
    },
    /// The payload goes on after its frame.
    TrailingFrameBytes {
        /// Bytes after the frame.
        unread_bytes: usize,
    },
    /// The envelope or the content is not the one written: the record is damaged.
    ChecksumMismatch {
        /// The checksum stored.
        stored: u64,
        /// The checksum of what was read.
        computed: u64,
    },
}

impl fmt::Display for RecordError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecordError::Truncated {
                needed_bytes,
                available_bytes,
            } => write!(
                formatter,
                "the record ends early: {needed_bytes} bytes needed, {available_bytes} left"
            ),
            RecordError::UnknownRecordVersion { found } => {
                write!(formatter, "not a stored block: its first byte is {found}")
            }
            RecordError::UnknownContent { code } => write!(formatter, "unknown content {code}"),
            RecordError::UnknownCompression { code } => {
                write!(formatter, "unknown compression {code}")
            }
            RecordError::SizeField(error) => write!(formatter, "size of the record: {error}"),
            RecordError::ContentSizeAboveBound {
                announced_bytes,
                bound_bytes,
            } => write!(
                formatter,
                "a content of {announced_bytes} bytes, larger than any block ({bound_bytes})"
            ),
            RecordError::UncompressedSizeMismatch {
                announced_bytes,
                payload_bytes,
            } => write!(
                formatter,
                "{payload_bytes} bytes where {announced_bytes} are announced"
            ),
            RecordError::TrailingBytes { unread_bytes } => {
                write!(formatter, "{unread_bytes} bytes after the checksum")
            }
            RecordError::Zstd(error) => write!(formatter, "zstd frame: {error}"),
            RecordError::DecompressedSizeMismatch {
                announced_bytes,
                decompressed_bytes,
            } => write!(
                formatter,
                "the frame gives {decompressed_bytes} bytes where {announced_bytes} are announced"
            ),
            RecordError::TrailingFrameBytes { unread_bytes } => {
                write!(formatter, "{unread_bytes} bytes after the zstd frame")
            }
            RecordError::ChecksumMismatch { stored, computed } => write!(
                formatter,
                "damaged: checksum {computed:#018x} where {stored:#018x} is written"
            ),
        }
    }
}

impl std::error::Error for RecordError {}

/// A record opened and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OpenedRecord {
    pub(crate) kind: RecordContent,
    pub(crate) content: Vec<u8>,
}

/// The checksum of a record: its envelope, then its content.
fn record_checksum(envelope: &[u8], content: &[u8]) -> u64 {
    let mut hasher = XxHash64::with_seed(CHECKSUM_SEED);
    hasher.write(envelope);
    hasher.write(content);
    hasher.finish()
}

/// The record of `content`, compressed as asked.
///
/// # Errors
///
/// [`RecordError::ContentSizeAboveBound`]: the reader would refuse the record, so it is never
/// written.
pub(crate) fn seal_record(
    kind: RecordContent,
    content: &[u8],
    compression: BlockCompression,
) -> Result<Vec<u8>, RecordError> {
    check_content_size(size_as_u64(content.len()))?;
    match compression {
        BlockCompression::None => Ok(write_record(kind, COMPRESSION_NONE, content, content)),
        BlockCompression::Zstd(level) => {
            // Without zstd's own checksum: the record has one, of all 64 bits.
            let options = EncoderOptions::new(level).with_checksum(ChecksumOption::Omitted);
            let frame = compress(content, &options);
            Ok(write_record(kind, COMPRESSION_ZSTD, content, &frame))
        }
    }
}

/// Writes the envelope of `payload`, which stands for `content`.
fn write_record(
    kind: RecordContent,
    compression_code: u8,
    content: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let mut record = Vec::with_capacity(payload.len() + MAX_ENVELOPE_SIZE_BYTES);
    record.extend_from_slice(&[RECORD_FORMAT_VERSION, kind as u8, compression_code]);
    write_leb128(&mut record, size_as_u64(content.len()));
    write_leb128(&mut record, size_as_u64(payload.len()));
    let checksum = record_checksum(&record, content);
    record.extend_from_slice(payload);
    record.extend_from_slice(&checksum.to_le_bytes());
    record
}

/// Opens and checks a record.
///
/// # Errors
///
/// Any [`RecordError`].
pub(crate) fn open_record(record: &[u8]) -> Result<OpenedRecord, RecordError> {
    let fields = read_record_fields(record)?;
    let content = match fields.compression_code {
        COMPRESSION_NONE => uncompressed_content(&fields)?,
        COMPRESSION_ZSTD => decompressed_content(&fields)?,
        code => return Err(RecordError::UnknownCompression { code }),
    };
    let computed = record_checksum(fields.envelope, &content);
    if computed != fields.stored_checksum {
        return Err(RecordError::ChecksumMismatch {
            stored: fields.stored_checksum,
            computed,
        });
    }
    Ok(OpenedRecord {
        kind: fields.kind,
        content,
    })
}

/// The fields of a record before its payload is decoded.
struct RecordFields<'record> {
    /// The bytes before the payload.
    envelope: &'record [u8],
    kind: RecordContent,
    compression_code: u8,
    content_size_bytes: usize,
    payload: &'record [u8],
    stored_checksum: u64,
}

fn uncompressed_content(fields: &RecordFields<'_>) -> Result<Vec<u8>, RecordError> {
    if fields.payload.len() != fields.content_size_bytes {
        return Err(RecordError::UncompressedSizeMismatch {
            announced_bytes: fields.content_size_bytes,
            payload_bytes: fields.payload.len(),
        });
    }
    Ok(fields.payload.to_vec())
}

/// The content of the one frame of the payload, never larger than the size announced.
fn decompressed_content(fields: &RecordFields<'_>) -> Result<Vec<u8>, RecordError> {
    let frame_size_bytes = frame_compressed_size(fields.payload).map_err(RecordError::Zstd)?;
    let unread_bytes = fields.payload.len().saturating_sub(frame_size_bytes);
    if unread_bytes != 0 {
        return Err(RecordError::TrailingFrameBytes { unread_bytes });
    }
    let content_size_bytes = size_as_u64(fields.content_size_bytes);
    let limits = DecoderLimits::new(MAX_FRAME_WINDOW_BYTES, content_size_bytes);
    let content = decompress(fields.payload, &limits, None).map_err(RecordError::Zstd)?;
    if content.len() != fields.content_size_bytes {
        return Err(RecordError::DecompressedSizeMismatch {
            announced_bytes: fields.content_size_bytes,
            decompressed_bytes: content.len(),
        });
    }
    Ok(content)
}

fn truncated(needed_bytes: usize, reader: &ByteReader<'_>) -> RecordError {
    RecordError::Truncated {
        needed_bytes,
        available_bytes: reader.unread_byte_count(),
    }
}

fn read_code(reader: &mut ByteReader<'_>) -> Result<u8, RecordError> {
    reader.read_u8().map_err(|_| truncated(1, reader))
}

fn read_record_fields(record: &[u8]) -> Result<RecordFields<'_>, RecordError> {
    let mut reader = ByteReader::new(record);
    let version = read_code(&mut reader)?;
    if version != RECORD_FORMAT_VERSION {
        return Err(RecordError::UnknownRecordVersion { found: version });
    }
    let code = read_code(&mut reader)?;
    let kind = RecordContent::from_code(code).ok_or(RecordError::UnknownContent { code })?;
    let compression_code = read_code(&mut reader)?;
    let announced_bytes = read_leb128(&mut reader).map_err(RecordError::SizeField)?;
    let content_size_bytes = check_content_size(announced_bytes)?;
    let payload_size_bytes = read_payload_size(&mut reader)?;
    // The reader never consumes more than its input, so this range always exists.
    let envelope = record.get(..reader.consumed_bytes()).unwrap_or_default();
    let payload = reader
        .read_bytes(payload_size_bytes)
        .map_err(|_| truncated(payload_size_bytes, &reader))?;
    let checksum_bytes = reader
        .read_array::<CHECKSUM_SIZE_BYTES>()
        .map_err(|_| truncated(CHECKSUM_SIZE_BYTES, &reader))?;
    let unread_bytes = reader.unread_byte_count();
    if unread_bytes != 0 {
        return Err(RecordError::TrailingBytes { unread_bytes });
    }
    Ok(RecordFields {
        envelope,
        kind,
        compression_code,
        content_size_bytes,
        payload,
        stored_checksum: u64::from_le_bytes(checksum_bytes),
    })
}

/// The size of the payload, when the record is long enough for it and the checksum.
fn read_payload_size(reader: &mut ByteReader<'_>) -> Result<usize, RecordError> {
    let announced_bytes = read_leb128(reader).map_err(RecordError::SizeField)?;
    let payload_size_bytes = usize::try_from(announced_bytes).unwrap_or(usize::MAX);
    let needed_bytes = payload_size_bytes.saturating_add(CHECKSUM_SIZE_BYTES);
    if needed_bytes > reader.unread_byte_count() {
        return Err(truncated(needed_bytes, reader));
    }
    Ok(payload_size_bytes)
}

/// The size announced, when a block can have it.
fn check_content_size(announced_bytes: u64) -> Result<usize, RecordError> {
    let above_bound = RecordError::ContentSizeAboveBound {
        announced_bytes,
        bound_bytes: MAX_BLOCK_SIZE_BYTES,
    };
    let content_size_bytes = usize::try_from(announced_bytes).map_err(|_| above_bound)?;
    if content_size_bytes > MAX_BLOCK_SIZE_BYTES {
        return Err(above_bound);
    }
    Ok(content_size_bytes)
}

#[cfg(test)]
mod tests;
