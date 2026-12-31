// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The record of a block packed by its shapes, the second version of a record.
//!
//! ```text
//! version (1) | compression (1) | size of each of the 16 streams (LEB128)
//! the first ten streams, as they are | the others | XXH3-64 (8, little-endian)
//! ```
//!
//! The other streams are as they are too, or in two zstd frames: the codes, then what matches no
//! template. Each frame has the tables that suit it, and the first is too short for a compressor to cut
//! it in small blocks, whose tables would take longer to read than their content.
//!
//! The checksum is that of every byte before it: a damaged record is refused before anything is read
//! from it.

use std::borrow::Cow;

use bitcoin2050_compact_encoding::{MAX_LEB128_SIZE_BYTES, read_leb128, write_leb128};
use bitcoin2050_primitives::ByteReader;
use bitcoin2050_zstd::{
    ChecksumOption, CompressionLevel, Compressor, DecoderLimits, EncoderOptions,
    decompress_to_buffer,
};
use twox_hash::XxHash3_64;

use crate::decode::BlockDecodeError;
use crate::format::MAX_BLOCK_SIZE_BYTES;
use crate::record::{
    BlockCompression, COMPRESSION_NONE, COMPRESSION_ZSTD, MAX_FRAME_WINDOW_BYTES, RecordError,
};
use crate::shaped::{
    READ_SLACK_BYTES, STREAM_COUNT, ShapedBlock, StreamSizes, UNCOMPRESSED_STREAM_COUNT,
    rebuild_block,
};
use crate::sizes::size_as_u64;
use crate::stored::StoredBlockError;

/// First byte of the record of a block packed by its shapes.
pub(crate) const SHAPED_RECORD_VERSION: u8 = 2;
/// Bytes of the checksum.
const CHECKSUM_SIZE_BYTES: usize = 8;
/// The most bytes around the streams: two codes, their sizes, the checksum.
const MAX_ENVELOPE_SIZE_BYTES: usize =
    2 + STREAM_COUNT * MAX_LEB128_SIZE_BYTES + CHECKSUM_SIZE_BYTES;

/// The record of `block`, compressed as asked.
pub(crate) fn seal_shaped_block(block: &ShapedBlock, compression: BlockCompression) -> Vec<u8> {
    let mut record = Vec::with_capacity(block.size_bytes() + MAX_ENVELOPE_SIZE_BYTES);
    let compression_code = match compression {
        BlockCompression::None => COMPRESSION_NONE,
        BlockCompression::Zstd(_) => COMPRESSION_ZSTD,
    };
    record.extend_from_slice(&[SHAPED_RECORD_VERSION, compression_code]);
    for size_bytes in block.sizes {
        write_leb128(&mut record, size_as_u64(size_bytes));
    }
    record.extend_from_slice(&block.uncompressed);
    match compression {
        BlockCompression::None => {
            record.extend_from_slice(&block.codes);
            record.extend_from_slice(&block.verbatim);
        }
        BlockCompression::Zstd(level) => append_frames(block, level, &mut record),
    }
    let checksum = XxHash3_64::oneshot(&record);
    record.extend_from_slice(&checksum.to_le_bytes());
    record
}

fn append_frames(block: &ShapedBlock, level: CompressionLevel, record: &mut Vec<u8>) {
    // Without zstd's own checksum: the record has one.
    let options = EncoderOptions::new(level).with_checksum(ChecksumOption::Omitted);
    let mut compressor = Compressor::new(options);
    let mut frame = Vec::new();
    for streams in [&block.codes, &block.verbatim] {
        compressor.compress_into(streams, &mut frame);
        record.extend_from_slice(&frame);
    }
}

/// The serialized block of a record that [`seal_shaped_block`] made.
///
/// # Errors
///
/// Any [`StoredBlockError`]: the record is damaged, or is not one.
pub(crate) fn read_shaped_record(record: &[u8]) -> Result<Vec<u8>, StoredBlockError> {
    let body = checked_body(record).map_err(StoredBlockError::Record)?;
    let opened = OpenedRecord::open(record, body).map_err(StoredBlockError::Record)?;
    rebuild_block(&opened.sizes, &opened.uncompressed, &opened.decoded)
        .map_err(|error| StoredBlockError::Packed(BlockDecodeError::Shape(*error)))
}

/// The record without its checksum, once compared.
fn checked_body(record: &[u8]) -> Result<&[u8], RecordError> {
    let (body, checksum) =
        record
            .split_last_chunk::<CHECKSUM_SIZE_BYTES>()
            .ok_or(RecordError::Truncated {
                needed_bytes: CHECKSUM_SIZE_BYTES,
                available_bytes: record.len(),
            })?;
    let stored = u64::from_le_bytes(*checksum);
    let computed = XxHash3_64::oneshot(body);
    if stored != computed {
        return Err(RecordError::ChecksumMismatch { stored, computed });
    }
    Ok(body)
}

/// The two buffers of a record, each with [`READ_SLACK_BYTES`] or more after its last stream.
struct OpenedRecord<'record> {
    sizes: StreamSizes,
    uncompressed: Cow<'record, [u8]>,
    decoded: Vec<u8>,
}

impl<'record> OpenedRecord<'record> {
    fn open(record: &'record [u8], body: &[u8]) -> Result<OpenedRecord<'record>, RecordError> {
        let mut reader = ByteReader::new(body);
        // The version was read to come here.
        let [_, compression_code] = reader
            .read_array::<2>()
            .map_err(|_| truncated(2, &reader))?;
        let sizes = read_stream_sizes(&mut reader)?;
        let (uncompressed_sizes, decoded_sizes) = sizes.split_at(UNCOMPRESSED_STREAM_COUNT);
        let uncompressed_size_bytes: usize = uncompressed_sizes.iter().sum();
        let streams_start = reader.consumed_bytes();
        reader
            .read_bytes(uncompressed_size_bytes)
            .map_err(|_| truncated(uncompressed_size_bytes, &reader))?;
        let stored = body.get(reader.consumed_bytes()..).unwrap_or_default();
        let decoded_size_bytes: usize = decoded_sizes.iter().sum();
        let decoded = match compression_code {
            COMPRESSION_NONE => with_slack_of_its_size(stored, decoded_size_bytes)?,
            COMPRESSION_ZSTD => decompressed_with_slack(stored, decoded_size_bytes)?,
            code => return Err(RecordError::UnknownCompression { code }),
        };
        // Read where it is: what follows these streams in the record is their slack.
        let from_streams = record.get(streams_start..).unwrap_or_default();
        let uncompressed = if from_streams.len() >= uncompressed_size_bytes + READ_SLACK_BYTES {
            Cow::Borrowed(from_streams)
        } else {
            Cow::Owned(with_slack(from_streams))
        };
        Ok(OpenedRecord {
            sizes,
            uncompressed,
            decoded,
        })
    }
}

/// The size of each stream. A block is packed when that makes it smaller: together they are never
/// larger than one.
fn read_stream_sizes(reader: &mut ByteReader<'_>) -> Result<StreamSizes, RecordError> {
    let mut sizes = [0; STREAM_COUNT];
    let mut announced_bytes = 0_u64;
    for size in &mut sizes {
        let size_bytes = read_leb128(reader).map_err(RecordError::SizeField)?;
        announced_bytes = announced_bytes.saturating_add(size_bytes);
        let above_bound = RecordError::ContentSizeAboveBound {
            announced_bytes,
            bound_bytes: MAX_BLOCK_SIZE_BYTES,
        };
        if announced_bytes > size_as_u64(MAX_BLOCK_SIZE_BYTES) {
            return Err(above_bound);
        }
        *size = usize::try_from(size_bytes).map_err(|_| above_bound)?;
    }
    Ok(sizes)
}

fn with_slack(streams: &[u8]) -> Vec<u8> {
    let mut buffer = Vec::with_capacity(streams.len() + READ_SLACK_BYTES);
    buffer.extend_from_slice(streams);
    buffer.resize(streams.len() + READ_SLACK_BYTES, 0);
    buffer
}

fn with_slack_of_its_size(stored: &[u8], announced_bytes: usize) -> Result<Vec<u8>, RecordError> {
    if stored.len() != announced_bytes {
        return Err(RecordError::UncompressedSizeMismatch {
            announced_bytes,
            payload_bytes: stored.len(),
        });
    }
    Ok(with_slack(stored))
}

/// What the frames of `stored` hold, exactly as many bytes as announced: no more are ever written.
fn decompressed_with_slack(stored: &[u8], announced_bytes: usize) -> Result<Vec<u8>, RecordError> {
    let mut buffer = vec![0; announced_bytes + READ_SLACK_BYTES];
    let limits = DecoderLimits::new(MAX_FRAME_WINDOW_BYTES, size_as_u64(announced_bytes));
    let target = buffer.get_mut(..announced_bytes).unwrap_or_default();
    let decompressed_bytes =
        decompress_to_buffer(stored, &limits, None, target).map_err(RecordError::Zstd)?;
    if decompressed_bytes != announced_bytes {
        return Err(RecordError::DecompressedSizeMismatch {
            announced_bytes,
            decompressed_bytes,
        });
    }
    Ok(buffer)
}

fn truncated(needed_bytes: usize, reader: &ByteReader<'_>) -> RecordError {
    RecordError::Truncated {
        needed_bytes,
        available_bytes: reader.unread_byte_count(),
    }
}

#[cfg(test)]
mod tests;
