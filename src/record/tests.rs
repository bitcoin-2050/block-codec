// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The envelope: what is written is read back, damage is refused with its exact error.

use bitcoin2050_zstd::error::LimitExceeded;

use super::*;

const CONTENT: &[u8] = b"some content";
/// Size of the content of a frame, then announced one byte larger or smaller than it is.
const FRAME_CONTENT_SIZE_BYTES: usize = 1_000;
/// Three codes and two sizes of one byte, before a short content.
const PLAIN_ENVELOPE_SIZE_BYTES: usize = 5;

/// zstd's own frame for `content`.
fn frame_of(content: &[u8]) -> Vec<u8> {
    let options = EncoderOptions::new(CompressionLevel::DEFAULT);
    compress(content, &options.with_checksum(ChecksumOption::Omitted))
}

fn plain_record() -> Vec<u8> {
    seal_record(
        RecordContent::SerializedBlock,
        CONTENT,
        BlockCompression::None,
    )
    .unwrap()
}

/// The checksum of a record of `content`, whose envelope is that of [`plain_record`].
fn checksum_with_plain_envelope(content: &[u8]) -> u64 {
    record_checksum(&plain_record()[..PLAIN_ENVELOPE_SIZE_BYTES], content)
}

/// The record that announces `content` and holds `frame`.
fn record_of_frame(content: &[u8], frame: &[u8]) -> Vec<u8> {
    write_record(
        RecordContent::SerializedBlock,
        COMPRESSION_ZSTD,
        content,
        frame,
    )
}

#[test]
fn passing_a_record_opens_to_what_it_was_given() {
    for compression in [
        BlockCompression::None,
        BlockCompression::Zstd(CompressionLevel::DEFAULT),
    ] {
        let record = seal_record(RecordContent::PackedBlock, CONTENT, compression).unwrap();
        let expected = OpenedRecord {
            kind: RecordContent::PackedBlock,
            content: CONTENT.to_vec(),
        };
        assert_eq!(open_record(&record), Ok(expected), "{compression:?}");
    }
}

#[test]
fn breaking_flipped_checksum_is_refused_with_both_values() {
    let mut record = plain_record();
    *record.last_mut().unwrap() ^= 0x01;
    assert_eq!(
        open_record(&record),
        Err(RecordError::ChecksumMismatch {
            stored: checksum_with_plain_envelope(CONTENT) ^ (1 << 56),
            computed: checksum_with_plain_envelope(CONTENT),
        })
    );
}

#[test]
fn breaking_flipped_content_byte_is_refused_by_the_checksum() {
    let mut record = plain_record();
    record[PLAIN_ENVELOPE_SIZE_BYTES] ^= 0x20;
    let mut damaged_content = CONTENT.to_vec();
    damaged_content[0] ^= 0x20;
    assert_eq!(
        open_record(&record),
        Err(RecordError::ChecksumMismatch {
            stored: checksum_with_plain_envelope(CONTENT),
            computed: checksum_with_plain_envelope(&damaged_content),
        })
    );
}

/// The content code says what the content is: changed, the same bytes would be read as something
/// else than the block.
#[test]
fn breaking_another_content_code_is_refused_by_the_checksum() {
    let mut record = plain_record();
    record[1] = RecordContent::PackedBlock as u8;
    assert_eq!(
        open_record(&record),
        Err(RecordError::ChecksumMismatch {
            stored: checksum_with_plain_envelope(CONTENT),
            computed: record_checksum(&record[..PLAIN_ENVELOPE_SIZE_BYTES], CONTENT),
        })
    );
}

#[test]
fn breaking_a_record_one_byte_short_or_long_is_refused() {
    let record = plain_record();
    assert_eq!(
        open_record(&record[..record.len() - 1]),
        Err(RecordError::Truncated {
            needed_bytes: CONTENT.len() + 8,
            available_bytes: CONTENT.len() + 7,
        })
    );
    let mut padded = record;
    padded.push(0);
    assert_eq!(
        open_record(&padded),
        Err(RecordError::TrailingBytes { unread_bytes: 1 })
    );
}

/// Damage or malice announces any size: it is refused on the announcement, before a byte is
/// reserved for it.
#[test]
fn breaking_a_content_larger_than_any_block_is_refused_on_its_announcement() {
    let announced_bytes = size_as_u64(MAX_BLOCK_SIZE_BYTES) + 1;
    let mut record = vec![RECORD_FORMAT_VERSION, 0, COMPRESSION_NONE];
    write_leb128(&mut record, announced_bytes);
    write_leb128(&mut record, 0);
    record.extend([0; CHECKSUM_SIZE_BYTES]);
    assert_eq!(
        open_record(&record),
        Err(RecordError::ContentSizeAboveBound {
            announced_bytes,
            bound_bytes: MAX_BLOCK_SIZE_BYTES,
        })
    );
}

#[test]
fn breaking_an_uncompressed_payload_of_another_size_is_refused() {
    let record = write_record(
        RecordContent::SerializedBlock,
        COMPRESSION_NONE,
        CONTENT,
        &CONTENT[1..],
    );
    assert_eq!(
        open_record(&record),
        Err(RecordError::UncompressedSizeMismatch {
            announced_bytes: CONTENT.len(),
            payload_bytes: CONTENT.len() - 1,
        })
    );
}

/// The checksum is right: only the two sizes disagree.
#[test]
fn breaking_an_uncompressed_payload_longer_than_announced_is_refused() {
    let announced = &CONTENT[1..];
    let mut record = write_record(
        RecordContent::SerializedBlock,
        COMPRESSION_NONE,
        announced,
        CONTENT,
    );
    let checksum_start = record.len() - CHECKSUM_SIZE_BYTES;
    let checksum = record_checksum(&record[..PLAIN_ENVELOPE_SIZE_BYTES], CONTENT);
    record[checksum_start..].copy_from_slice(&checksum.to_le_bytes());
    assert_eq!(
        open_record(&record),
        Err(RecordError::UncompressedSizeMismatch {
            announced_bytes: announced.len(),
            payload_bytes: CONTENT.len(),
        })
    );
}

#[test]
fn breaking_unknown_codes_are_refused_with_the_code() {
    let with_byte = |position: usize, value: u8| {
        let mut changed = plain_record();
        changed[position] = value;
        open_record(&changed)
    };
    assert_eq!(
        with_byte(0, 9),
        Err(RecordError::UnknownRecordVersion { found: 9 })
    );
    assert_eq!(
        with_byte(1, 2),
        Err(RecordError::UnknownContent { code: 2 })
    );
    assert_eq!(
        with_byte(2, 3),
        Err(RecordError::UnknownCompression { code: 3 })
    );
}

#[test]
fn breaking_a_frame_shorter_than_announced_is_refused_with_both_sizes() {
    let frame = frame_of(&[0x42; FRAME_CONTENT_SIZE_BYTES]);
    let record = record_of_frame(&[0x42; FRAME_CONTENT_SIZE_BYTES + 1], &frame);
    assert_eq!(
        open_record(&record),
        Err(RecordError::DecompressedSizeMismatch {
            announced_bytes: FRAME_CONTENT_SIZE_BYTES + 1,
            decompressed_bytes: FRAME_CONTENT_SIZE_BYTES,
        })
    );
}

#[test]
fn breaking_a_frame_longer_than_announced_is_refused_at_the_announced_size() {
    let frame = frame_of(&[0x42; FRAME_CONTENT_SIZE_BYTES]);
    let record = record_of_frame(&[0x42; FRAME_CONTENT_SIZE_BYTES - 1], &frame);
    let above_limit = LimitExceeded::Output {
        requested_bytes: size_as_u64(FRAME_CONTENT_SIZE_BYTES),
        limit_bytes: size_as_u64(FRAME_CONTENT_SIZE_BYTES - 1),
    };
    assert_eq!(
        open_record(&record),
        Err(RecordError::Zstd(ZstdError::Limit(above_limit)))
    );
}

/// The frame asks for a window of 128 MiB.
#[test]
fn breaking_a_frame_asking_for_a_window_larger_than_any_block_is_refused() {
    let content = include_bytes!("../../tests/data/large-window.txt");
    let frame = include_bytes!("../../tests/data/large-window.zst");
    let above_limit = LimitExceeded::Window {
        window_size_bytes: 1 << 27,
        limit_bytes: MAX_FRAME_WINDOW_BYTES,
    };
    assert_eq!(
        open_record(&record_of_frame(content, frame)),
        Err(RecordError::Zstd(ZstdError::Limit(above_limit)))
    );
}

#[test]
fn breaking_bytes_after_the_frame_are_refused() {
    let content = [0x42; FRAME_CONTENT_SIZE_BYTES];
    let mut frame = frame_of(&content);
    frame.extend([0; 3]);
    assert_eq!(
        open_record(&record_of_frame(&content, &frame)),
        Err(RecordError::TrailingFrameBytes { unread_bytes: 3 })
    );
}

#[test]
fn neutral_the_content_code_changes_nothing_else_but_the_checksum() {
    let serialized = plain_record();
    let mut packed =
        seal_record(RecordContent::PackedBlock, CONTENT, BlockCompression::None).unwrap();
    packed[1] = RecordContent::SerializedBlock as u8;
    let before_checksum = serialized.len() - CHECKSUM_SIZE_BYTES;
    assert_eq!(packed[..before_checksum], serialized[..before_checksum]);
    assert_ne!(packed[before_checksum..], serialized[before_checksum..]);
}

#[test]
fn inverse_the_code_of_each_content_reads_back() {
    for kind in [RecordContent::SerializedBlock, RecordContent::PackedBlock] {
        assert_eq!(RecordContent::from_code(kind as u8), Some(kind));
    }
}

/// The content is checked once, by the record: the frame says that it has no checksum (RFC 8878,
/// 3.1.1.1.1, bit 2 of its descriptor), and ends with its last block.
#[test]
fn derived_the_frame_leaves_the_checksum_to_the_record() {
    const DESCRIPTOR_POSITION_BYTES: usize = 4;
    const CHECKSUM_FLAG: u8 = 1 << 2;
    let content = [b'a'; FRAME_CONTENT_SIZE_BYTES];
    let compression = BlockCompression::Zstd(CompressionLevel::DEFAULT);
    let record = seal_record(RecordContent::SerializedBlock, &content, compression).unwrap();
    let frame = frame_of(&content);
    assert_eq!(frame[DESCRIPTOR_POSITION_BYTES] & CHECKSUM_FLAG, 0);
    let checksum_position = record.len() - CHECKSUM_SIZE_BYTES;
    assert!(record[..checksum_position].ends_with(&frame));
}

/// XXH64 of no byte with seed 0, a known value of its specification.
#[test]
fn derived_the_checksum_is_xxh64_with_seed_zero() {
    assert_eq!(record_checksum(b"", b""), 0xef46_db37_51d8_e999);
}

/// The envelope comes first, and where it ends changes nothing: the two make one text.
#[test]
fn derived_the_checksum_is_that_of_the_envelope_and_the_content_in_one_piece() {
    let whole = XxHash64::oneshot(CHECKSUM_SEED, b"envelope content");
    assert_eq!(record_checksum(b"envelope ", b"content"), whole);
}
