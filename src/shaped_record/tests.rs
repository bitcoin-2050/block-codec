// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The envelope around the streams: what is written is read back, damage is refused with its exact
//! error, and nothing is reserved on the word of a record alone.

use bitcoin2050_primitives::{Block, TransactionEncoding};
use bitcoin2050_zstd::error::DecodeError as ZstdError;

use super::*;
use crate::shaped::pack_block;

const COMPRESSIONS: [BlockCompression; 2] = [
    BlockCompression::None,
    BlockCompression::Zstd(CompressionLevel::DEFAULT),
];

/// The first block of mainnet, 285 bytes: its record is shorter than the slack of a read.
fn first_block() -> Vec<u8> {
    let header = [
        &[1, 0, 0, 0][..],
        &[0; 32],
        &[0x3b; 32],
        &[
            0x29, 0xab, 0x5f, 0x49, 0xff, 0xff, 0x00, 0x1d, 0x1d, 0xac, 0x2b, 0x7c,
        ],
    ]
    .concat();
    let input = [&[0; 32][..], &[0xff; 4], &[4, 1, 2, 3, 4], &[0xff; 4]].concat();
    let script = [&[67, 65, 4][..], &[0x67; 64], &[0xac]].concat();
    let output = [&5_000_000_000_u64.to_le_bytes()[..], &script].concat();
    let transaction = [&[1, 0, 0, 0, 1][..], &input, &[1], &output, &[0; 4]].concat();
    let block = [&header[..], &[1], &transaction].concat();
    let decoded = Block::decode_exact(&block).unwrap();
    assert_eq!(decoded.encode(TransactionEncoding::WithWitness), block);
    block
}

fn record_of(compression: BlockCompression) -> Vec<u8> {
    seal_shaped_block(&pack_block(&first_block()).unwrap(), compression)
}

/// `body` with the checksum it should have.
fn sealed(body: &[u8]) -> Vec<u8> {
    [body, &XxHash3_64::oneshot(body).to_le_bytes()].concat()
}

/// A record of streams of `sizes`, followed by `stored`.
fn record_with(compression_code: u8, sizes: &[u64; STREAM_COUNT], stored: &[u8]) -> Vec<u8> {
    let mut body = vec![SHAPED_RECORD_VERSION, compression_code];
    for size in sizes {
        write_leb128(&mut body, *size);
    }
    body.extend_from_slice(stored);
    sealed(&body)
}

fn refusal(record: &[u8]) -> RecordError {
    match read_shaped_record(record) {
        Err(StoredBlockError::Record(error)) => error,
        other => panic!("not refused by its envelope: {other:?}"),
    }
}

#[test]
fn passing_a_small_block_reads_back_from_each_record() {
    for compression in COMPRESSIONS {
        let record = record_of(compression);
        assert_eq!(
            read_shaped_record(&record),
            Ok(first_block()),
            "{compression:?}"
        );
    }
}

#[test]
fn breaking_any_byte_changed_is_refused_by_the_checksum() {
    let record = record_of(BlockCompression::Zstd(CompressionLevel::DEFAULT));
    for position in 0..record.len() {
        let mut damaged = record.clone();
        damaged[position] ^= 0x40;
        let is_checksum = matches!(refusal(&damaged), RecordError::ChecksumMismatch { .. });
        assert!(is_checksum, "byte {position}");
    }
}

#[test]
fn breaking_a_record_shorter_than_its_checksum_is_refused_with_both_sizes() {
    let expected = RecordError::Truncated {
        needed_bytes: 8,
        available_bytes: 3,
    };
    assert_eq!(refusal(&[SHAPED_RECORD_VERSION, 0, 0]), expected);
}

#[test]
fn breaking_a_record_that_ends_in_its_envelope_is_refused() {
    let no_code = sealed(&[SHAPED_RECORD_VERSION]);
    assert_eq!(
        refusal(&no_code),
        RecordError::Truncated {
            needed_bytes: 2,
            available_bytes: 1,
        }
    );
    let no_size = sealed(&[SHAPED_RECORD_VERSION, COMPRESSION_NONE, 5]);
    assert_eq!(
        refusal(&no_size),
        RecordError::SizeField(crate::error::Leb128Error::Truncated)
    );
}

#[test]
fn breaking_streams_longer_than_the_record_are_refused() {
    let mut sizes = [0; STREAM_COUNT];
    sizes[0] = 88;
    assert_eq!(
        refusal(&record_with(COMPRESSION_NONE, &sizes, &[0; 80])),
        RecordError::Truncated {
            needed_bytes: 88,
            available_bytes: 80,
        }
    );
}

/// Refused on the announcement, before a byte is reserved for the streams.
#[test]
fn breaking_streams_larger_than_any_block_are_refused() {
    let bound = size_as_u64(MAX_BLOCK_SIZE_BYTES);
    let mut in_two_streams = [0; STREAM_COUNT];
    in_two_streams[3] = bound;
    in_two_streams[15] = 1;
    let mut largest_number = [0; STREAM_COUNT];
    largest_number[15] = u64::MAX;
    for (sizes, announced_bytes) in [(in_two_streams, bound + 1), (largest_number, u64::MAX)] {
        let expected = RecordError::ContentSizeAboveBound {
            announced_bytes,
            bound_bytes: MAX_BLOCK_SIZE_BYTES,
        };
        assert_eq!(
            refusal(&record_with(COMPRESSION_ZSTD, &sizes, &[])),
            expected
        );
    }
}

#[test]
fn breaking_an_unknown_compression_is_refused_with_its_code() {
    let record = record_with(7, &[0; STREAM_COUNT], &[]);
    assert_eq!(
        refusal(&record),
        RecordError::UnknownCompression { code: 7 }
    );
}

#[test]
fn breaking_streams_of_another_size_than_announced_are_refused_with_both() {
    let mut sizes = [0; STREAM_COUNT];
    sizes[15] = 100;
    assert_eq!(
        refusal(&record_with(COMPRESSION_NONE, &sizes, &[0; 99])),
        RecordError::UncompressedSizeMismatch {
            announced_bytes: 100,
            payload_bytes: 99,
        }
    );
    let options = EncoderOptions::default().with_checksum(ChecksumOption::Omitted);
    let frame_of = |size: usize| bitcoin2050_zstd::compress(&vec![7; size], &options);
    assert_eq!(
        refusal(&record_with(COMPRESSION_ZSTD, &sizes, &frame_of(99))),
        RecordError::DecompressedSizeMismatch {
            announced_bytes: 100,
            decompressed_bytes: 99,
        }
    );
    let too_long = refusal(&record_with(COMPRESSION_ZSTD, &sizes, &frame_of(101)));
    let is_limited = matches!(
        too_long,
        RecordError::Zstd(ZstdError::Limit(_) | ZstdError::DestinationTooSmall { .. })
    );
    assert!(is_limited, "{too_long:?}");
}

/// The frame asks for a window of 128 MiB.
#[test]
fn breaking_a_frame_asking_for_a_window_larger_than_any_block_is_refused() {
    let content = include_bytes!("../../tests/data/large-window.txt");
    let frame = include_bytes!("../../tests/data/large-window.zst");
    let mut sizes = [0; STREAM_COUNT];
    sizes[15] = size_as_u64(content.len());
    let refused = refusal(&record_with(COMPRESSION_ZSTD, &sizes, frame));
    assert!(matches!(refused, RecordError::Zstd(ZstdError::Limit(_))));
}

/// Sound around streams that are not a block: the error is that of the streams.
#[test]
fn breaking_a_sound_record_around_no_block_is_refused_by_its_shapes() {
    let record = record_with(COMPRESSION_NONE, &[0; STREAM_COUNT], &[]);
    let refused = read_shaped_record(&record);
    let is_shape = matches!(
        refused,
        Err(StoredBlockError::Packed(BlockDecodeError::Shape(_)))
    );
    assert!(is_shape, "{refused:?}");
}

/// The level changes the frames, and nothing of what comes back.
#[test]
fn neutral_the_level_of_compression_changes_nothing_of_the_block() {
    for level in [
        CompressionLevel::FASTEST,
        CompressionLevel::new(19).unwrap(),
    ] {
        let record = record_of(BlockCompression::Zstd(level));
        assert_eq!(read_shaped_record(&record), Ok(first_block()));
    }
}

#[test]
fn derived_an_uncompressed_record_is_its_streams_and_their_envelope() {
    let block = pack_block(&first_block()).unwrap();
    let record = seal_shaped_block(&block, BlockCompression::None);
    // Two codes, a size of one byte for each of the short streams, and the checksum.
    let envelope_bytes = 2 + STREAM_COUNT + 8;
    assert_eq!(record.len(), block.size_bytes() + envelope_bytes);
}

/// What follows the streams in the record is their slack: only when there is too little of it are they
/// copied, and then with their slack and no more room than that.
#[test]
fn neutral_streams_followed_by_enough_bytes_are_read_where_they_are() {
    const HEADER_SIZE_BYTES: usize = 88;
    let shortest_enough = READ_SLACK_BYTES - CHECKSUM_SIZE_BYTES;
    for (verbatim_size, is_enough) in [(shortest_enough - 1, false), (shortest_enough, true)] {
        let mut sizes = [0; STREAM_COUNT];
        sizes[0] = size_as_u64(HEADER_SIZE_BYTES);
        sizes[15] = size_as_u64(verbatim_size);
        let stored = vec![7; HEADER_SIZE_BYTES + verbatim_size];
        let record = record_with(COMPRESSION_NONE, &sizes, &stored);
        let opened = OpenedRecord::open(&record, checked_body(&record).unwrap()).unwrap();
        let is_borrowed = matches!(opened.uncompressed, Cow::Borrowed(_));
        assert_eq!(is_borrowed, is_enough, "{verbatim_size}");
        assert!(opened.uncompressed.len() >= HEADER_SIZE_BYTES + READ_SLACK_BYTES);
        assert!(opened.decoded.capacity() < 2 * (verbatim_size + READ_SLACK_BYTES));
    }
}
