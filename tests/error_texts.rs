// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Every error says what went wrong and with which values, and is a standard error, so that it goes
//! through `Box<dyn Error>`.

use std::error::Error;

use bitcoin2050_block_codec::error::{
    AmountError, ContainerError, Leb128Error, OutputScriptKind, PayloadSizeMismatch, PushError,
    ShapeError, ShapedStream, StackItemError, ZstdError,
};
use bitcoin2050_block_codec::positions::PositionError;
use bitcoin2050_block_codec::{BlockDecodeError, BlockEncodeError, RecordError, StoredBlockError};
use bitcoin2050_primitives::{DecodeError, DecodeErrorKind};

const TRAILING: DecodeError = DecodeError {
    kind: DecodeErrorKind::TrailingBytes { unread_bytes: 3 },
    position_bytes: 80,
};
const OTHER_FORMAT: ContainerError = ContainerError::UnknownFormatVersion {
    found: 9,
    expected: 1,
};

fn assert_texts(cases: &[(&dyn Error, &str)]) {
    for (error, expected_text) in cases {
        assert_eq!(error.to_string(), *expected_text);
    }
}

#[test]
fn derived_a_record_that_does_not_open_says_why() {
    assert_texts(&[
        (
            &RecordError::Truncated {
                needed_bytes: 8,
                available_bytes: 3,
            },
            "the record ends early: 8 bytes needed, 3 left",
        ),
        (
            &RecordError::UnknownRecordVersion { found: 7 },
            "not a stored block: its first byte is 7",
        ),
        (
            &RecordError::UnknownContent { code: 7 },
            "unknown content 7",
        ),
        (
            &RecordError::UnknownCompression { code: 7 },
            "unknown compression 7",
        ),
        (
            &RecordError::ContentSizeAboveBound {
                announced_bytes: 5_000_000,
                bound_bytes: 4_000_000,
            },
            "a content of 5000000 bytes, larger than any block (4000000)",
        ),
        (
            &RecordError::UncompressedSizeMismatch {
                announced_bytes: 9,
                payload_bytes: 8,
            },
            "8 bytes where 9 are announced",
        ),
        (
            &RecordError::TrailingBytes { unread_bytes: 2 },
            "2 bytes after the checksum",
        ),
    ]);
}

#[test]
fn derived_a_damaged_record_says_what_does_not_match() {
    let checksum = RecordError::ChecksumMismatch {
        stored: 1,
        computed: 0xff,
    };
    assert_texts(&[
        (
            &RecordError::DecompressedSizeMismatch {
                announced_bytes: 9,
                decompressed_bytes: 8,
            },
            "the frame gives 8 bytes where 9 are announced",
        ),
        (
            &RecordError::TrailingFrameBytes { unread_bytes: 2 },
            "2 bytes after the zstd frame",
        ),
        (
            &checksum,
            "damaged: checksum 0x00000000000000ff where 0x0000000000000001 is written",
        ),
        (
            &StoredBlockError::Record(RecordError::UnknownContent { code: 7 }),
            "stored block: unknown content 7",
        ),
        (
            &StoredBlockError::Packed(BlockDecodeError::UnknownInputShape { code: 7 }),
            "packed block: unknown input code 7",
        ),
    ]);
}

/// An error made of another says what the other says, after its own words.
#[test]
fn derived_an_error_inside_another_is_told_whole() {
    let size_field = Leb128Error::Truncated;
    let zstd_error = ZstdError::NoFrame;
    let amount = AmountError::AboveMaxMoney {
        amount_sats: 2_100_000_000_000_001,
    };
    let script = PayloadSizeMismatch {
        kind: OutputScriptKind::PayToPublicKeyHash,
        size_bytes: 19,
    };
    let push = PushError::ItemTooLong { size_bytes: 70_000 };
    let item = StackItemError::EcdsaPartTooLong {
        r_size_bytes: 200,
        s_size_bytes: 100,
    };
    assert_texts(&[
        (
            &RecordError::SizeField(size_field),
            &format!("size of the record: {size_field}"),
        ),
        (
            &RecordError::Zstd(zstd_error),
            &format!("zstd frame: {zstd_error}"),
        ),
        (&BlockDecodeError::Amount(amount), &amount.to_string()),
        (
            &BlockDecodeError::OutputScript(script),
            "19 bytes for a script kept in 20",
        ),
        (
            &BlockDecodeError::Push(push),
            "an item of 70000 bytes, longer than the 65535 of a push",
        ),
        (
            &BlockDecodeError::StackItem(item),
            "an ECDSA signature of 200 and 100 bytes does not fit its DER frame",
        ),
        (
            &BlockDecodeError::Shape(ShapeError::ReadPastTheEnd),
            "a stream ends early",
        ),
        (&PositionError::Leb128(size_field), &size_field.to_string()),
        (
            &PositionError::Container(OTHER_FORMAT),
            "it starts with the byte 9, and this format with 1",
        ),
    ]);
}

#[test]
fn derived_a_block_that_cannot_be_packed_says_why() {
    let unreadable = RecordError::UnknownContent { code: 7 };
    assert_texts(&[
        (
            &BlockEncodeError::NotABlock(TRAILING),
            "not a block: byte 80: 3 unexpected trailing bytes",
        ),
        (
            &BlockEncodeError::AboveSizeLimit {
                size_bytes: 4_000_001,
            },
            "a block of 4000001 bytes, and no block has more than 4000000",
        ),
        (
            &BlockEncodeError::RoundTripMismatch,
            "the packed block does not give the block back",
        ),
        (
            &BlockEncodeError::RoundTripFailed(BlockDecodeError::Container(OTHER_FORMAT)),
            "the packed block does not decode: it starts with the byte 9, and this format with 1",
        ),
        (
            &BlockEncodeError::RecordUnreadable(unreadable),
            "the record made does not open: unknown content 7",
        ),
    ]);
}

#[test]
fn derived_a_packed_block_that_does_not_read_back_says_why() {
    assert_texts(&[
        (
            &BlockDecodeError::UnknownTransactionFlag { flag: 7 },
            "unknown transaction flag 7",
        ),
        (
            &BlockDecodeError::UnknownOutputScriptKind { code: 7 },
            "unknown output script code 7",
        ),
        (
            &BlockDecodeError::UnknownItemShape { code: 7 },
            "unknown stack item code 7",
        ),
        (
            &BlockDecodeError::ReferenceToLaterTransaction {
                referenced_position: 9,
                current_position: 4,
            },
            "transaction 4 spends transaction 9, which is not before it",
        ),
        (
            &BlockDecodeError::ReferencedTransactionUndecodable {
                referenced_position: 9,
                error: TRAILING,
            },
            "transaction 9, spent in the block, does not decode: byte 80: 3 unexpected trailing \
             bytes",
        ),
        (
            &BlockDecodeError::BlockAboveSizeLimit {
                limit_bytes: 4_000_000,
            },
            "a block of more than 4000000 bytes",
        ),
    ]);
}

#[test]
fn derived_a_shape_that_does_not_read_back_says_why() {
    assert_texts(&[
        (
            &ShapeError::StreamSize {
                stream: ShapedStream::Amounts,
                size_bytes: 10,
                used_bytes: 8,
            },
            "8 bytes used of the 10 of the stream Amounts",
        ),
        (
            &ShapeError::UnknownShape {
                number: 7,
                shared_shape_count: 3,
            },
            "a transaction of shape 7, where 3 are written",
        ),
        (
            &ShapeError::ShapeSize { number: 7 },
            "the shape 7 is not of the size written",
        ),
        (
            &ShapeError::UnknownCode { code: 7 },
            "unknown code 7 in a shape",
        ),
        (
            &ShapeError::SpendOfLaterTransaction {
                spending_position: 4,
            },
            "transaction 4 spends one that is not before it",
        ),
        (
            &ShapeError::AmountAboveMaxMoney,
            "an amount above 21 million coins",
        ),
        (
            &ShapeError::PushTooLong { size_bytes: 70_000 },
            "an item of 70000 bytes in a push",
        ),
        (
            &ShapeError::SignatureTooLong { size_bytes: 300 },
            "a signature of 300 bytes in a push",
        ),
        (
            &ShapeError::BlockAboveSizeLimit {
                announced_bytes: 4_000_001,
            },
            "a block of 4000001 bytes, above 4000000",
        ),
        (
            &ShapeError::BlockSize {
                announced_bytes: 9,
                rebuilt_bytes: 8,
            },
            "a block of 8 bytes where 9 are announced",
        ),
    ]);
}

#[test]
fn derived_a_position_refused_says_which_and_why() {
    let (height, rank) = (840_000, 5);
    assert_texts(&[
        (
            &PositionError::TxidStreamNotWhole { length_bytes: 33 },
            "txids in 33 bytes, not a multiple of 32",
        ),
        (
            &PositionError::ReferenceCountMismatch {
                txids: 2,
                references: 3,
            },
            "3 references given for 2 txids",
        ),
        (
            &PositionError::PositionMismatch { reference_index: 1 },
            "reference 1 names another txid",
        ),
        (
            &PositionError::GapOutOfRange {
                height_gap: 101,
                block_height: 100,
            },
            "no block is 101 blocks below the height 100",
        ),
        (
            &PositionError::UnknownHeight { height },
            "the table does not know the block at height 840000",
        ),
        (
            &PositionError::RankOutOfRange {
                height,
                rank,
                transaction_count: 4,
            },
            "transaction 5 of the 4 at height 840000",
        ),
        (
            &PositionError::UnknownTransaction { height, rank },
            "the table has no txid for transaction 5 at height 840000",
        ),
        (&PositionError::ReferenceTruncated, "a reference ends early"),
        (
            &PositionError::TxidsChecksumMismatch {
                stored: 1,
                computed: 0xff,
            },
            "the table gives other txids than those of the block: checksum 00000000000000ff, not \
             0000000000000001",
        ),
    ]);
    let too_many = PositionError::TooManyReferences.to_string();
    assert!(too_many.ends_with("references, the most inputs of a block"));
}
