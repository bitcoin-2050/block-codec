// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Streams written by hand: a block of a few bytes, then each way they can lie about themselves.

use super::*;
use crate::shaped::READ_SLACK_BYTES;
use crate::shaped::error::ShapedStream;
use crate::shaped::streams::{STREAM_COUNT, STREAMS, UNCOMPRESSED_STREAM_COUNT};

/// Input codes: `sequence + 5 * (script + 6 * previous output)`.
const WRITTEN_EMPTY_FINAL: u8 = 0;
const IN_BLOCK_EMPTY_FINAL: u8 = 30;
const NULL_EMPTY_FINAL: u8 = 60;
const WRITTEN_PUSHES_FINAL: u8 = 20;
const PAY_TO_ANCHOR: u8 = 9;
const VERSION_ONE: u8 = 1;

/// The streams of a block, by name.
#[derive(Clone)]
struct Streams([Vec<u8>; STREAM_COUNT]);

impl Streams {
    /// The header of a block of `block_size_bytes`, whose transactions have `shape_numbers`.
    fn of_block(block_size_bytes: u32, shape_numbers: &[u8]) -> Streams {
        let mut streams = Streams(std::array::from_fn(|_| Vec::new()));
        let count = u32::try_from(shape_numbers.len()).unwrap();
        let header = [
            &[0x11; 80][..],
            &block_size_bytes.to_le_bytes(),
            &count.to_le_bytes(),
        ];
        streams = streams.with(ShapedStream::Header, &header.concat());
        streams.with(ShapedStream::ShapeNumbers, shape_numbers)
    }

    fn with(mut self, stream: ShapedStream, bytes: &[u8]) -> Streams {
        self.0[stream as usize] = bytes.to_vec();
        self
    }

    fn rebuild(&self) -> Result<Vec<u8>, ShapeError> {
        let sizes = std::array::from_fn(|index| self.0[index].len());
        let (uncompressed, decoded) = self.0.split_at(UNCOMPRESSED_STREAM_COUNT);
        let slack = vec![0; READ_SLACK_BYTES];
        let buffer = |streams: &[Vec<u8>]| [streams.concat(), slack.clone()].concat();
        rebuild_block(&sizes, &buffer(uncompressed), &buffer(decoded)).map_err(|error| *error)
    }
}

/// A coinbase without a script that pays 5 satoshis to an anchor: 64 bytes, in a block of 145. Nothing in
/// it needs a flag, and it has none.
fn coinbase_alone() -> Streams {
    let shape = [VERSION_ONE, 1, NULL_EMPTY_FINAL, 1, PAY_TO_ANCHOR];
    Streams::of_block(145, &[0])
        .with(ShapedStream::SingleShapes, &shape)
        .with(ShapedStream::OutputIndexes, &[0])
        .with(ShapedStream::WideValues, &u32::MAX.to_le_bytes())
        .with(ShapedStream::Amounts, &[5])
}

/// The coinbase, then a transaction that spends it: 41 bytes for the input, and no output.
fn spend_of_the_coinbase() -> Streams {
    let coinbase = coinbase_alone();
    let shapes = [
        &coinbase.0[ShapedStream::SingleShapes as usize][..],
        &[VERSION_ONE, 1, IN_BLOCK_EMPTY_FINAL, 0],
    ];
    Streams::of_block(145 + 51, &[0, 0])
        .with(ShapedStream::SingleShapes, &shapes.concat())
        .with(ShapedStream::OutputIndexes, &[0, 7])
        .with(ShapedStream::WideValues, &u32::MAX.to_le_bytes())
        .with(ShapedStream::Amounts, &[5])
        .with(ShapedStream::Distances, &1_u16.to_le_bytes())
}

/// One transaction of one input, whose shape and sizes are given.
fn one_input(code: u8, after_code: &[u8], sizes: &[u8]) -> Streams {
    let shape = [&[VERSION_ONE, 1, code], after_code, &[0]].concat();
    Streams::of_block(1_000, &[0])
        .with(ShapedStream::SingleShapes, &shape)
        .with(ShapedStream::OutputIndexes, &[0])
        .with(ShapedStream::Flags, &[0; 4])
        .with(ShapedStream::Txids, &[9; 32])
        .with(ShapedStream::Sizes, sizes)
}

#[test]
fn passing_a_block_written_by_hand_is_rebuilt() {
    let expected = [
        &[0x11; 80][..],
        &[1],
        &[1, 0, 0, 0],
        &[1],
        &[0; 32],
        &[0xff; 4],
        &[0],
        &[0xff; 4],
        &[1],
        &[5, 0, 0, 0, 0, 0, 0, 0],
        &[4, 0x51, 0x02, 0x4e, 0x73],
        &[0; 4],
    ]
    .concat();
    assert_eq!(coinbase_alone().rebuild(), Ok(expected));
}

#[test]
fn passing_a_spend_in_the_block_has_the_txid_of_the_transaction_spent() {
    let block = spend_of_the_coinbase().rebuild().unwrap();
    let txid = bitcoin2050_primitives::Hash256::double_sha256(&block[81..145]);
    assert_eq!(&block[150..182], txid.as_bytes());
    assert_eq!(block[182], 7);
}

/// A shape that two transactions share is written once, after its size.
#[test]
fn inverse_a_shared_shape_gives_what_two_single_ones_give() {
    let shape = [VERSION_ONE, 1, WRITTEN_EMPTY_FINAL, 0];
    let common = |numbers: &[u8]| {
        Streams::of_block(81 + 2 * 51, numbers)
            .with(ShapedStream::OutputIndexes, &[0, 1])
            .with(ShapedStream::Flags, &[0; 4])
            .with(ShapedStream::Txids, &[[1; 32], [2; 32]].concat())
    };
    let single = common(&[0, 0]).with(ShapedStream::SingleShapes, &[shape, shape].concat());
    let shared = [&[4][..], &shape].concat();
    let shared = common(&[1, 1]).with(ShapedStream::SharedShapes, &shared);
    assert_eq!(shared.rebuild(), single.rebuild());
    assert!(shared.rebuild().is_ok());
}

/// A byte that says nothing, in any stream, is refused with the stream.
#[test]
fn breaking_a_byte_left_in_a_stream_is_refused_with_it() {
    let without_shapes = STREAMS
        .into_iter()
        .filter(|stream| *stream != ShapedStream::SharedShapes);
    for stream in without_shapes {
        let mut streams = coinbase_alone();
        streams.0[stream as usize].push(0);
        let used_bytes = streams.0[stream as usize].len() - 1;
        let refused = streams.rebuild().unwrap_err();
        let expected = ShapeError::StreamSize {
            stream,
            size_bytes: used_bytes + 1,
            used_bytes,
        };
        assert_eq!(refused, expected, "{stream:?}");
    }
}

/// A shape takes three bytes at least: one byte left there is the size of a shape that is too short.
#[test]
fn breaking_a_shared_shape_shorter_than_any_is_refused_with_its_number() {
    for size in [0_u8, 2] {
        let mut shared = vec![4, 1, 0, 0, 0];
        shared.push(size);
        shared.extend(vec![0; usize::from(size)]);
        let streams = coinbase_alone().with(ShapedStream::SharedShapes, &shared);
        assert_eq!(streams.rebuild(), Err(ShapeError::ShapeSize { number: 2 }));
    }
}

/// A transaction names its shape with a byte: there are 255 at most.
#[test]
fn breaking_one_shared_shape_too_many_is_refused() {
    let shape = [3, 1, 0, 0];
    let with_shapes = |count: usize| {
        coinbase_alone()
            .with(ShapedStream::SharedShapes, &shape.repeat(count))
            .rebuild()
    };
    assert_eq!(with_shapes(MAX_SHARED_SHAPES), coinbase_alone().rebuild());
    let expected = ShapeError::StreamSize {
        stream: ShapedStream::SharedShapes,
        size_bytes: 256 * 4,
        used_bytes: 255 * 4,
    };
    assert_eq!(with_shapes(MAX_SHARED_SHAPES + 1), Err(expected));
}

#[test]
fn breaking_flags_left_in_the_last_word_are_refused() {
    let shape = [VERSION_ONE, 1, WRITTEN_EMPTY_FINAL, 0];
    let one_flag_in = |word: [u8; 4]| {
        Streams::of_block(81 + 51, &[0])
            .with(ShapedStream::SingleShapes, &shape)
            .with(ShapedStream::OutputIndexes, &[0])
            .with(ShapedStream::Txids, &[1; 32])
            .with(ShapedStream::Flags, &word)
    };
    assert!(one_flag_in([0; 4]).rebuild().is_ok());
    assert_eq!(
        one_flag_in([0, 0, 0, 1]).rebuild(),
        Err(ShapeError::StreamSize {
            stream: ShapedStream::Flags,
            size_bytes: 4,
            used_bytes: 3,
        })
    );
}

#[test]
fn breaking_a_spend_of_a_transaction_that_is_not_before_is_refused() {
    // Itself, one before the first, and one as far back as a distance goes.
    for distance in [0, 2, u16::MAX] {
        let streams = spend_of_the_coinbase();
        let refused = streams
            .with(ShapedStream::Distances, &distance.to_le_bytes())
            .rebuild();
        let expected = ShapeError::SpendOfLaterTransaction {
            spending_position: 1,
        };
        assert_eq!(refused, Err(expected), "{distance}");
    }
}

#[test]
fn breaking_unknown_codes_are_refused_with_the_code() {
    let with_shape = |shape: &[u8]| {
        coinbase_alone()
            .with(ShapedStream::SingleShapes, shape)
            .rebuild()
    };
    let has_witness = VERSION_ONE | HAS_WITNESS_FLAG;
    for (shape, code) in [
        (&[0x10][..], 0x10),
        (&[VERSION_ONE, 1, 90], 90),
        (&[VERSION_ONE, 1, NULL_EMPTY_FINAL, 1, 10], 10),
        (&[has_witness, 1, NULL_EMPTY_FINAL, 0, 5], 5),
        (&[has_witness, 1, NULL_EMPTY_FINAL, 0, 0, 1, 11], 11),
    ] {
        let refused = with_shape(shape);
        assert_eq!(refused, Err(ShapeError::UnknownCode { code }), "{shape:x?}");
    }
}

#[test]
fn breaking_a_shape_that_is_not_written_is_refused_with_its_number() {
    let streams = Streams::of_block(145, &[2]).with(ShapedStream::SharedShapes, &[3, 1, 0, 0]);
    let expected = ShapeError::UnknownShape {
        number: 2,
        shared_shape_count: 1,
    };
    assert_eq!(streams.rebuild(), Err(expected));
}

#[test]
fn breaking_a_shared_shape_of_another_size_than_its_own_is_refused() {
    let coinbase = coinbase_alone();
    let shape = coinbase.0[ShapedStream::SingleShapes as usize].clone();
    let too_long = [&[6][..], &shape, &[0]].concat();
    // Its last code is then read in the size of the next one.
    let too_short = [&[4][..], &shape[..4], &[3, 0, 0, 0]].concat();
    for shared in [too_long, too_short] {
        // Room for the output that the wrong code makes, and a flag for its hash.
        let mut streams = coinbase.clone();
        streams.0[0][80..84].copy_from_slice(&1_000_u32.to_le_bytes());
        let streams = streams
            .with(ShapedStream::ShapeNumbers, &[1])
            .with(ShapedStream::SingleShapes, &[])
            .with(ShapedStream::SharedShapes, &shared)
            .with(ShapedStream::Flags, &[0; 4]);
        assert_eq!(streams.rebuild(), Err(ShapeError::ShapeSize { number: 1 }));
    }
}

#[test]
fn breaking_an_amount_above_the_money_there_is_is_refused() {
    let mut amount = Vec::new();
    bitcoin2050_compact_encoding::write_leb128(&mut amount, 2_100_000_000_000_001);
    for amounts in [&amount[..], &[0xff; 9]] {
        let streams = coinbase_alone().with(ShapedStream::Amounts, amounts);
        assert_eq!(streams.rebuild(), Err(ShapeError::AmountAboveMaxMoney));
    }
}

#[test]
fn breaking_a_block_of_another_size_than_announced_is_refused_with_both() {
    for announced_bytes in [144_u32, 146, 4_000_000] {
        let mut streams = coinbase_alone();
        streams.0[0][80..84].copy_from_slice(&announced_bytes.to_le_bytes());
        let expected = ShapeError::BlockSize {
            announced_bytes,
            rebuilt_bytes: 145,
        };
        assert_eq!(streams.rebuild(), Err(expected));
    }
}

/// All the money there will be, in one output.
#[test]
fn neutral_the_largest_amount_there_can_be_is_rebuilt() {
    const ALL_THE_MONEY_SATS: u64 = 2_100_000_000_000_000;
    const AMOUNT_POSITION: usize = 81 + 4 + 1 + 41 + 1;
    let mut amount = Vec::new();
    bitcoin2050_compact_encoding::write_leb128(&mut amount, ALL_THE_MONEY_SATS);
    let streams = coinbase_alone().with(ShapedStream::Amounts, &amount);
    let block = streams.rebuild().unwrap();
    let rebuilt = &block[AMOUNT_POSITION..AMOUNT_POSITION + 8];
    assert_eq!(rebuilt, ALL_THE_MONEY_SATS.to_le_bytes());
}

/// One place for each distance of two bytes, and the one that is written for every input.
#[test]
fn derived_the_room_for_the_spends_follows_the_distances() {
    let mut sizes = [0; STREAM_COUNT];
    sizes[ShapedStream::SharedShapes as usize] = 100;
    sizes[ShapedStream::Distances as usize] = 6;
    let places = StreamPlaces::from_sizes(&sizes).unwrap();
    assert_eq!(most_spends(&places), 4);
}

/// The size is compared with the largest block before memory is reserved for it.
#[test]
fn breaking_a_block_larger_than_consensus_allows_is_refused_on_its_announcement() {
    for announced_bytes in [4_000_001, u32::MAX] {
        let streams = Streams::of_block(announced_bytes, &[]);
        let expected = ShapeError::BlockAboveSizeLimit { announced_bytes };
        assert_eq!(streams.rebuild(), Err(expected));
    }
}

/// An item that a script says it pushes, longer than a push holds.
#[test]
fn breaking_an_item_too_long_for_a_push_is_refused_with_its_size() {
    let streams = one_input(WRITTEN_PUSHES_FINAL, &[1, 0], &[0xff]);
    let streams = streams.with(ShapedStream::WideValues, &65_536_u32.to_le_bytes());
    let expected = ShapeError::PushTooLong { size_bytes: 65_536 };
    assert_eq!(streams.rebuild(), Err(expected));
}

#[test]
fn breaking_a_signature_too_long_for_a_push_is_refused_with_its_size() {
    const FRAMED_SIGNATURE: u8 = 4;
    let streams = one_input(WRITTEN_PUSHES_FINAL, &[1, FRAMED_SIGNATURE], &[40, 40, 1]);
    let expected = ShapeError::SignatureTooLong { size_bytes: 87 };
    assert_eq!(streams.rebuild(), Err(expected));
}

/// Counts and sizes made to lie: nothing loops, nothing is reserved, nothing panics.
#[test]
fn breaking_counts_and_sizes_beyond_the_bytes_there_are_are_refused() {
    let largest_count = [0xff, 0xff, 0xff, 0xff, 0x0f];
    let many_inputs = [&[VERSION_ONE][..], &largest_count, &[NULL_EMPTY_FINAL]].concat();
    let endless_count = [&[VERSION_ONE][..], &[0xff; 10]].concat();
    // The codes of the inputs that are not there are read in the streams that follow.
    let streams = coinbase_alone().with(ShapedStream::SingleShapes, &many_inputs);
    assert_eq!(
        streams.rebuild(),
        Err(ShapeError::UnknownCode { code: 0xff })
    );
    let endless = coinbase_alone().with(ShapedStream::SingleShapes, &endless_count);
    assert_eq!(endless.rebuild(), Err(ShapeError::ReadPastTheEnd));
    let verbatim = one_input(WRITTEN_EMPTY_FINAL + 25, &[], &[0xff]);
    let verbatim = verbatim.with(ShapedStream::WideValues, &u32::MAX.to_le_bytes());
    assert_eq!(verbatim.rebuild(), Err(ShapeError::ReadPastTheEnd));
}

/// What a value repeats is before the first: the read would start before the buffer.
#[test]
fn breaking_a_txid_repeated_from_before_the_first_is_refused() {
    let streams = one_input(WRITTEN_EMPTY_FINAL, &[], &[])
        .with(ShapedStream::Txids, &[])
        .with(ShapedStream::Flags, &[1, 0, 0, 0])
        .with(ShapedStream::Distances, &u16::MAX.to_le_bytes());
    assert_eq!(streams.rebuild(), Err(ShapeError::ReadPastTheEnd));
}

#[test]
fn neutral_what_follows_the_streams_changes_nothing() {
    let streams = spend_of_the_coinbase();
    let sizes = std::array::from_fn(|index| streams.0[index].len());
    let (uncompressed, decoded) = streams.0.split_at(UNCOMPRESSED_STREAM_COUNT);
    let followed_by = |filler: u8| {
        let slack = vec![filler; READ_SLACK_BYTES];
        let buffer = |parts: &[Vec<u8>]| [parts.concat(), slack.clone()].concat();
        rebuild_block(&sizes, &buffer(uncompressed), &buffer(decoded)).unwrap()
    };
    assert_eq!(followed_by(0), followed_by(0xff));
}

#[test]
fn derived_each_refusal_says_what_is_wrong() {
    let error = ShapeError::StreamSize {
        stream: ShapedStream::Amounts,
        size_bytes: 9,
        used_bytes: 7,
    };
    assert_eq!(
        error.to_string(),
        "7 bytes used of the 9 of the stream Amounts"
    );
}
