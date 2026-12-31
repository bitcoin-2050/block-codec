// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The packed form: exact round trip, refusals with the exact error, bounds.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

mod support;

use bitcoin2050_block_codec::error::{BlockStream, ContainerError, StreamReadError};
use bitcoin2050_block_codec::{
    BlockDecodeError, BlockEncodeError, MAX_BLOCK_SIZE_BYTES, MAX_PACKED_SIZE_BYTES,
    PACKED_FORMAT_VERSION, decode_block, encode_block,
};
use bitcoin2050_primitives::{
    Block, BlockView, DecodeErrorKind, Hash256, OutPoint, ScriptBytes, SerializedAmount,
    Transaction, TransactionInput, TransactionOutput, Txid, Witness,
};
use support::{
    GATE_SEED, SeededRandom, block_413567, block_965001, forged_container, generated_block, leb128,
    serialized,
};

/// Generated blocks per run: every shape appears many times.
const GENERATED_BLOCK_COUNT: usize = 300;
/// Input shape code of (in-block previous output, empty script, final sequence).
const IN_BLOCK_EMPTY_FINAL_SHAPE: u8 = 15;
/// Input shape code of (null previous output, empty script, final sequence).
const NULL_EMPTY_FINAL_SHAPE: u8 = 30;
/// Output kind code of a pay-to-anchor script, which has no payload.
const PAY_TO_ANCHOR_CODE: u8 = 9;

fn round_trip(block_bytes: &[u8]) -> Vec<u8> {
    let container = encode_block(block_bytes).unwrap();
    decode_block(&container).unwrap()
}

#[test]
fn passing_real_blocks_round_trip_and_shrink() {
    for block_bytes in [block_413567(), block_965001()] {
        let packed_block = encode_block(&block_bytes).unwrap();
        assert!(
            packed_block.len() < block_bytes.len(),
            "{} bytes for a block of {}",
            packed_block.len(),
            block_bytes.len()
        );
        assert_eq!(decode_block(&packed_block).unwrap(), block_bytes);
    }
}

#[test]
fn inverse_generated_blocks_round_trip_byte_for_byte() {
    let mut random = SeededRandom::new(GATE_SEED);
    for case in 0..GENERATED_BLOCK_COUNT {
        let transaction_count = random.below(12);
        let block_bytes = serialized(&generated_block(&mut random, transaction_count));
        assert_eq!(round_trip(&block_bytes), block_bytes, "case {case}");
    }
}

/// A block whose second transaction spends the first one's output, or an outside txid.
fn two_transaction_block(spends_the_block: bool) -> Vec<u8> {
    let mut random = SeededRandom::new(GATE_SEED);
    let mut block = generated_block(&mut random, 0);
    let first_txid = block.transactions.first().unwrap().txid();
    let spent_txid = if spends_the_block {
        first_txid
    } else {
        Txid::from_hash(Hash256::from_bytes(random.array32()))
    };
    block.transactions.push(Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: spent_txid,
                output_index: 0,
            },
            script_sig: Vec::new(),
            sequence: u32::MAX,
            witness: Witness::from_items(vec![random.bytes(64)]),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(1_000),
            script_pubkey: vec![0x51, 0x02, 0x4e, 0x73].into(),
        }],
        lock_time: 0,
    });
    serialized(&block)
}

#[test]
fn inverse_spend_of_the_same_block_round_trips_through_its_position() {
    let block_bytes = two_transaction_block(true);
    assert_eq!(round_trip(&block_bytes), block_bytes);
}

#[test]
fn derived_spend_of_the_same_block_saves_31_bytes() {
    let inside = encode_block(&two_transaction_block(true)).unwrap();
    let outside = encode_block(&two_transaction_block(false)).unwrap();
    // 32 txid bytes become a one-byte position; the stream lengths keep their size.
    assert_eq!(outside.len() - inside.len(), 31);
}

#[test]
fn derived_encoding_is_deterministic() {
    let block_bytes = block_413567();
    let first = encode_block(&block_bytes).unwrap();
    let second = encode_block(&block_bytes).unwrap();
    assert_eq!(first, second);
}

#[test]
fn neutral_witness_flag_and_legacy_transactions_are_kept_as_received() {
    let mut random = SeededRandom::new(GATE_SEED ^ 1);
    let mut block = generated_block(&mut random, 3);
    for transaction in &mut block.transactions {
        for input in &mut transaction.inputs {
            input.witness = Witness::default();
        }
    }
    let legacy_bytes = serialized(&block);
    assert_eq!(round_trip(&legacy_bytes), legacy_bytes);
    let view = BlockView::decode_exact(&legacy_bytes).unwrap();
    assert!(
        view.transactions
            .iter()
            .all(|transaction| !transaction.has_witness())
    );
}

#[test]
fn breaking_negative_amount_is_refused_by_the_encoder() {
    let mut random = SeededRandom::new(GATE_SEED);
    let mut block: Block = generated_block(&mut random, 1);
    let output = block
        .transactions
        .last_mut()
        .unwrap()
        .outputs
        .first_mut()
        .unwrap();
    output.value = SerializedAmount(-1);
    assert_eq!(
        encode_block(&serialized(&block)),
        Err(BlockEncodeError::AmountOutOfRange {
            serialized_amount: -1
        })
    );
}

/// It would be packed, and nobody could open it: the fault is the block's, and not one of the crate.
#[test]
fn breaking_a_block_larger_than_a_node_takes_is_refused_for_its_size() {
    const LARGEST_BLOCK_BYTES: usize = 4_000_000;
    let mut block: Block = generated_block(&mut SeededRandom::new(GATE_SEED), 1);
    let without_script = {
        block.transactions[0].outputs[0].script_pubkey = ScriptBytes::default();
        serialized(&block).len()
    };
    // Its length then takes five bytes in place of one.
    let room_bytes = LARGEST_BLOCK_BYTES - without_script - 4;
    let mut packed_with = |script_bytes: usize| {
        block.transactions[0].outputs[0].script_pubkey = vec![0x51; script_bytes].into();
        encode_block(&serialized(&block))
    };
    assert!(packed_with(room_bytes).is_ok());
    let size_bytes = LARGEST_BLOCK_BYTES + 1;
    let refusal = packed_with(room_bytes + 1);
    assert_eq!(
        refusal,
        Err(BlockEncodeError::AboveSizeLimit { size_bytes })
    );
}

#[test]
fn breaking_bytes_that_are_not_one_block_are_refused() {
    let mut block_bytes = block_413567();
    block_bytes.push(0);
    let Err(BlockEncodeError::NotABlock(error)) = encode_block(&block_bytes) else {
        panic!("a block followed by a byte is not one block");
    };
    assert_eq!(
        error.kind,
        DecodeErrorKind::TrailingBytes { unread_bytes: 1 }
    );
}

#[test]
fn breaking_every_truncation_is_refused_and_the_last_byte_exactly() {
    let mut random = SeededRandom::new(GATE_SEED ^ 2);
    let block_bytes = serialized(&generated_block(&mut random, 4));
    let container = encode_block(&block_bytes).unwrap();
    // Every shorter container is refused by its framing: the stream lengths no longer
    // add up, or (cut inside them) one of them is unreadable.
    for kept_bytes in 1..container.len() {
        let truncated = container.get(..kept_bytes).unwrap();
        let refusal = decode_block(truncated);
        let is_framing_refusal = matches!(
            refusal,
            Err(BlockDecodeError::Container(
                ContainerError::StreamsExceedContainer { .. } | ContainerError::StreamLength { .. }
            ))
        );
        assert!(is_framing_refusal, "kept {kept_bytes}: {refusal:?}");
    }
    assert_eq!(
        decode_block(&[]),
        Err(BlockDecodeError::Container(ContainerError::Empty))
    );
    let without_last_byte = container.get(..container.len() - 1).unwrap();
    let Err(BlockDecodeError::Container(ContainerError::StreamsExceedContainer {
        announced_bytes,
        available_bytes,
    })) = decode_block(without_last_byte)
    else {
        panic!("a container one byte short is refused by its stream lengths");
    };
    assert_eq!(announced_bytes, u64::try_from(available_bytes).unwrap() + 1);
}

fn header_stream() -> Vec<u8> {
    vec![0; 80]
}

#[test]
fn breaking_reference_to_a_later_transaction_is_refused() {
    let structure = [
        leb128(1),
        leb128(1),
        vec![0],
        leb128(1),
        vec![IN_BLOCK_EMPTY_FINAL_SHAPE],
        leb128(0),
    ]
    .concat();
    let container = forged_container(
        PACKED_FORMAT_VERSION,
        &[&header_stream(), &structure, &[], &[], &[], &[], &[], &[]],
    );
    assert_eq!(
        decode_block(&container),
        Err(BlockDecodeError::ReferenceToLaterTransaction {
            referenced_position: 0,
            current_position: 0
        })
    );
}

/// A first transaction of version 1 that holds `counts_and_lists`, then one that spends its output 0.
fn spend_of_a_first_transaction(counts_and_lists: &[u8], amounts: &[u8]) -> Vec<u8> {
    let first = [&leb128(1), counts_and_lists, &leb128(0)].concat();
    let spender = [
        leb128(1),
        vec![0],
        leb128(1),
        vec![IN_BLOCK_EMPTY_FINAL_SHAPE],
        leb128(0),
        leb128(0),
        leb128(0),
        leb128(0),
    ]
    .concat();
    let structure = [leb128(2), first, spender].concat();
    forged_container(
        PACKED_FORMAT_VERSION,
        &[
            &header_stream(),
            &structure,
            &[],
            amounts,
            &[],
            &[],
            &[],
            &[],
        ],
    )
}

/// The txid of a transaction is the one that a reader of the block would compute. Without an input,
/// or with witnesses all empty, its bytes read as something else: there is no txid to give back.
#[test]
fn breaking_a_spend_of_a_transaction_that_does_not_read_back_is_refused() {
    // The number of inputs, then of outputs, read as the marker and the flags of BIP144.
    let without_input = [
        vec![0],
        leb128(0),
        leb128(2),
        vec![PAY_TO_ANCHOR_CODE, PAY_TO_ANCHOR_CODE],
    ]
    .concat();
    let empty_witnesses = [
        vec![1],
        leb128(1),
        vec![NULL_EMPTY_FINAL_SHAPE],
        leb128(0),
        leb128(0),
    ]
    .concat();
    for (counts_and_lists, amounts, expected_kind) in [
        (
            without_input,
            vec![0, 0],
            DecodeErrorKind::UnknownTransactionOptionalData { flags: 2 },
        ),
        (
            empty_witnesses,
            Vec::new(),
            DecodeErrorKind::SuperfluousWitnessRecord,
        ),
    ] {
        let packed_block = spend_of_a_first_transaction(&counts_and_lists, &amounts);
        let refused = decode_block(&packed_block);
        let Err(BlockDecodeError::ReferencedTransactionUndecodable {
            referenced_position,
            error,
        }) = refused
        else {
            panic!("a transaction that does not read back gave a txid: {refused:?}");
        };
        assert_eq!((referenced_position, error.kind), (0, expected_kind));
    }
}

#[test]
fn breaking_unknown_input_shape_is_refused() {
    let structure = [leb128(1), leb128(1), vec![0], leb128(1), vec![45]].concat();
    let container = forged_container(
        PACKED_FORMAT_VERSION,
        &[&header_stream(), &structure, &[], &[], &[], &[], &[], &[]],
    );
    assert_eq!(
        decode_block(&container),
        Err(BlockDecodeError::UnknownInputShape { code: 45 })
    );
}

/// The witness flag of a transaction, the kind of an output script, the shape of a witness item.
#[test]
fn breaking_the_other_unknown_codes_are_refused_with_them() {
    let one_transaction = |after_version: &[u8], amounts: &[u8]| {
        let structure = [&leb128(1), &leb128(1), after_version].concat();
        let streams: [&[u8]; 8] = [
            &header_stream(),
            &structure,
            &[],
            amounts,
            &[],
            &[],
            &[],
            &[],
        ];
        decode_block(&forged_container(PACKED_FORMAT_VERSION, &streams))
    };
    assert_eq!(
        one_transaction(&[2], &[]),
        Err(BlockDecodeError::UnknownTransactionFlag { flag: 2 })
    );
    let one_output_of_kind_10 = [0, 1, NULL_EMPTY_FINAL_SHAPE, 1, 10];
    assert_eq!(
        one_transaction(&one_output_of_kind_10, &[0]),
        Err(BlockDecodeError::UnknownOutputScriptKind { code: 10 })
    );
    let one_witness_item_of_shape_6 = [1, 1, NULL_EMPTY_FINAL_SHAPE, 0, 1, 6];
    assert_eq!(
        one_transaction(&one_witness_item_of_shape_6, &[]),
        Err(BlockDecodeError::UnknownItemShape { code: 6 })
    );
}

/// A block has one packed form: a byte that says nothing, in any stream, is refused.
#[test]
fn breaking_a_byte_left_in_a_stream_is_refused_with_the_stream() {
    let streams = [
        BlockStream::Header,
        BlockStream::Structure,
        BlockStream::Txids,
        BlockStream::Amounts,
        BlockStream::ScriptPayloads,
        BlockStream::Signatures,
        BlockStream::PublicKeys,
        BlockStream::Verbatim,
    ];
    for (position, stream) in streams.into_iter().enumerate() {
        let mut contents = vec![header_stream(), leb128(0)];
        contents.resize(streams.len(), Vec::new());
        contents[position].push(0);
        let borrowed: Vec<&[u8]> = contents.iter().map(Vec::as_slice).collect();
        assert_eq!(
            decode_block(&forged_container(PACKED_FORMAT_VERSION, &borrowed)),
            Err(BlockDecodeError::Stream(StreamReadError::UnconsumedBytes {
                stream,
                unread_bytes: 1
            }))
        );
    }
}

#[test]
fn breaking_forged_transaction_count_is_refused_before_any_loop() {
    let structure = leb128(1 << 40);
    let container = forged_container(
        PACKED_FORMAT_VERSION,
        &[&header_stream(), &structure, &[], &[], &[], &[], &[], &[]],
    );
    assert_eq!(
        decode_block(&container),
        Err(BlockDecodeError::Stream(
            StreamReadError::CountAboveStreamBytes {
                stream: BlockStream::Structure,
                count: 1 << 40,
                available_bytes: 0
            }
        ))
    );
}

/// A coinbase, then a transaction whose inputs all spend it: three structure bytes per
/// input become 41 block bytes, so a small container would rebuild a too-large block.
fn expanding_container(input_count: usize) -> Vec<u8> {
    let coinbase = [
        leb128(1),
        vec![0],
        leb128(1),
        vec![NULL_EMPTY_FINAL_SHAPE],
        leb128(1),
        vec![PAY_TO_ANCHOR_CODE],
        leb128(0),
    ]
    .concat();
    let mut spender = [
        leb128(1),
        vec![0],
        leb128(u64::try_from(input_count).unwrap()),
    ]
    .concat();
    for _ in 0..input_count {
        spender.push(IN_BLOCK_EMPTY_FINAL_SHAPE);
        spender.extend(leb128(0));
        spender.extend(leb128(0));
    }
    spender.extend([leb128(0), leb128(0)].concat());
    let structure = [leb128(2), coinbase, spender].concat();
    forged_container(
        PACKED_FORMAT_VERSION,
        &[
            &header_stream(),
            &structure,
            &[],
            &leb128(0),
            &[],
            &[],
            &[],
            &[],
        ],
    )
}

#[test]
fn breaking_block_above_the_consensus_size_is_refused() {
    let input_count = MAX_BLOCK_SIZE_BYTES / 41 + 1;
    let container = expanding_container(input_count);
    assert!(container.len() < MAX_BLOCK_SIZE_BYTES / 10);
    assert_eq!(
        decode_block(&container),
        Err(BlockDecodeError::BlockAboveSizeLimit {
            limit_bytes: MAX_BLOCK_SIZE_BYTES
        })
    );
}

#[test]
fn neutral_expansion_below_the_limit_is_accepted() {
    let container = expanding_container(1_000);
    let block_bytes = decode_block(&container).unwrap();
    let view = BlockView::decode_exact(&block_bytes).unwrap();
    assert_eq!(view.transactions.last().unwrap().inputs().len(), 1_000);
}

/// What a program shows its user names the value at fault, not only a kind of error.
#[test]
fn derived_errors_say_what_is_wrong() {
    let unknown_format = decode_block(&[9]).unwrap_err();
    assert_eq!(
        unknown_format.to_string(),
        "it starts with the byte 9, and this format with 1"
    );

    let mut block = generated_block(&mut SeededRandom::new(GATE_SEED), 0);
    block.transactions[0].outputs[0].value = SerializedAmount(-1);
    let refused_amount = encode_block(&serialized(&block)).unwrap_err();
    assert_eq!(
        refused_amount.to_string(),
        "an output of -1 satoshis, which no valid block holds"
    );
}

/// A block of one transaction with `input_script` and `witness_items`, and `output_count` empty outputs.
fn block_full_of(
    input_script: Vec<u8>,
    witness_items: Vec<Vec<u8>>,
    output_count: usize,
) -> Vec<u8> {
    let mut block = generated_block(&mut SeededRandom::new(GATE_SEED), 0);
    let empty_output = TransactionOutput {
        value: SerializedAmount(2_099_999_999_999_999),
        script_pubkey: Vec::new().into(),
    };
    block.transactions = vec![Transaction {
        version: i32::MIN,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([7; 32])),
                output_index: u32::MAX - 1,
            },
            script_sig: input_script,
            sequence: 5,
            witness: Witness::from_items(witness_items),
        }],
        outputs: vec![empty_output; output_count],
        lock_time: u32::MAX,
    }];
    serialized(&block)
}

/// What grows most once packed, each in a block as full as it can be: the largest takes twice its room, and none more.
#[test]
fn derived_a_block_made_to_grow_stays_within_the_bound() {
    const ROOM_BYTES: usize = MAX_BLOCK_SIZE_BYTES - 200;
    let grown = [
        (
            "empty witness items",
            block_full_of(Vec::new(), vec![Vec::new(); ROOM_BYTES], 1),
        ),
        (
            "empty pushes",
            block_full_of(vec![0; ROOM_BYTES], Vec::new(), 1),
        ),
        (
            "pushes of one byte",
            block_full_of([1, 0].repeat(ROOM_BYTES / 2), Vec::new(), 1),
        ),
        (
            "empty outputs",
            block_full_of(Vec::new(), Vec::new(), ROOM_BYTES / 9),
        ),
    ];
    let mut largest_bytes = 0;
    for (what, block_bytes) in grown {
        assert!(block_bytes.len() <= MAX_BLOCK_SIZE_BYTES, "{what}");
        let packed = encode_block(&block_bytes).unwrap();
        assert!(
            packed.len() <= 2 * block_bytes.len(),
            "{what}: {}",
            packed.len()
        );
        assert_eq!(decode_block(&packed).unwrap(), block_bytes, "{what}");
        largest_bytes = largest_bytes.max(packed.len());
    }
    assert!(largest_bytes <= MAX_PACKED_SIZE_BYTES);
    assert!(
        largest_bytes > MAX_PACKED_SIZE_BYTES - 1_000,
        "{largest_bytes}"
    );
}
