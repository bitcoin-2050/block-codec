// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What is written for a block of a few bytes. A longer form would read back as well: only the streams
//! say that each value took the shortest one.

use bitcoin2050_primitives::{
    BlockHash, BlockHeader, Hash256, MerkleRoot, SerializedAmount, Transaction,
    TransactionEncoding, TransactionInput, TransactionOutput, Txid, Witness,
};

use super::*;
use crate::shaped::error::ShapedStream;
use crate::shaped::streams::{StreamPlaces, UNCOMPRESSED_STREAM_COUNT};

const VERSION_ONE: u8 = 1;
const PAY_TO_ANCHOR: [u8; 4] = [0x51, 0x02, 0x4e, 0x73];
const PAY_TO_ANCHOR_CODE: u8 = 9;

/// The bytes that `block` has in `stream`, any but the last one.
fn bytes_of(block: &ShapedBlock, stream: ShapedStream) -> &[u8] {
    let places = StreamPlaces::from_sizes(&block.sizes).unwrap();
    let range = places.start_of(stream) as usize..places.end_of(stream) as usize;
    if (stream as usize) < UNCOMPRESSED_STREAM_COUNT {
        &block.uncompressed[range]
    } else {
        &block.codes[range]
    }
}

fn packed(transactions: Vec<Transaction>) -> ShapedBlock {
    let block = bitcoin2050_primitives::Block {
        header: BlockHeader {
            version: 1,
            previous_block_hash: BlockHash::from_hash(Hash256::from_bytes([0; 32])),
            merkle_root: MerkleRoot::from_hash(Hash256::from_bytes([0; 32])),
            time: 0,
            bits: 0,
            nonce: 0,
        },
        transactions,
    };
    pack_block(&block.encode(TransactionEncoding::WithWitness)).unwrap()
}

/// An input that spends the first output of a transaction of another block.
fn input_with(script_sig: Vec<u8>, stack_items: Vec<Vec<u8>>) -> TransactionInput {
    TransactionInput {
        previous_output: OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes([9; 32])),
            output_index: 0,
        },
        script_sig,
        sequence: u32::MAX,
        witness: Witness::from_items(stack_items),
    }
}

/// A transaction without a lock time that pays `output_count` anchors.
fn transaction_of(inputs: Vec<TransactionInput>, output_count: usize) -> Transaction {
    let output = TransactionOutput {
        value: SerializedAmount(5),
        script_pubkey: PAY_TO_ANCHOR.to_vec().into(),
    };
    Transaction {
        version: 1,
        inputs,
        outputs: vec![output; output_count],
        lock_time: 0,
    }
}

/// A signature whose `r` has `r_size` bytes, 32 at most, and `s` 32.
fn signature(r_size: u8) -> Vec<u8> {
    let r_value = vec![0x42; usize::from(r_size)];
    let before_r = [0x30, 4 + r_size + 32, 0x02, r_size];
    [&before_r[..], &r_value, &[0x02, 32], &[0x42; 32], &[0x01]].concat()
}

/// The push of an item of 75 bytes at most.
fn push_of(item: &[u8]) -> Vec<u8> {
    [&[u8::try_from(item.len()).unwrap()][..], item].concat()
}

/// The usual inputs, native, nested and from before witnesses, take one code for their script and one
/// for their witness.
#[test]
fn derived_each_usual_input_takes_one_code_for_its_script_and_one_for_its_witness() {
    let key = [&[0x02][..], &[0x55; 32]].concat();
    let nested_program = [&[0, 20][..], &[0x77; 20]].concat();
    let signature_and_key = |r_size| vec![signature(r_size), key.clone()];
    let script_of = |items: Vec<Vec<u8>>| items.iter().flat_map(|item| push_of(item)).collect();
    let inputs = vec![
        input_with(Vec::new(), signature_and_key(32)),
        input_with(Vec::new(), signature_and_key(31)),
        input_with(Vec::new(), vec![vec![0x11; 64]]),
        input_with(script_of(signature_and_key(32)), Vec::new()),
        input_with(script_of(signature_and_key(31)), Vec::new()),
        input_with(push_of(&nested_program), signature_and_key(32)),
    ];
    let block = packed(vec![transaction_of(inputs, 0)]);
    let input_codes = [
        InputScriptForm::Empty,
        InputScriptForm::Empty,
        InputScriptForm::Empty,
        InputScriptForm::SignatureAndKey,
        InputScriptForm::ShortSignatureAndKey,
        InputScriptForm::KeyHashProgram,
    ]
    .map(|script| {
        let previous_output = PreviousOutputForm::WrittenTxid;
        let sequence = SequenceCode::Final;
        let form = InputForm {
            previous_output,
            script,
            sequence,
        };
        form.code()
    });
    let witness_codes = [
        WitnessForm::SignatureAndKey,
        WitnessForm::ShortSignatureAndKey,
        WitnessForm::Schnorr,
        WitnessForm::Empty,
        WitnessForm::Empty,
        WitnessForm::SignatureAndKey,
    ]
    .map(|form| form as u8);
    let flags_and_count = [VERSION_ONE | HAS_WITNESS_FLAG, 6];
    let expected = [&flags_and_count[..], &input_codes, &[0], &witness_codes].concat();
    assert_eq!(bytes_of(&block, ShapedStream::SingleShapes), expected);
    assert_eq!(bytes_of(&block, ShapedStream::WideValues), []);
}

/// A shape that comes back is written once and named by its number, the most common first; one that
/// comes once is written in its place.
#[test]
fn derived_only_the_shapes_that_come_back_are_shared() {
    let with_outputs = |count| transaction_of(vec![input_with(Vec::new(), Vec::new())], count);
    let output_counts = [3, 1, 2, 2, 1, 2];
    let block = packed(output_counts.map(with_outputs).to_vec());
    assert_eq!(
        bytes_of(&block, ShapedStream::ShapeNumbers),
        [SINGLE_SHAPE, 2, 1, 1, 2, 1]
    );
    let shape_with = |output_count: u8| {
        let codes = vec![PAY_TO_ANCHOR_CODE; usize::from(output_count)];
        [&[VERSION_ONE, 1, 0, output_count][..], &codes].concat()
    };
    let shared = [&[6][..], &shape_with(2), &[5], &shape_with(1)].concat();
    assert_eq!(bytes_of(&block, ShapedStream::SharedShapes), shared);
    assert_eq!(bytes_of(&block, ShapedStream::SingleShapes), shape_with(3));
}
