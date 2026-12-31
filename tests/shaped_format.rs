// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The form of a block packed by its shapes never changes either: `tests/data/shaped-forms.txt` says what was written when it
//! came out, and `shaped-records.bin` and `block965001.record` are records of then. A block stored and read by the same program
//! says nothing of that: a code that changes on both sides at once reads back, and what is on the disks does not.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

mod support;

use std::fmt::Write;

use bitcoin2050_block_codec::{BlockCompression, BlockLayout, read_stored_block, store_block};
use bitcoin2050_primitives::{Sha256, TransactionInput};
use support::transactions::{
    block_of, payment, push_of, signature_of_sizes, spend_of, transaction, txid_of, usual_signature,
};
use support::{
    GATE_SEED, SeededRandom, block_413567, block_965001, compressed_key, generated_block,
    serialized, test_file,
};

/// The first byte of the record of a block packed by its shapes, and the second when it is compressed.
const BY_SHAPES: u8 = 2;
const WITH_ZSTD: u8 = 1;
/// Below, a block may be packed in the first form.
const SMALLEST_BLOCK_SIZE_BYTES: usize = 4_096;
const GENERATED_BLOCK_COUNT: usize = 24;

fn hex(bytes: &[u8]) -> String {
    let mut text = String::new();
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

/// A block whose inputs hold each kind of item, in a witness and in a script, and spend an earlier block, the block before in the
/// same block, or nothing.
fn block_of_every_item() -> Vec<u8> {
    let mut random = SeededRandom::new(GATE_SEED ^ 0x7e);
    let items = vec![
        random.bytes(90),
        usual_signature(&mut random),
        signature_of_sizes(&mut random, 31, 32, 1),
        signature_of_sizes(&mut random, 32, 32, 0x83),
        signature_of_sizes(&mut random, 24, 30, 0x81),
        compressed_key(&mut random),
        random.bytes(64),
        [&random.bytes(64)[..], &[0x83]].concat(),
        Vec::new(),
        [&[0x00, 0x14][..], &random.bytes(20)].concat(),
        [&[0x00, 0x20][..], &random.bytes(32)].concat(),
    ];
    let witnesses = vec![
        items.clone(),
        vec![usual_signature(&mut random), compressed_key(&mut random)],
        vec![
            signature_of_sizes(&mut random, 31, 32, 1),
            compressed_key(&mut random),
        ],
        vec![random.bytes(64)],
        Vec::new(),
    ];
    let pushes: Vec<u8> = items.iter().flat_map(|item| push_of(item)).collect();
    let key_and_signature =
        |signature: Vec<u8>, key: Vec<u8>| [push_of(&signature), push_of(&key)].concat();
    let scripts = vec![
        Vec::new(),
        key_and_signature(usual_signature(&mut random), compressed_key(&mut random)),
        key_and_signature(
            signature_of_sizes(&mut random, 31, 32, 1),
            compressed_key(&mut random),
        ),
        push_of(&[&[0x00, 0x14][..], &random.bytes(20)].concat()),
        pushes,
        vec![0x51, 0x52, 0xae],
    ];
    let sequences = [u32::MAX, u32::MAX - 1, u32::MAX - 2, 0, 144];
    let mut transactions = Vec::new();
    for witness in witnesses {
        for script in &scripts {
            let inputs = sequences.map(|sequence| TransactionInput {
                sequence,
                ..spend_of(txid_of(&mut random), script.clone(), witness.clone())
            });
            let mut mixed = transaction(inputs.to_vec(), vec![payment(vec![0x51])]);
            mixed.lock_time = u32::from(transactions.len() % 2 == 0) * 965_001;
            mixed.version = i32::try_from(transactions.len() % 5).unwrap() - 1;
            transactions.push(mixed);
        }
    }
    for index in 1..transactions.len() {
        let before = transactions[index - 1].txid();
        transactions[index].inputs[0].previous_output.txid = before;
    }
    serialized(&block_of(transactions))
}

/// Each block of `shaped-forms.txt`, with its name there.
fn blocks_of_the_file() -> Vec<(String, Vec<u8>)> {
    let mut blocks = vec![
        ("block413567.raw".to_owned(), block_413567()),
        ("block965001.raw".to_owned(), block_965001()),
        ("every-item".to_owned(), block_of_every_item()),
    ];
    let mut random = SeededRandom::new(GATE_SEED ^ 0x2f);
    while blocks.len() < 3 + GENERATED_BLOCK_COUNT {
        let transaction_count = 10 + random.below(30);
        let block_bytes = serialized(&generated_block(&mut random, transaction_count));
        if block_bytes.len() >= SMALLEST_BLOCK_SIZE_BYTES {
            blocks.push((format!("generated-{}", blocks.len() - 3), block_bytes));
        }
    }
    blocks
}

/// What a line of the file says of a block: its name, its size, then the size of its record without compression and the SHA-256 of
/// that record.
fn line_of(name: &str, block_bytes: &[u8]) -> String {
    let stored = store_block(
        block_bytes,
        BlockLayout::PackedWhenSmaller,
        BlockCompression::None,
    );
    let record = stored.unwrap().record;
    assert_eq!(record[0], BY_SHAPES, "{name}");
    assert!(read_stored_block(&record).unwrap() == block_bytes, "{name}");
    let digest = hex(&Sha256::digest(&record));
    format!("{name} {} {} {digest}", block_bytes.len(), record.len())
}

/// Written to the last byte as when the form came out, and read back: what is on the disks is read as well.
#[test]
fn neutral_blocks_are_packed_by_their_shapes_as_when_the_form_came_out() {
    let text = String::from_utf8(test_file("shaped-forms.txt")).unwrap();
    let kept: Vec<&str> = text.lines().filter(|line| !line.starts_with('#')).collect();
    let blocks = blocks_of_the_file();
    assert_eq!(kept.len(), blocks.len());
    for ((name, block_bytes), line) in blocks.iter().zip(kept) {
        assert_eq!(line_of(name, block_bytes), line);
    }
}

/// A compressor writes other bytes from one version to the next. These records were compressed when the form came out.
#[test]
fn inverse_the_records_compressed_when_the_form_came_out_read_back() {
    let recent_block = test_file("block965001.record");
    assert_eq!(recent_block[..2], [BY_SHAPES, WITH_ZSTD]);
    assert!(read_stored_block(&recent_block).unwrap() == block_965001());

    let file = test_file("shaped-records.bin");
    let kept = support::records_with_their_blocks(&file);
    assert_eq!(kept.len(), 1 + GENERATED_BLOCK_COUNT / 2);
    for (block_bytes, record) in &kept {
        assert_eq!(record[..2], [BY_SHAPES, WITH_ZSTD]);
        assert_eq!(read_stored_block(record).as_ref(), Ok(block_bytes));
    }
}
