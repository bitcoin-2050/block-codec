// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Stored blocks made of every shape a transaction can have: each reads back byte for byte, and the
//! records of the first version still do.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

mod support;

use bitcoin2050_block_codec::{
    BlockCompression, BlockLayout, CompressionLevel, StoredLayout, encode_block, read_stored_block,
    store_block,
};
use bitcoin2050_primitives::{OutPoint, TransactionInput, TransactionOutput, Txid, Witness};
use support::transactions::{
    block_of, payment, push_of, signature_of_sizes, spend_of, transaction, txid_of, usual_signature,
};
use support::{
    GATE_SEED, SeededRandom, block_413567, block_965001, compressed_key, der_signature,
    generated_block, leb128, records_with_their_blocks, serialized, test_file,
};
use twox_hash::XxHash64;

const COMPRESSIONS: [BlockCompression; 2] = [
    BlockCompression::None,
    BlockCompression::Zstd(CompressionLevel::DEFAULT),
];

/// Stores `block_bytes` packed, in each compression, and reads it back.
fn assert_packed_and_read_back(block_bytes: &[u8], what: &str) {
    for compression in COMPRESSIONS {
        let stored = store_block(block_bytes, BlockLayout::PackedWhenSmaller, compression).unwrap();
        assert_eq!(stored.layout, StoredLayout::Packed, "{what}");
        let read_back = read_stored_block(&stored.record).unwrap();
        assert!(read_back == block_bytes, "{what}, {compression:?}");
    }
}

#[test]
fn passing_real_blocks_are_packed_and_read_back() {
    assert_packed_and_read_back(&block_413567(), "block 413,567");
    assert_packed_and_read_back(&block_965001(), "block 965,001");
}

/// Every form that generated transactions have, in blocks of up to 40 of them.
#[test]
fn inverse_generated_blocks_read_back_byte_for_byte() {
    let mut random = SeededRandom::new(GATE_SEED ^ 0x14);
    for case in 0..200 {
        let transaction_count = random.below(40);
        let block_bytes = serialized(&generated_block(&mut random, transaction_count));
        for compression in COMPRESSIONS {
            let layout = BlockLayout::PackedWhenSmaller;
            let stored = store_block(&block_bytes, layout, compression).unwrap();
            let read_back = read_stored_block(&stored.record);
            assert_eq!(read_back.as_ref(), Ok(&block_bytes), "case {case}");
        }
    }
}

/// Whether a hash comes again is a flag, and flags are read 32 at a time. When the last ones fill their
/// words, an output without a hash reads no word after them.
#[test]
fn inverse_blocks_of_every_count_of_flags_read_back() {
    const PAY_TO_ANCHOR: [u8; 4] = [0x51, 0x02, 0x4e, 0x73];
    let mut random = SeededRandom::new(GATE_SEED);
    for flag_count in 0..=70 {
        let mut outputs: Vec<TransactionOutput> = (0..flag_count)
            .map(|_| payment([&[0x51, 0x20][..], &random.array32()].concat()))
            .collect();
        outputs.push(payment(PAY_TO_ANCHOR.to_vec()));
        let input = spend_of(txid_of(&mut random), Vec::new(), Vec::new());
        // Last in its block: nothing after it needs a flag.
        let mut block = block_of(Vec::new());
        block.transactions.push(transaction(vec![input], outputs));
        assert_packed_and_read_back(&serialized(&block), &format!("{flag_count} more flags"));
    }
}

/// The smallest blocks of a chain: one transaction that spends nothing, to a script of one byte.
#[test]
fn inverse_a_block_without_any_flag_reads_back() {
    let coinbase_input = TransactionInput {
        previous_output: OutPoint::NULL,
        script_sig: vec![1, 1],
        sequence: u32::MAX,
        witness: Witness::default(),
    };
    let mut block = block_of(Vec::new());
    block.transactions = vec![transaction(vec![coinbase_input], vec![payment(vec![0x51])])];
    assert_packed_and_read_back(&serialized(&block), "no flag");
}

/// Signatures whose numbers take 24 to 32 bytes, with each usual sighash, in a witness, in a P2PKH
/// script, and among other items.
#[test]
fn inverse_signatures_of_every_size_read_back() {
    let mut random = SeededRandom::new(GATE_SEED ^ 0x16);
    let mut transactions = Vec::new();
    for r_size in 24..=32 {
        for s_size in 24..=32 {
            for sighash in [0x01, 0x02, 0x83] {
                let signature = signature_of_sizes(&mut random, r_size, s_size, sighash);
                let key = compressed_key(&mut random);
                let script = [push_of(&signature), push_of(&key)].concat();
                let multisig = vec![Vec::new(), signature.clone(), signature.clone(), vec![0x52]];
                let inputs = vec![
                    spend_of(txid_of(&mut random), Vec::new(), vec![signature, key]),
                    spend_of(txid_of(&mut random), script, Vec::new()),
                    spend_of(txid_of(&mut random), Vec::new(), multisig),
                ];
                transactions.push(transaction(inputs, Vec::new()));
            }
        }
    }
    assert_packed_and_read_back(&serialized(&block_of(transactions)), "signatures");
}

/// What looks like a signature and is not written the one way DER allows.
#[test]
fn neutral_signatures_that_der_would_write_otherwise_are_kept_as_they_are() {
    let mut random = SeededRandom::new(GATE_SEED ^ 0x17);
    let mut transactions = Vec::new();
    for (r_size, s_size) in [(33, 33), (32, 1), (1, 1), (35, 33), (36, 32), (60, 20)] {
        for first_byte in [0x00, 0x7f, 0x80, 0xff] {
            let mut signature = der_signature(&mut random, r_size, s_size, 0x01);
            signature[4] = first_byte;
            let key = compressed_key(&mut random);
            let script = [push_of(&signature), push_of(&key)].concat();
            let inputs = vec![
                spend_of(txid_of(&mut random), Vec::new(), vec![signature, key]),
                spend_of(txid_of(&mut random), script, Vec::new()),
            ];
            transactions.push(transaction(inputs, Vec::new()));
        }
    }
    assert_packed_and_read_back(&serialized(&block_of(transactions)), "odd signatures");
}

/// The programs of P2WPKH and P2WSH where they are not the whole script: in a witness, among other
/// pushes, and with a byte more or less.
#[test]
fn inverse_programs_among_other_items_read_back() {
    let mut random = SeededRandom::new(GATE_SEED ^ 0x1e);
    let mut transactions = Vec::new();
    for (size_code, hash_size) in [(20, 20), (32, 32), (20, 19), (20, 21), (32, 31), (32, 33)] {
        let program = [&[0, size_code][..], &random.bytes(hash_size)].concat();
        let alone = push_of(&program);
        let after_another = [push_of(&[0x51]), push_of(&program)].concat();
        let inputs = [alone, after_another]
            .into_iter()
            .map(|script| spend_of(txid_of(&mut random), script, vec![program.clone(); 2]))
            .collect();
        transactions.push(transaction(inputs, Vec::new()));
    }
    assert_packed_and_read_back(&serialized(&block_of(transactions)), "programs");
}

/// Scripts of pushes around each size where the size of the script, or of a push, takes more bytes.
#[test]
fn inverse_scripts_of_pushes_around_each_limit_read_back() {
    let mut random = SeededRandom::new(GATE_SEED ^ 0x18);
    let mut transactions = Vec::new();
    for size in [
        0, 1, 74, 75, 76, 250, 251, 252, 253, 255, 256, 520, 65_530, 65_535,
    ] {
        let script = [push_of(&random.bytes(size)), push_of(&[])].concat();
        let witness = vec![random.bytes(size), Vec::new()];
        let input = spend_of(txid_of(&mut random), script, witness);
        let output = payment(random.bytes(size));
        transactions.push(transaction(vec![input], vec![output]));
    }
    let largest = random.bytes(70_000);
    let input = spend_of(txid_of(&mut random), largest.clone(), vec![largest]);
    transactions.push(transaction(vec![input], Vec::new()));
    assert_packed_and_read_back(&serialized(&block_of(transactions)), "pushes");
}

/// Values that do not fit one byte, and counts that do not either.
#[test]
fn inverse_wide_values_and_long_lists_read_back() {
    let mut random = SeededRandom::new(GATE_SEED ^ 0x19);
    let mut transactions = Vec::new();
    for output_index in [0, 254, 255, 256, u32::MAX - 1] {
        let mut input = spend_of(txid_of(&mut random), Vec::new(), Vec::new());
        input.previous_output.output_index = output_index;
        input.sequence = output_index;
        let mut spender = transaction(vec![input], vec![payment(vec![0x51])]);
        spender.version = output_index.cast_signed();
        spender.lock_time = output_index;
        transactions.push(spender);
    }
    for count in [127, 128, 252, 253, 300] {
        let inputs = (0..count)
            .map(|_| spend_of(txid_of(&mut random), Vec::new(), vec![vec![7]; 2]))
            .collect();
        let outputs = (0..count).map(|_| payment(vec![0x51; 3])).collect();
        transactions.push(transaction(inputs, outputs));
    }
    assert_packed_and_read_back(&serialized(&block_of(transactions)), "wide values");
}

/// The same txids, hashes and keys again and again, and one key with both parities.
#[test]
fn inverse_values_that_come_again_read_back() {
    let mut random = SeededRandom::new(GATE_SEED ^ 0x1a);
    let txids: Vec<Txid> = (0..3).map(|_| txid_of(&mut random)).collect();
    let x_coordinate = random.array32();
    let (short_hash, long_hash) = (random.bytes(20), random.bytes(32));
    let coordinates = random.bytes(64);
    let scripts = [
        [&[0x76, 0xa9, 0x14][..], &short_hash, &[0x88, 0xac]].concat(),
        [&[0x00, 0x14][..], &short_hash].concat(),
        [&[0x51, 0x20][..], &long_hash].concat(),
        [&[0x21, 0x03][..], &long_hash, &[0xac]].concat(),
        [&[0x41, 0x04][..], &coordinates, &[0xac]].concat(),
        vec![0x51, 0x02, 0x4e, 0x73],
    ];
    let mut transactions = Vec::new();
    for round in 0..30 {
        let parity = if round % 3 == 0 { 0x02 } else { 0x03 };
        let key = [&[parity][..], &x_coordinate].concat();
        let stack_items = vec![usual_signature(&mut random), key];
        let program = [&[0x00, 0x20][..], &long_hash].concat();
        let inputs = vec![
            spend_of(txids[round % 3], Vec::new(), stack_items),
            spend_of(txids[0], push_of(&program), vec![random.bytes(65)]),
        ];
        let outputs = scripts.iter().cloned().map(payment).collect();
        transactions.push(transaction(inputs, outputs));
    }
    assert_packed_and_read_back(&serialized(&block_of(transactions)), "repeats");
}

/// Chains of spends side by side, of different lengths, with and without witnesses: the txids that
/// are hashed again, by level, are those of the block.
#[test]
fn inverse_chains_of_spends_in_the_block_read_back() {
    let mut random = SeededRandom::new(GATE_SEED ^ 0x1b);
    let mut block = block_of(Vec::new());
    let mut ends = [block.transactions[0].txid(); 5];
    for round in 0..120 {
        let chain = random.below(ends.len());
        let mut inputs = vec![spend_of(ends[chain], Vec::new(), Vec::new())];
        if round % 7 == 0 {
            // Two chains meet.
            inputs.push(spend_of(ends[(chain + 1) % 5], vec![0x51], Vec::new()));
        }
        if round % 2 == 0 {
            inputs[0].witness = Witness::from_items(vec![
                usual_signature(&mut random),
                compressed_key(&mut random),
            ]);
        }
        let output = payment([&[0x00, 0x14][..], &random.bytes(20)].concat());
        let spender = transaction(inputs, vec![output; 1 + round % 3]);
        ends[chain] = spender.txid();
        block.transactions.push(spender);
    }
    assert_packed_and_read_back(&serialized(&block), "chains");
}

/// More shapes shared than a byte can number: those left are written in full.
#[test]
fn neutral_more_shapes_than_numbers_read_back() {
    let mut random = SeededRandom::new(GATE_SEED ^ 0x1c);
    let mut transactions = Vec::new();
    for shape in 0..300_usize {
        for _ in 0..2 {
            let outputs = (0..9)
                .map(|bit| match shape >> bit & 1 {
                    0 => payment([&[0x00, 0x14][..], &random.bytes(20)].concat()),
                    _ => payment([&[0x51, 0x20][..], &random.bytes(32)].concat()),
                })
                .collect();
            let input = spend_of(txid_of(&mut random), Vec::new(), Vec::new());
            transactions.push(transaction(vec![input], outputs));
        }
    }
    assert_packed_and_read_back(&serialized(&block_of(transactions)), "300 shapes");
}

#[test]
fn derived_a_block_has_one_stored_form() {
    let block_bytes = block_413567();
    for compression in COMPRESSIONS {
        let store = || store_block(&block_bytes, BlockLayout::PackedWhenSmaller, compression);
        assert_eq!(store(), store());
    }
}

/// The gains written in the README, 1.11× for a recent block and 1.05× without witnesses: a stored form that grows makes them
/// false.
#[test]
fn derived_the_stored_forms_are_smaller_than_zstd_alone_by_what_the_readme_says() {
    let compression = BlockCompression::Zstd(CompressionLevel::DEFAULT);
    for (block_bytes, hundredths) in [(block_965001(), 111), (block_413567(), 105)] {
        let stored = store_block(&block_bytes, BlockLayout::PackedWhenSmaller, compression);
        let stored_size = stored.unwrap().record.len();
        let zstd_size = zstd::bulk::compress(&block_bytes, 3).unwrap().len();
        let gain = (zstd_size * 100 + stored_size / 2) / stored_size;
        assert_eq!(
            gain, hundredths,
            "{stored_size} bytes, {zstd_size} with zstd alone"
        );
    }
}

/// Blocks stored by the first version, on somebody's disk, read back for ever.
#[test]
fn neutral_the_records_of_the_first_version_read_back() {
    let records = records_with_their_blocks(&test_file("first-records.bin"));
    assert_eq!(records.len(), 28);
    let mut packed_count = 0;
    for (block, record) in &records {
        assert_eq!(read_stored_block(record).as_ref(), Ok(block));
        packed_count += usize::from(record[0] == 1 && record[1] == 1);
    }
    assert!(packed_count > 10, "{packed_count} packed");
}

/// The same for whole blocks of mainnet: their packed form is the one that `encode_block` still gives,
/// digest for digest, in the envelope of that version.
#[test]
fn neutral_real_blocks_in_the_envelope_of_the_first_version_read_back() {
    for block in [block_413567(), block_965001()] {
        let packed = encode_block(&block).unwrap();
        let frame = zstd::bulk::compress(&packed, 3).unwrap();
        for (compression_code, payload) in [(0, &packed), (1, &frame)] {
            let size_of = |bytes: &[u8]| leb128(u64::try_from(bytes.len()).unwrap());
            let envelope = [
                vec![1, 1, compression_code],
                size_of(&packed),
                size_of(payload),
            ];
            let envelope = envelope.concat();
            let checksum = XxHash64::oneshot(0, &[&envelope[..], &packed].concat());
            let record = [&envelope[..], payload, &checksum.to_le_bytes()].concat();
            assert!(read_stored_block(&record).unwrap() == block);
        }
    }
}
