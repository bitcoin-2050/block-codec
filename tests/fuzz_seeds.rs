// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Writes a starting corpus for the fuzz targets, from generated blocks: a fuzzer does not find a
//! checksum, or a whole block, alone.
//!
//! `cargo test --test fuzz_seeds -- --ignored` fills `fuzz/corpus/`, which Git ignores.

#![allow(
    clippy::unwrap_used,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

mod support;

use std::fs;
use std::path::{Path, PathBuf};

use bitcoin2050_block_codec::positions::POSITIONED_FORMAT_VERSION;
use bitcoin2050_block_codec::{
    BlockCompression, BlockLayout, CompressionLevel, encode_block, store_block,
};
use support::{GATE_SEED, SeededRandom, forged_container, generated_block, serialized};

const BLOCK_COUNT: usize = 8;
/// The checksum of the txids: the fuzz target puts the right one.
const ANY_CHECKSUM: [u8; 8] = [0; 8];
/// A position one block below, at rank 3 written on two bytes; then a txid in full.
const POSITION: [u8; 3] = [1, 3, 0];
const FULL_TXID: [u8; 33] = {
    let mut reference = [0x44; 33];
    reference[0] = 0;
    reference
};

fn corpus_directory(target: &str) -> PathBuf {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz/corpus")
        .join(target);
    fs::create_dir_all(&directory).unwrap();
    directory
}

#[test]
#[ignore = "writes into the repository; run on purpose"]
fn derived_seeds_of_blocks_packed_and_stored() {
    let directory = corpus_directory("stored_block");
    let mut random = SeededRandom::new(GATE_SEED ^ 7);
    let compression = BlockCompression::Zstd(CompressionLevel::DEFAULT);
    for case in 0..BLOCK_COUNT {
        let block_bytes = serialized(&generated_block(&mut random, case));
        let packed_block = encode_block(&block_bytes).unwrap();
        let stored = store_block(&block_bytes, BlockLayout::PackedWhenSmaller, compression);
        fs::write(directory.join(format!("block-{case}")), &block_bytes).unwrap();
        fs::write(directory.join(format!("packed-{case}")), &packed_block).unwrap();
        fs::write(
            directory.join(format!("record-{case}")),
            stored.unwrap().record,
        )
        .unwrap();
    }
}

/// Without their version and their checksum: the fuzz target puts them.
#[test]
#[ignore = "writes into the repository; run on purpose"]
fn derived_seeds_of_blocks_packed_by_their_shapes() {
    const CHECKSUM_SIZE_BYTES: usize = 8;
    let directory = corpus_directory("shaped_block");
    let mut random = SeededRandom::new(GATE_SEED ^ 0x30);
    let layout = BlockLayout::PackedWhenSmaller;
    for case in 0..BLOCK_COUNT {
        let block_bytes = serialized(&generated_block(&mut random, 2 * case));
        for (name, compression) in [
            ("plain", BlockCompression::None),
            ("zstd", BlockCompression::Zstd(CompressionLevel::DEFAULT)),
        ] {
            let record = store_block(&block_bytes, layout, compression)
                .unwrap()
                .record;
            let body = record.get(1..record.len() - CHECKSUM_SIZE_BYTES).unwrap();
            fs::write(directory.join(format!("{name}-{case}")), body).unwrap();
        }
    }
}

#[test]
#[ignore = "writes into the repository; run on purpose"]
fn derived_seeds_of_positioned_blocks() {
    let directory = corpus_directory("positioned_block");
    for (name, references) in [("position", &POSITION[..]), ("full-txid", &FULL_TXID[..])] {
        let empty: &[u8] = &[];
        let stream = [&ANY_CHECKSUM, references].concat();
        let streams = [empty, empty, &stream, empty, empty, empty, empty, empty];
        let block = forged_container(POSITIONED_FORMAT_VERSION, &streams);
        fs::write(directory.join(name), block).unwrap();
    }
}
