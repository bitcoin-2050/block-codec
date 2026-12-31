// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A block made ready for the disk and read back, by this crate and by the zstd library alone:
//! the bytes it takes, then the time. `cargo bench`, under a minute, on one thread.

#![expect(
    clippy::unwrap_used,
    reason = "a benchmark whose fixed blocks do not read must stop, not measure nothing"
)]

#[path = "support/alternated.rs"]
mod alternated;
#[path = "support/operations.rs"]
mod operations;

use std::hint::black_box;

use alternated::{compare, print_table_header};
use operations::{BLOCK_413567, BLOCK_965001};

const BLOCKS: [(&str, &[u8]); 2] = [
    ("a block of 1.5 MB", BLOCK_965001),
    ("a block of 1 MB without witnesses", BLOCK_413567),
];

fn main() {
    print_sizes();
    print_table_header();
    for (name, block_bytes) in BLOCKS {
        compare_times(name, block_bytes);
    }
}

fn print_sizes() {
    println!("| Block | Serialized | This crate | zstd alone |");
    println!("| --- | ---: | ---: | ---: |");
    for (name, block_bytes) in BLOCKS {
        let our_size = operations::store_with_ours(block_bytes).len();
        let their_size = operations::store_with_zstd(block_bytes).len();
        println!(
            "| Bytes of {name} | {} | {our_size} | {their_size} |",
            block_bytes.len()
        );
    }
    println!();
}

fn compare_times(name: &str, block_bytes: &[u8]) {
    compare(
        &format!("Store {name}"),
        || operations::store_with_ours(black_box(block_bytes)),
        "zstd",
        || operations::store_with_zstd(black_box(block_bytes)),
    );
    let record = operations::store_with_ours(block_bytes);
    let frame = operations::store_with_zstd(block_bytes);
    compare(
        &format!("Read {name}"),
        || operations::read_with_ours(black_box(&record)),
        "zstd",
        || operations::read_with_zstd(black_box(&frame)),
    );
}
