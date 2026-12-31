// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Arbitrary bytes as the record of a block packed by its shapes, under the right version and the right
//! checksum, without which nothing behind them would ever be reached:
//!
//! - reading it never panics, and never gives a block larger than consensus allows;
//! - what it gives, when it is a block, is packed again and given back byte for byte.

#![no_main]
#![expect(
    clippy::panic,
    reason = "a broken promise must stop the fuzzer, which keeps the input"
)]

use bitcoin2050_block_codec::{
    BlockCompression, BlockLayout, CompressionLevel, MAX_BLOCK_SIZE_BYTES, read_stored_block,
    store_block,
};
use bitcoin2050_primitives::BlockView;
use libfuzzer_sys::fuzz_target;
use twox_hash::XxHash3_64;

/// First byte of the record of a block packed by its shapes.
const SHAPED_RECORD_VERSION: u8 = 2;

fuzz_target!(|bytes: &[u8]| {
    let mut record = [&[SHAPED_RECORD_VERSION], bytes].concat();
    let checksum = XxHash3_64::oneshot(&record);
    record.extend_from_slice(&checksum.to_le_bytes());
    let Ok(block_bytes) = read_stored_block(&record) else {
        return;
    };
    assert!(
        block_bytes.len() <= MAX_BLOCK_SIZE_BYTES,
        "a stored block gives one too large"
    );
    if BlockView::decode_exact(&block_bytes).is_ok() {
        check_block_round_trips(&block_bytes);
    }
});

fn check_block_round_trips(block_bytes: &[u8]) {
    for compression in [
        BlockCompression::None,
        BlockCompression::Zstd(CompressionLevel::DEFAULT),
    ] {
        let Ok(stored) = store_block(block_bytes, BlockLayout::PackedWhenSmaller, compression)
        else {
            panic!("a block just rebuilt is not stored");
        };
        let read_back = read_stored_block(&stored.record);
        assert_eq!(read_back.as_deref(), Ok(block_bytes), "{compression:?}");
    }
}
