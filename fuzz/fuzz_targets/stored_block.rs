// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Arbitrary bytes, as a packed block, as a stored one and as a block:
//!
//! - reading them never panics, and never gives a block larger than consensus allows;
//! - when they are a block, it is packed and given back byte for byte, in every stored form,
//!   unless an output has an amount no valid block holds.

#![no_main]
#![expect(
    clippy::panic,
    reason = "a broken promise must stop the fuzzer, which keeps the input"
)]

use bitcoin2050_block_codec::{
    BlockCompression, BlockEncodeError, BlockLayout, CompressionLevel, MAX_BLOCK_SIZE_BYTES,
    decode_block, encode_block, read_stored_block, store_block,
};
use bitcoin2050_primitives::BlockView;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    check_hostile_bytes(bytes);
    if BlockView::decode_exact(bytes).is_ok() {
        check_block_round_trips(bytes);
    }
});

fn check_hostile_bytes(bytes: &[u8]) {
    if let Ok(block_bytes) = decode_block(bytes) {
        assert!(
            block_bytes.len() <= MAX_BLOCK_SIZE_BYTES,
            "a packed block gives one too large"
        );
    }
    if let Ok(block_bytes) = read_stored_block(bytes) {
        assert!(
            block_bytes.len() <= MAX_BLOCK_SIZE_BYTES,
            "a stored block gives one too large"
        );
    }
}

fn check_block_round_trips(block_bytes: &[u8]) {
    match encode_block(block_bytes) {
        Ok(packed_block) => {
            let decoded = decode_block(&packed_block);
            assert_eq!(decoded.as_deref(), Ok(block_bytes), "packed round trip");
        }
        Err(BlockEncodeError::AmountOutOfRange { .. }) => {}
        Err(other) => panic!("a block that decodes is not packed: {other}"),
    }
    for layout in [BlockLayout::Serialized, BlockLayout::PackedWhenSmaller] {
        for compression in [
            BlockCompression::None,
            BlockCompression::Zstd(CompressionLevel::DEFAULT),
        ] {
            let Ok(stored) = store_block(block_bytes, layout, compression) else {
                panic!("a block no larger than the input of the fuzzer is not stored");
            };
            let read_back = read_stored_block(&stored.record);
            assert_eq!(
                read_back.as_deref(),
                Ok(block_bytes),
                "{layout:?} {compression:?}"
            );
        }
    }
}
