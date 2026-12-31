// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What `benches/comparison.rs` times: a block made ready for the disk, then read back, by this
//! crate and by the zstd library alone, at the same level and with a checksum on both sides.
//! `tests/measured_operations.rs` checks that both give the block back.

use bitcoin2050_block_codec::{
    BlockCompression, BlockLayout, CompressionLevel, MAX_BLOCK_SIZE_BYTES, read_stored_block,
    store_block,
};

/// Mainnet block 965,001: 1.5 MB, most of its transactions with witnesses.
pub(crate) const BLOCK_965001: &[u8] = include_bytes!("../../tests/data/block965001.raw");
/// Mainnet block 413,567: 1 MB, from before witnesses.
pub(crate) const BLOCK_413567: &[u8] = include_bytes!("../../tests/data/block413567.raw");

/// Packed, then compressed; the packed block is decoded once, to check it.
pub(crate) fn store_with_ours(block_bytes: &[u8]) -> Vec<u8> {
    let compression = BlockCompression::Zstd(CompressionLevel::DEFAULT);
    store_block(block_bytes, BlockLayout::PackedWhenSmaller, compression)
        .unwrap()
        .record
}

pub(crate) fn read_with_ours(record: &[u8]) -> Vec<u8> {
    read_stored_block(record).unwrap()
}

/// The serialized block, compressed.
pub(crate) fn store_with_zstd(block_bytes: &[u8]) -> Vec<u8> {
    let level = CompressionLevel::DEFAULT.value();
    let mut compressor = zstd::bulk::Compressor::new(level).unwrap();
    compressor.include_checksum(true).unwrap();
    compressor.compress(block_bytes).unwrap()
}

pub(crate) fn read_with_zstd(frame: &[u8]) -> Vec<u8> {
    zstd::bulk::decompress(frame, MAX_BLOCK_SIZE_BYTES).unwrap()
}
