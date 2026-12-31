// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! How small a block gets: `cargo run --release --example pack_block -- block.raw`.

use std::error::Error;

use bitcoin2050_block_codec::{
    BlockCompression, BlockLayout, CompressionLevel, encode_block, read_stored_block, store_block,
};

fn main() -> Result<(), Box<dyn Error>> {
    let Some(path) = std::env::args().nth(1) else {
        return Err("give the file of a serialized block".into());
    };
    let block = std::fs::read(path)?;
    let packed = encode_block(&block)?;
    let compression = BlockCompression::Zstd(CompressionLevel::DEFAULT);
    let stored = store_block(&block, BlockLayout::PackedWhenSmaller, compression)?;

    println!("serialized            {:>9} bytes", block.len());
    println!("packed                {:>9} bytes", packed.len());
    println!("packed, then zstd     {:>9} bytes", stored.record.len());

    let is_same = read_stored_block(&stored.record)? == block;
    println!("the same block back:  {is_same}");
    Ok(())
}
