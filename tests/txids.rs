// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The txids a block is packed with, on two real blocks: too large for the published package, so
//! the module is read from here.

#[path = "../src/sizes.rs"]
mod sizes;
#[path = "../src/txid.rs"]
mod txid;

use bitcoin2050_primitives::BlockView;

const BLOCK_965001: &[u8] = include_bytes!("data/block965001.raw");
const BLOCK_413567: &[u8] = include_bytes!("data/block413567.raw");

#[test]
fn derived_the_txids_of_real_blocks_are_those_of_the_block() {
    let mut with_witness_count = 0;
    for block_bytes in [BLOCK_965001, BLOCK_413567] {
        let block = BlockView::decode_exact(block_bytes).unwrap();
        for transaction in &block.transactions {
            let witness_size_bytes = txid::witness_size_bytes(transaction);
            with_witness_count += usize::from(witness_size_bytes.is_some());
            assert_eq!(
                txid::txid_of(transaction.encoding(), witness_size_bytes),
                Some(transaction.identifiers().txid)
            );
        }
    }
    assert!(with_witness_count > 1_000, "{with_witness_count}");
}
