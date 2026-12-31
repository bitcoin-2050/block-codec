// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The two sides of each line of `benches/comparison.rs` do the same work.

#[path = "../benches/support/operations.rs"]
mod operations;

use operations::{BLOCK_413567, BLOCK_965001};

#[test]
fn derived_both_sides_give_the_measured_blocks_back() {
    for block_bytes in [BLOCK_413567, BLOCK_965001] {
        let record = operations::store_with_ours(block_bytes);
        assert_eq!(operations::read_with_ours(&record), block_bytes);

        let frame = operations::store_with_zstd(block_bytes);
        assert_eq!(operations::read_with_zstd(&frame), block_bytes);
    }
}
