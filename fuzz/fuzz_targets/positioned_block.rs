// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Arbitrary bytes as a positioned block:
//!
//! - restoring them never panics, and never gives more txids than a block has inputs;
//! - a wrong checksum of the txids is the only thing wrong with a block refused for it: with the
//!   right one, it is restored;
//! - what is restored is a packed block whose txids can be listed, all whole.

#![no_main]
#![expect(
    clippy::panic,
    reason = "a broken promise must stop the fuzzer, which keeps the input"
)]

use bitcoin2050_block_codec::positions::{
    MAX_EXTERNAL_TXIDS, POSITIONED_FORMAT_VERSION, PositionError, TxidTable, external_txids_of,
    restore_external_txids,
};
use bitcoin2050_compact_encoding::{open_container, write_container};
use libfuzzer_sys::fuzz_target;

const STREAM_COUNT: usize = 8;
/// The place of the txids among the streams.
const TXID_STREAM_POSITION: usize = 2;
const CHECKSUM_SIZE_BYTES: usize = 8;

/// The height of the block: gaps up to it are valid.
const BLOCK_HEIGHT: u32 = 1_000;
/// Transactions of every earlier block: ranks take two bytes.
const TRANSACTIONS_PER_BLOCK: u32 = 300;

/// A table that knows every earlier block, each txid made from its position, so that any
/// reference the decoder accepts has a txid.
struct DerivedTable;

impl TxidTable for DerivedTable {
    fn transaction_count(&self, height: u32) -> Option<u32> {
        (height < BLOCK_HEIGHT).then_some(TRANSACTIONS_PER_BLOCK)
    }

    fn txid(&self, height: u32, rank: u32) -> Option<[u8; 32]> {
        let mut txid = [0_u8; 32];
        let (height_part, rest) = txid.split_at_mut(4);
        height_part.copy_from_slice(&height.to_le_bytes());
        let (rank_part, _) = rest.split_at_mut(4);
        rank_part.copy_from_slice(&rank.to_le_bytes());
        Some(txid)
    }
}

/// `positioned_block` with `checksum` before its references.
fn with_checksum(positioned_block: &[u8], checksum: u64) -> Vec<u8> {
    let Ok(mut streams) =
        open_container::<STREAM_COUNT>(positioned_block, POSITIONED_FORMAT_VERSION)
    else {
        panic!("a block refused for its checksum opens");
    };
    let references = streams[TXID_STREAM_POSITION]
        .get(CHECKSUM_SIZE_BYTES..)
        .unwrap_or_default();
    let txid_stream = [&checksum.to_le_bytes(), references].concat();
    streams[TXID_STREAM_POSITION] = &txid_stream;
    write_container(POSITIONED_FORMAT_VERSION, &streams)
}

fuzz_target!(|bytes: &[u8]| {
    let restored = match restore_external_txids(bytes, BLOCK_HEIGHT, &DerivedTable) {
        Ok(restored) => restored,
        Err(PositionError::TxidsChecksumMismatch { computed, .. }) => {
            let corrected = with_checksum(bytes, computed);
            let Ok(restored) = restore_external_txids(&corrected, BLOCK_HEIGHT, &DerivedTable)
            else {
                panic!("only the checksum was wrong");
            };
            restored
        }
        Err(_) => return,
    };
    let Ok(txids) = external_txids_of(&restored) else {
        panic!("a restored block always opens as a packed one");
    };
    assert!(
        txids.len() <= MAX_EXTERNAL_TXIDS,
        "more txids than a block has inputs"
    );
});
