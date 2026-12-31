// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The positioned form: the txids of earlier blocks become positions in a table, the block comes
//! back exactly, every hostile reference is refused with its exact error, and the saving is
//! exactly what the positions spare.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

mod support;

use std::collections::HashMap;

use bitcoin2050_block_codec::error::{ContainerError, Leb128Error};
use bitcoin2050_block_codec::positions::{
    ExternalPosition, ExternalReference, MAX_EXTERNAL_TXIDS, POSITIONED_FORMAT_VERSION,
    PositionError, TxidTable, external_txids_of, position_external_txids, rank_width_bytes,
    reference_size_bytes, restore_external_txids,
};
use bitcoin2050_block_codec::{PACKED_FORMAT_VERSION, decode_block, encode_block};
use support::{block_413567, forged_container, leb128};
use twox_hash::XxHash64;

const BLOCK_HEIGHT: u32 = 413_567;
/// Transactions of the creating blocks: one width on even heights, another on odd ones.
const SMALL_BLOCK_TRANSACTIONS: u32 = 200;
const LARGE_BLOCK_TRANSACTIONS: u32 = 5_000;
const GAP_SPREAD: usize = 700;

/// A txid table held in maps, as a test gives it.
#[derive(Default)]
struct MapTable {
    counts: HashMap<u32, u32>,
    txids: HashMap<(u32, u32), [u8; 32]>,
}

impl TxidTable for MapTable {
    fn transaction_count(&self, height: u32) -> Option<u32> {
        self.counts.get(&height).copied()
    }

    fn txid(&self, height: u32, rank: u32) -> Option<[u8; 32]> {
        self.txids.get(&(height, rank)).copied()
    }
}

fn count_at(height: u32) -> u32 {
    if height.is_multiple_of(2) {
        SMALL_BLOCK_TRANSACTIONS
    } else {
        LARGE_BLOCK_TRANSACTIONS
    }
}

/// Positions for `txids` spread over earlier blocks, each txid at one position, and the
/// table that resolves them.
fn positions_for(txids: &[[u8; 32]]) -> (Vec<ExternalReference>, MapTable) {
    let mut table = MapTable::default();
    let mut placed: HashMap<[u8; 32], ExternalPosition> = HashMap::new();
    let mut next_rank: HashMap<u32, u32> = HashMap::new();
    let mut references = Vec::with_capacity(txids.len());
    for (index, txid) in txids.iter().enumerate() {
        let position = *placed.entry(*txid).or_insert_with(|| {
            let height_gap = 1 + u32::try_from(index % GAP_SPREAD).unwrap();
            let height = BLOCK_HEIGHT - height_gap;
            let rank = next_rank.entry(height).or_insert(0);
            let position = ExternalPosition {
                height_gap,
                rank: *rank,
            };
            table.counts.insert(height, count_at(height));
            table.txids.insert((height, *rank), *txid);
            *rank += 1;
            position
        });
        references.push(ExternalReference::Position(position));
    }
    (references, table)
}

fn container_413567() -> (Vec<u8>, Vec<u8>) {
    let block = block_413567();
    let container = encode_block(&block).unwrap();
    (block, container)
}

#[test]
fn inverse_a_positioned_block_restores_block_413567_exactly() {
    let (block, container) = container_413567();
    let txids = external_txids_of(&container).unwrap();
    assert!(txids.len() > 1_000, "the block spends many other blocks");
    let (references, table) = positions_for(&txids);
    let positioned =
        position_external_txids(&container, BLOCK_HEIGHT, &references, &table).unwrap();
    assert_eq!(positioned[0], POSITIONED_FORMAT_VERSION);
    let restored = restore_external_txids(&positioned, BLOCK_HEIGHT, &table).unwrap();
    assert_eq!(restored, container);
    assert_eq!(decode_block(&restored).unwrap(), block);
}

#[test]
fn passing_verbatim_references_restore_the_txids_they_carry() {
    let (block, container) = container_413567();
    let txids = external_txids_of(&container).unwrap();
    let references = vec![ExternalReference::Verbatim; txids.len()];
    let table = MapTable::default();
    let positioned =
        position_external_txids(&container, BLOCK_HEIGHT, &references, &table).unwrap();
    let restored = restore_external_txids(&positioned, BLOCK_HEIGHT, &table).unwrap();
    assert_eq!(decode_block(&restored).unwrap(), block);
    // A code, then the txid.
    assert_eq!(reference_size_bytes(ExternalReference::Verbatim, 1), 33);
}

#[test]
fn derived_the_saving_is_exactly_what_the_references_spare() {
    let (_, container) = container_413567();
    let txids = external_txids_of(&container).unwrap();
    let (references, table) = positions_for(&txids);
    let positioned =
        position_external_txids(&container, BLOCK_HEIGHT, &references, &table).unwrap();
    let mut reference_bytes = 0_u64;
    for reference in &references {
        let ExternalReference::Position(position) = reference else {
            unreachable!("every reference is a position");
        };
        let count = count_at(BLOCK_HEIGHT - position.height_gap);
        reference_bytes += reference_size_bytes(*reference, count);
    }
    let txid_bytes = u64::try_from(txids.len() * 32).unwrap();
    let stream_bytes = 8 + reference_bytes;
    let length_field_change = leb128(txid_bytes).len() - leb128(stream_bytes).len();
    let expected_saving = txid_bytes - stream_bytes + u64::try_from(length_field_change).unwrap();
    let saving = u64::try_from(container.len() - positioned.len()).unwrap();
    assert_eq!(saving, expected_saving);
    assert_eq!(rank_width_bytes(SMALL_BLOCK_TRANSACTIONS), 1);
    assert_eq!(rank_width_bytes(LARGE_BLOCK_TRANSACTIONS), 2);
    assert_eq!(rank_width_bytes(1), 1);
    // The highest rank is one less than the count, and still fits.
    assert_eq!([256, 257].map(rank_width_bytes), [1, 2]);
    assert_eq!([65_536, 65_537].map(rank_width_bytes), [2, 3]);
    assert_eq!(rank_width_bytes(u32::MAX), 4);
}

#[test]
fn neutral_a_table_holding_more_blocks_changes_nothing() {
    let (_, container) = container_413567();
    let txids = external_txids_of(&container).unwrap();
    let (references, table) = positions_for(&txids);
    let positioned =
        position_external_txids(&container, BLOCK_HEIGHT, &references, &table).unwrap();
    let (_, mut larger) = positions_for(&txids);
    for height in 1..100 {
        larger.counts.insert(height, 3);
        larger.txids.insert((height, 0), [0x55; 32]);
    }
    let with_larger =
        position_external_txids(&container, BLOCK_HEIGHT, &references, &larger).unwrap();
    assert_eq!(with_larger, positioned);
}

#[test]
fn breaking_a_position_that_names_another_txid_is_refused_before_writing() {
    let (_, container) = container_413567();
    let txids = external_txids_of(&container).unwrap();
    let (mut references, table) = positions_for(&txids);
    let wrong = (1..references.len())
        .find(|index| txids[*index] != txids[0])
        .unwrap();
    references.swap(0, wrong);
    assert_eq!(
        position_external_txids(&container, BLOCK_HEIGHT, &references, &table),
        Err(PositionError::PositionMismatch { reference_index: 0 })
    );
    assert_eq!(
        position_external_txids(&container, BLOCK_HEIGHT, &references[1..], &table),
        Err(PositionError::ReferenceCountMismatch {
            txids: txids.len(),
            references: txids.len() - 1,
        })
    );
}

/// A gap of zero announces a txid written in full: taken for a position, it could not be read back.
#[test]
fn breaking_a_position_in_the_spending_block_itself_is_refused() {
    let (_, container) = container_413567();
    let txids = external_txids_of(&container).unwrap();
    let (mut references, mut table) = positions_for(&txids);
    table.counts.insert(BLOCK_HEIGHT, 1);
    table.txids.insert((BLOCK_HEIGHT, 0), txids[0]);
    references[0] = ExternalReference::Position(ExternalPosition {
        height_gap: 0,
        rank: 0,
    });
    assert_eq!(
        position_external_txids(&container, BLOCK_HEIGHT, &references, &table),
        Err(PositionError::GapOutOfRange {
            height_gap: 0,
            block_height: BLOCK_HEIGHT,
        })
    );
}

#[test]
fn breaking_txids_that_are_not_whole_are_refused_with_their_length() {
    let empty: &[u8] = &[];
    let one_byte_more: &[u8] = &[7; 33];
    let container = forged_container(
        PACKED_FORMAT_VERSION,
        &[
            empty,
            empty,
            one_byte_more,
            empty,
            empty,
            empty,
            empty,
            empty,
        ],
    );
    let refusal = PositionError::TxidStreamNotWhole { length_bytes: 33 };
    assert_eq!(external_txids_of(&container), Err(refusal.clone()));
    assert_eq!(
        position_external_txids(&container, BLOCK_HEIGHT, &[], &one_block_table()),
        Err(refusal)
    );
}

/// A positioned container that holds `references` alone, after the checksum of `txids`.
fn positioned_with(references: &[u8], txids: &[[u8; 32]]) -> Vec<u8> {
    let checksum = XxHash64::oneshot(0, txids.as_flattened()).to_le_bytes();
    let stream = [&checksum, references].concat();
    positioned_with_stream(&stream)
}

/// A positioned container whose only non-empty stream is that of the txids.
fn positioned_with_stream(stream: &[u8]) -> Vec<u8> {
    let empty: &[u8] = &[];
    forged_container(
        POSITIONED_FORMAT_VERSION,
        &[empty, empty, stream, empty, empty, empty, empty, empty],
    )
}

fn one_block_table() -> MapTable {
    let mut table = MapTable::default();
    table.counts.insert(BLOCK_HEIGHT - 1, 10);
    table.txids.insert((BLOCK_HEIGHT - 1, 3), KNOWN_TXID);
    table
}

/// The txid of [`one_block_table`].
const KNOWN_TXID: [u8; 32] = [0x33; 32];

fn restore(references: &[u8]) -> Result<Vec<u8>, PositionError> {
    restore_external_txids(
        &positioned_with(references, &[KNOWN_TXID]),
        BLOCK_HEIGHT,
        &one_block_table(),
    )
}

#[test]
fn breaking_hostile_references_are_refused_exactly() {
    let gap_above_height = leb128(u64::from(BLOCK_HEIGHT) + 1);
    let cases: Vec<(Vec<u8>, PositionError)> = vec![
        (vec![0, 0x11], PositionError::ReferenceTruncated),
        (vec![1], PositionError::ReferenceTruncated),
        (
            gap_above_height,
            PositionError::GapOutOfRange {
                height_gap: u64::from(BLOCK_HEIGHT) + 1,
                block_height: BLOCK_HEIGHT,
            },
        ),
        (
            vec![2, 0],
            PositionError::UnknownHeight {
                height: BLOCK_HEIGHT - 2,
            },
        ),
        (
            vec![1, 10],
            PositionError::RankOutOfRange {
                height: BLOCK_HEIGHT - 1,
                rank: 10,
                transaction_count: 10,
            },
        ),
        (
            vec![1, 4],
            PositionError::UnknownTransaction {
                height: BLOCK_HEIGHT - 1,
                rank: 4,
            },
        ),
        (vec![0x80], PositionError::Leb128(Leb128Error::Truncated)),
    ];
    for (references, error) in cases {
        assert_eq!(restore(&references), Err(error.clone()), "{references:?}");
    }
    let too_many: Vec<u8> = [1_u8, 3].repeat(MAX_EXTERNAL_TXIDS + 1);
    assert_eq!(restore(&too_many), Err(PositionError::TooManyReferences));
    let empty: &[u8] = &[];
    let packed_version = forged_container(PACKED_FORMAT_VERSION, &[empty; 8]);
    assert_eq!(
        restore_external_txids(&packed_version, BLOCK_HEIGHT, &one_block_table()),
        Err(PositionError::Container(
            ContainerError::UnknownFormatVersion {
                found: PACKED_FORMAT_VERSION,
                expected: POSITIONED_FORMAT_VERSION,
            }
        ))
    );
}

#[test]
fn passing_a_well_formed_reference_resolves_to_its_txid() {
    let restored = restore(&[1, 3]).unwrap();
    let txids = external_txids_of(&restored).unwrap();
    assert_eq!(txids, vec![KNOWN_TXID]);
}

/// As many references as the largest block has room for inputs: one more is too many.
#[test]
fn neutral_the_most_references_a_block_can_have_are_resolved() {
    let references = [1_u8, 3].repeat(MAX_EXTERNAL_TXIDS);
    let txids = vec![KNOWN_TXID; MAX_EXTERNAL_TXIDS];
    let positioned = positioned_with(&references, &txids);
    let restored = restore_external_txids(&positioned, BLOCK_HEIGHT, &one_block_table()).unwrap();
    assert_eq!(external_txids_of(&restored).unwrap().len(), txids.len());
}

/// The chain changed branch: one transaction of an earlier block is another one. Only the txids
/// change, at every place an input may name, and no block comes back.
#[test]
fn breaking_the_table_of_another_branch_is_refused() {
    let (_, container) = container_413567();
    let txids = external_txids_of(&container).unwrap();
    let (references, table) = positions_for(&txids);
    let positioned =
        position_external_txids(&container, BLOCK_HEIGHT, &references, &table).unwrap();
    let stored = XxHash64::oneshot(0, txids.as_flattened());
    for changed in [0, txids.len() / 2, txids.len() - 1] {
        let ExternalReference::Position(position) = references[changed] else {
            unreachable!("every reference is a position");
        };
        let (_, mut other_table) = positions_for(&txids);
        let place = (BLOCK_HEIGHT - position.height_gap, position.rank);
        other_table.txids.insert(place, [0xee; 32]);
        let mut found = txids.clone();
        for txid in &mut found {
            if *txid == txids[changed] {
                *txid = [0xee; 32];
            }
        }
        let computed = XxHash64::oneshot(0, found.as_flattened());
        assert_eq!(
            restore_external_txids(&positioned, BLOCK_HEIGHT, &other_table),
            Err(PositionError::TxidsChecksumMismatch { stored, computed })
        );
    }
}

/// A block that ends inside the checksum, and one whose checksum is damaged.
#[test]
fn breaking_a_checksum_cut_or_damaged_is_refused() {
    let table = one_block_table();
    for size_bytes in 0..8 {
        let cut = positioned_with_stream(&vec![0; size_bytes]);
        assert_eq!(
            restore_external_txids(&cut, BLOCK_HEIGHT, &table),
            Err(PositionError::ReferenceTruncated)
        );
    }
    let computed = XxHash64::oneshot(0, &KNOWN_TXID);
    for bit in 0..64 {
        let stored = computed ^ (1 << bit);
        let stream = [&stored.to_le_bytes()[..], &[1, 3]].concat();
        assert_eq!(
            restore_external_txids(&positioned_with_stream(&stream), BLOCK_HEIGHT, &table),
            Err(PositionError::TxidsChecksumMismatch { stored, computed })
        );
    }
}

/// The one a coinbase alone gives: no reference, and the checksum of nothing.
#[test]
fn neutral_a_block_that_spends_no_earlier_one_comes_back() {
    let restored = restore_external_txids(
        &positioned_with(&[], &[]),
        BLOCK_HEIGHT,
        &MapTable::default(),
    );
    assert_eq!(external_txids_of(&restored.unwrap()), Ok(Vec::new()));
}
