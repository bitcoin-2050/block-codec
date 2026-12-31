// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The transactions spent in their own block, and how each input names them.
//!
//! A distance of two bytes says which transaction it is, and the reader hashes it again to find its
//! txid. That saves 32 bytes and costs three blocks of SHA-256 or more: a block full of long chains
//! would take longer to hash than all the rest to read. So the txids that take the longest to hash
//! are written, up to a share of the block.

use std::cmp::Reverse;
use std::collections::HashMap;

use bitcoin2050_primitives::{BlockView, TransactionView, Txid};

use super::repeated_values::MAX_DISTANCE;
use crate::txid::witness_size_bytes;
use crate::txid_hash::TxidHashState;

/// The txids written though their transaction is in the block take at most this share of it, in
/// thousandths. Chosen on 66 blocks of mainnet: their stored form is a tenth smaller than with zstd
/// alone, and read back sooner.
const WRITTEN_TXIDS_THOUSANDTHS: usize = 20;
const TXID_SIZE_BYTES: usize = 32;
/// Bytes of a block of SHA-256, and those its padding adds at least (FIPS 180-4, section 5.1.1).
const SHA256_BLOCK_SIZE_BYTES: usize = 64;
const MIN_PADDING_SIZE_BYTES: usize = 9;
/// The marker and the flag of BIP144, that a txid leaves out with the witnesses.
const MARKER_AND_FLAG_SIZE_BYTES: usize = 2;

/// For each input of a block, in order, the distance to the transaction of the block it spends.
pub(super) struct InBlockSpends {
    distances: Vec<Option<u16>>,
}

/// What is known of a transaction before the txids to write are chosen.
struct SpentTransaction {
    is_spent: bool,
    /// Blocks of SHA-256 its txid takes.
    hashed_blocks: usize,
}

impl InBlockSpends {
    pub(super) fn find(block: &BlockView<'_>, block_size_bytes: usize) -> InBlockSpends {
        let mut places: HashMap<Txid, usize, TxidHashState> =
            HashMap::with_capacity_and_hasher(block.transactions.len(), TxidHashState::default());
        let mut transactions: Vec<SpentTransaction> = Vec::with_capacity(block.transactions.len());
        let mut spent_places = Vec::new();
        for (place, (transaction, txid)) in block.transactions.iter().zip(block.txids()).enumerate()
        {
            for input in transaction.inputs() {
                let spent_place = places.get(&input.previous_output().txid).copied();
                let reachable = spent_place.filter(|spent| place - spent <= MAX_DISTANCE);
                if let Some(spent) = reachable.and_then(|spent| transactions.get_mut(spent)) {
                    spent.is_spent = true;
                }
                spent_places.push((place, reachable));
            }
            transactions.push(SpentTransaction {
                is_spent: false,
                hashed_blocks: hashed_blocks_of(transaction),
            });
            places.entry(txid).or_insert(place);
        }
        let is_written = choose_written_txids(&transactions, block_size_bytes);
        let distance_of = |(place, spent_place): (usize, Option<usize>)| {
            let named = spent_place.filter(|spent| is_written.get(*spent) == Some(&false))?;
            u16::try_from(place - named).ok()
        };
        InBlockSpends {
            distances: spent_places.into_iter().map(distance_of).collect(),
        }
    }

    /// The distance for each input of the block, in order; `None` for one whose txid is written.
    pub(super) fn into_distances(self) -> impl Iterator<Item = Option<u16>> {
        self.distances.into_iter()
    }
}

/// The blocks of SHA-256 that the txid of `transaction` takes: its bytes without the witnesses, then
/// the digest hashed again.
fn hashed_blocks_of(transaction: &TransactionView<'_>) -> usize {
    let left_out_bytes = match witness_size_bytes(transaction) {
        Some(size_bytes) => size_bytes + MARKER_AND_FLAG_SIZE_BYTES,
        None => 0,
    };
    let hashed_bytes = transaction.encoding().len().saturating_sub(left_out_bytes);
    (hashed_bytes + MIN_PADDING_SIZE_BYTES).div_ceil(SHA256_BLOCK_SIZE_BYTES) + 1
}

/// For each transaction, whether its txid is written though it is spent in the block: those that
/// take the longest to hash first, and the first of the block among equals.
fn choose_written_txids(transactions: &[SpentTransaction], block_size_bytes: usize) -> Vec<bool> {
    let written_count = block_size_bytes * WRITTEN_TXIDS_THOUSANDTHS / 1_000 / TXID_SIZE_BYTES;
    let mut spent: Vec<(usize, &SpentTransaction)> = transactions.iter().enumerate().collect();
    spent.retain(|(_, transaction)| transaction.is_spent);
    spent.sort_by_key(|(_, transaction)| Reverse(transaction.hashed_blocks));
    let mut is_written = vec![false; transactions.len()];
    for (place, _) in spent.into_iter().take(written_count) {
        if let Some(slot) = is_written.get_mut(place) {
            *slot = true;
        }
    }
    is_written
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spent(hashed_blocks: usize) -> SpentTransaction {
        SpentTransaction {
            is_spent: true,
            hashed_blocks,
        }
    }

    /// A transaction of version `number` that spends `txid`, and pays nothing.
    fn transaction_spending(txid: [u8; 32], number: u8) -> Vec<u8> {
        let input = [&txid[..], &[0; 4], &[0], &[0xff; 4]].concat();
        [&[number, 0, 0, 0, 1][..], &input, &[0], &[0; 4]].concat()
    }

    /// However far back the transaction spent is, the input names it by its distance: a txid written
    /// in full would read back as well, and take 32 bytes without a word.
    #[test]
    fn derived_a_spend_far_back_in_the_block_is_named_by_its_distance() {
        const TRANSACTION_COUNT: u8 = 60;
        let mut transactions = vec![transaction_spending([7; 32], 0)];
        let first_txid =
            *bitcoin2050_primitives::Hash256::double_sha256(&transactions[0]).as_bytes();
        for number in 1..TRANSACTION_COUNT {
            transactions.push(transaction_spending([number; 32], number));
        }
        transactions.push(transaction_spending(first_txid, 0));
        let count = u8::try_from(transactions.len()).unwrap();
        let block = [&[0; 80][..], &[count], &transactions.concat()].concat();
        let view = BlockView::decode_exact(&block).unwrap();

        let without_room = InBlockSpends::find(&view, 0).into_distances();
        let distances: Vec<u16> = without_room.flatten().collect();
        assert_eq!(distances, [u16::from(TRANSACTION_COUNT)]);
        // With room for it, the same txid is written.
        assert_eq!(
            InBlockSpends::find(&view, ROOM_FOR_TWO)
                .into_distances()
                .flatten()
                .count(),
            0
        );
    }

    /// The distance counts, not the places: far down a block of many transactions, the one just before is
    /// named by its distance as well.
    #[test]
    fn derived_a_spend_far_down_the_block_is_named_by_its_distance() {
        const PLACE: usize = 32_768;
        let mut transactions = vec![transaction_spending([7; 32], 1); PLACE];
        let spent = transaction_spending([8; 32], 1);
        let txid = *bitcoin2050_primitives::Hash256::double_sha256(&spent).as_bytes();
        transactions.extend([spent, transaction_spending(txid, 1)]);
        let count = u16::try_from(transactions.len()).unwrap().to_le_bytes();
        let block = [&[0; 80][..], &[0xfd], &count, &transactions.concat()].concat();
        let view = BlockView::decode_exact(&block).unwrap();
        let distances = InBlockSpends::find(&view, 0).into_distances();
        assert_eq!(distances.flatten().collect::<Vec<u16>>(), [1]);
    }

    /// A message of 55 bytes takes one block of SHA-256, one of 56 bytes two (FIPS 180-4, section 5.1.1),
    /// and hashing the digest again one more. The witnesses are not hashed.
    #[test]
    fn derived_the_blocks_hashed_for_a_txid_are_those_of_sha_256() {
        for (hashed_bytes, expected) in [(55, 2), (56, 3), (119, 3), (120, 4)] {
            let script = vec![0x51; hashed_bytes - 51];
            let input = [
                &[7; 36][..],
                &[u8::try_from(script.len()).unwrap()],
                &script,
            ];
            let input = [&input.concat()[..], &[0xff; 4]].concat();
            let without_witness = [&[1, 0, 0, 0, 1][..], &input, &[0], &[0; 4]].concat();
            assert_eq!(without_witness.len(), hashed_bytes);
            let witness = [&[1, 100][..], &[5; 100]].concat();
            let with_witness =
                [&[1, 0, 0, 0, 0, 1, 1][..], &input, &[0], &witness, &[0; 4]].concat();
            for transaction in [without_witness, with_witness] {
                let block = [&[0; 80][..], &[1], &transaction].concat();
                let view = BlockView::decode_exact(&block).unwrap();
                assert_eq!(
                    hashed_blocks_of(&view.transactions[0]),
                    expected,
                    "{hashed_bytes}"
                );
            }
        }
    }

    /// Room for two txids: 64 bytes are 20 thousandths of 3,200.
    const ROOM_FOR_TWO: usize = 3_200;

    #[test]
    fn passing_the_txids_longest_to_hash_are_written_first() {
        let transactions = [spent(3), spent(9), spent(3), spent(4)];
        let written = choose_written_txids(&transactions, ROOM_FOR_TWO);
        assert_eq!(written, [false, true, false, true]);
    }

    #[test]
    fn neutral_a_transaction_not_spent_here_takes_no_room() {
        let mut transactions = [spent(3), spent(90), spent(4)];
        transactions[1].is_spent = false;
        let written = choose_written_txids(&transactions, ROOM_FOR_TWO);
        assert_eq!(written, [true, false, true]);
    }

    #[test]
    fn derived_the_written_txids_stay_under_their_share_of_the_block() {
        let transactions: Vec<SpentTransaction> = (0..500).map(|_| spent(3)).collect();
        for block_size_bytes in [0, ROOM_FOR_TWO - 1, 1_000_000] {
            let written = choose_written_txids(&transactions, block_size_bytes);
            let written_bytes = 32 * written.iter().filter(|is_written| **is_written).count();
            let share_bytes = block_size_bytes / 50;
            assert!(
                written_bytes <= share_bytes,
                "{written_bytes} of {share_bytes}"
            );
            assert!(share_bytes - written_bytes < 32 || block_size_bytes == 1_000_000);
        }
    }
}
