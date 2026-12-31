// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The txids of the transactions spent in their own block: hashed from the rebuilt bytes, and
//! written where the inputs name them.
//!
//! A transaction can be hashed once the txids inside it are there. Its **level** is the longest chain
//! of spends behind it in the block. Those of one level do not wait for each other: they are hashed
//! two by two, side by side, which takes a quarter less time than one after another. The vectors of an
//! x86-64 processor hash eight at a time: there, a whole level goes at once.

use bitcoin2050_primitives::Hash256;
use bitcoin2050_primitives::constants::{SEGWIT_MARKER, SEGWIT_WITNESS_FLAG};

use super::error::{Rebuilt, ShapeError, past_the_end, refused};
use super::window::in_memory;

const TXID_SIZE_BYTES: usize = 32;
/// Whether a level is hashed at once, not two by two: what takes less time on the processor this is built for.
const HASHES_WHOLE_LEVELS: bool = cfg!(target_arch = "x86_64");
/// Bytes of a version, and of a lock time.
const FIELD_SIZE_BYTES: usize = 4;
/// The marker and the flag of BIP144, after the version.
const MARKER_AND_FLAG: [u8; 2] = [SEGWIT_MARKER, SEGWIT_WITNESS_FLAG];

/// A rebuilt transaction, by its place in the bytes of the block.
#[derive(Debug, Clone, Copy)]
pub(super) struct RebuiltTransaction {
    pub(super) start: u32,
    pub(super) end: u32,
    /// Where its witnesses start, `None` when it is serialized without them.
    pub(super) witness_start: Option<u32>,
    /// Where its spends start and end in the list of spends.
    pub(super) first_spend: u32,
    pub(super) end_spend: u32,
}

/// An input that spends a transaction of the block.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct InBlockSpend {
    /// Where its txid goes in the block.
    pub(super) txid_position: u32,
    /// The place in the block of the transaction spent.
    pub(super) spent_place: u32,
}

/// Writes the txid that each of `spends` names into `block`.
#[inline(never)]
pub(super) fn write_in_block_txids(
    block: &mut [u8],
    transactions: &[RebuiltTransaction],
    spends: &[InBlockSpend],
) -> Rebuilt<()> {
    if spends.is_empty() {
        return Ok(());
    }
    let levels = Levels::find(transactions, spends)?;
    let mut txids = vec![[0; TXID_SIZE_BYTES]; transactions.len()];
    let mut spent_members = Vec::new();
    let mut level_start = 0;
    for &level_end in &levels.ends {
        let members = levels.order.get(level_start..level_end);
        level_start = level_end;
        spent_members.clear();
        for &place in members.unwrap_or_default() {
            let Some(transaction) = transactions.get(in_memory(place)) else {
                continue;
            };
            write_txids_inside(block, transaction, spends, &txids);
            if levels.is_spent(place) {
                spent_members.push((place, *transaction));
            }
        }
        if HASHES_WHOLE_LEVELS {
            hash_level_at_once(block, &spent_members, &mut txids)?;
        } else {
            hash_level_by_pairs(block, &spent_members, &mut txids)?;
        }
    }
    Ok(())
}

/// Writes the txids that the inputs of `transaction` name: those of lower levels, hashed already.
fn write_txids_inside(
    block: &mut [u8],
    transaction: &RebuiltTransaction,
    spends: &[InBlockSpend],
    txids: &[[u8; TXID_SIZE_BYTES]],
) {
    let own_spends = in_memory(transaction.first_spend)..in_memory(transaction.end_spend);
    for spend in spends.get(own_spends).unwrap_or_default() {
        let slot = block
            .get_mut(in_memory(spend.txid_position)..)
            .and_then(<[u8]>::first_chunk_mut::<TXID_SIZE_BYTES>);
        let txid = txids.get(in_memory(spend.spent_place));
        if let (Some(slot), Some(txid)) = (slot, txid) {
            *slot = *txid;
        }
    }
}

/// Hashes the transactions of a level all together.
fn hash_level_at_once(
    block: &mut [u8],
    members: &[(u32, RebuiltTransaction)],
    txids: &mut [[u8; TXID_SIZE_BYTES]],
) -> Rebuilt<()> {
    let mut all_joined = Vec::with_capacity(members.len());
    for (_, transaction) in members {
        all_joined.push(JoinedParts::join(block, transaction)?);
    }
    let mut messages = Vec::with_capacity(members.len());
    for joined in &all_joined {
        messages.push(joined.message(block));
    }
    let level_txids = Hash256::double_sha256_many(&messages);
    for joined in &all_joined {
        joined.part(block);
    }
    for ((place, _), txid) in members.iter().zip(level_txids) {
        store(txids, *place, txid);
    }
    Ok(())
}

/// Hashes the transactions of a level, two by two.
fn hash_level_by_pairs(
    block: &mut [u8],
    members: &[(u32, RebuiltTransaction)],
    txids: &mut [[u8; TXID_SIZE_BYTES]],
) -> Rebuilt<()> {
    let (pairs, last) = members.as_chunks::<2>();
    for [(first, first_transaction), (second, second_transaction)] in pairs {
        let first_joined = JoinedParts::join(block, first_transaction)?;
        let second_joined = JoinedParts::join(block, second_transaction)?;
        let messages = [first_joined.message(block), second_joined.message(block)];
        let [first_txid, second_txid] = Hash256::double_sha256_pair(messages);
        first_joined.part(block);
        second_joined.part(block);
        store(txids, *first, first_txid);
        store(txids, *second, second_txid);
    }
    for (place, transaction) in last {
        let joined = JoinedParts::join(block, transaction)?;
        let txid = Hash256::double_sha256(joined.message(block));
        joined.part(block);
        store(txids, *place, txid);
    }
    Ok(())
}

fn store(txids: &mut [[u8; TXID_SIZE_BYTES]], place: u32, txid: Hash256) {
    if let Some(slot) = txids.get_mut(in_memory(place)) {
        *slot = *txid.as_bytes();
    }
}

/// A transaction whose hashed bytes follow one another for a while.
///
/// A txid covers the version, the inputs and outputs, and the lock time (BIP144). The marker and the
/// witnesses lie in between: the version is written again over the marker, and the lock time over the
/// start of the witnesses. What was covered is then put back. Nothing is copied apart.
struct JoinedParts {
    start: usize,
    end: usize,
    /// For a transaction with witnesses: where they start, and the bytes covered there.
    covered_witness: Option<(usize, [u8; FIELD_SIZE_BYTES])>,
}

impl JoinedParts {
    #[inline]
    fn join(block: &mut [u8], transaction: &RebuiltTransaction) -> Rebuilt<JoinedParts> {
        let (start, end) = (in_memory(transaction.start), in_memory(transaction.end));
        let Some(witness_start) = transaction.witness_start.map(in_memory) else {
            return Ok(JoinedParts {
                start,
                end,
                covered_witness: None,
            });
        };
        let version = field_at(block, start)?;
        let covered = field_at(block, witness_start)?;
        let lock_time = field_at(block, end.saturating_sub(FIELD_SIZE_BYTES))?;
        let message_start = start + MARKER_AND_FLAG.len();
        write_at(block, message_start, &version);
        write_at(block, witness_start, &lock_time);
        Ok(JoinedParts {
            start: message_start,
            end: witness_start + FIELD_SIZE_BYTES,
            covered_witness: Some((witness_start, covered)),
        })
    }

    #[inline]
    fn message<'block>(&self, block: &'block [u8]) -> &'block [u8] {
        block.get(self.start..self.end).unwrap_or_default()
    }

    /// Puts back what was covered.
    #[inline]
    fn part(&self, block: &mut [u8]) {
        let Some((witness_start, covered)) = self.covered_witness else {
            return;
        };
        let version = field_at(block, self.start).unwrap_or_default();
        let start = self.start - MARKER_AND_FLAG.len();
        write_at(block, start + FIELD_SIZE_BYTES, &MARKER_AND_FLAG);
        write_at(block, start, &version);
        write_at(block, witness_start, &covered);
    }
}

#[inline]
fn field_at(block: &[u8], position: usize) -> Rebuilt<[u8; FIELD_SIZE_BYTES]> {
    let field = block.get(position..).and_then(<[u8]>::first_chunk);
    field.copied().ok_or_else(past_the_end)
}

/// Writes `bytes` where they were just read from, or beside: always inside the block.
#[inline]
fn write_at<const SIZE: usize>(block: &mut [u8], position: usize, bytes: &[u8; SIZE]) {
    let slot = block.get_mut(position..).and_then(<[u8]>::first_chunk_mut);
    if let Some(slot) = slot {
        *slot = *bytes;
    }
}

/// The transactions that spend another one of the block or are spent in it, by level.
struct Levels {
    /// Their places in the block, the lowest level first.
    order: Vec<u32>,
    /// Where each level ends in that order.
    ends: Vec<usize>,
    /// For each transaction of the block, what is known of it.
    marks: Vec<Mark>,
}

/// The level of a transaction, and whether it is spent, on 32 bits: they are read together, in an
/// order that nothing foretells.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Mark(u32);

impl Mark {
    const IS_SPENT: u32 = 1;
    /// Spent, and spends nothing here.
    const SPENT_AT_LEVEL_ZERO: Mark = Mark(Mark::IS_SPENT);

    fn level(self) -> u32 {
        self.0 >> 1
    }

    fn is_spent(self) -> bool {
        self.0 & Mark::IS_SPENT != 0
    }

    fn set_spent(&mut self) {
        self.0 |= Mark::IS_SPENT;
    }

    /// A transaction has its level before any other one spends it. A level is below the count of
    /// transactions of a block: it fits 31 bits.
    fn set_level(&mut self, level: u32) {
        self.0 = level << 1;
    }
}

impl Levels {
    fn find(transactions: &[RebuiltTransaction], spends: &[InBlockSpend]) -> Rebuilt<Levels> {
        let mut marks = vec![Mark::default(); transactions.len()];
        let mut spenders = Vec::with_capacity(spends.len());
        let mut highest_level = 0;
        for (place, transaction) in (0..).zip(transactions) {
            if transaction.first_spend == transaction.end_spend {
                continue;
            }
            let level = mark_spent(&mut marks, place, transaction, spends)?;
            highest_level = highest_level.max(level);
            spenders.push(place);
        }
        Ok(Levels::in_order(marks, &spenders, highest_level))
    }

    /// Level 0 first, those spent that spend nothing here; then `spenders`, a level after the other.
    fn in_order(marks: Vec<Mark>, spenders: &[u32], highest_level: u32) -> Levels {
        let mut order = Vec::with_capacity(2 * spenders.len());
        for (place, mark) in (0..).zip(&marks) {
            if *mark == Mark::SPENT_AT_LEVEL_ZERO {
                order.push(place);
            }
        }
        let level_of = |place: u32| {
            let mark = marks.get(in_memory(place)).copied().unwrap_or_default();
            in_memory(mark.level())
        };
        let mut ends = vec![0; in_memory(highest_level) + 1];
        for &spender in spenders {
            if let Some(member_count) = ends.get_mut(level_of(spender)) {
                *member_count += 1;
            }
        }
        // From the count of each level to where it ends, and where its next member goes.
        let mut next_slots = Vec::with_capacity(ends.len());
        let mut end = order.len();
        for member_count in &mut ends {
            next_slots.push(end);
            end += *member_count;
            *member_count = end;
        }
        order.resize(end, 0);
        for &spender in spenders {
            let next_slot = next_slots.get_mut(level_of(spender));
            if let Some(next_slot) = next_slot
                && let Some(slot) = order.get_mut(*next_slot)
            {
                *slot = spender;
                *next_slot += 1;
            }
        }
        Levels { order, ends, marks }
    }

    fn is_spent(&self, place: u32) -> bool {
        self.marks
            .get(in_memory(place))
            .is_some_and(|mark| mark.is_spent())
    }
}

/// Marks what `transaction`, at `place` in the block, spends, and gives its level: one more than the
/// highest among them. It only spends earlier ones, whose level is known.
fn mark_spent(
    marks: &mut [Mark],
    place: u32,
    transaction: &RebuiltTransaction,
    spends: &[InBlockSpend],
) -> Rebuilt<u32> {
    let (earlier, rest) = marks
        .split_at_mut_checked(in_memory(place))
        .ok_or_else(past_the_end)?;
    let own_spends = in_memory(transaction.first_spend)..in_memory(transaction.end_spend);
    let mut level = 0;
    for spend in spends.get(own_spends).unwrap_or_default() {
        let spent = earlier
            .get_mut(in_memory(spend.spent_place))
            .ok_or_else(|| {
                refused(ShapeError::SpendOfLaterTransaction {
                    spending_position: in_memory(place),
                })
            })?;
        spent.set_spent();
        level = level.max(spent.level() + 1);
    }
    if let Some(mark) = rest.first_mut() {
        mark.set_level(level);
    }
    Ok(level)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The transaction at `place`, whose spends are those from `first_spend` to `end_spend`.
    fn transaction_at(place: u32, first_spend: u32, end_spend: u32) -> RebuiltTransaction {
        const SIZE_BYTES: u32 = 60;
        RebuiltTransaction {
            start: SIZE_BYTES * place,
            end: SIZE_BYTES * (place + 1),
            witness_start: None,
            first_spend,
            end_spend,
        }
    }

    /// Transactions of every length, one in two with witnesses, in the bytes of one block.
    fn level_of_many_lengths() -> (Vec<u8>, Vec<(u32, RebuiltTransaction)>) {
        const MEMBER_COUNT: u32 = 40;
        let mut block = Vec::new();
        let mut members = Vec::new();
        for place in 0..MEMBER_COUNT {
            let start = u32::try_from(block.len()).unwrap();
            let has_witness = place % 2 == 0;
            let filling = u8::try_from(place).unwrap();
            let inputs_and_outputs = vec![filling; 50 + 9 * in_memory(place)];
            block.extend([2, 0, 0, filling]);
            if has_witness {
                block.extend(MARKER_AND_FLAG);
            }
            block.extend(&inputs_and_outputs);
            let witness_start = has_witness.then(|| u32::try_from(block.len()).unwrap());
            if has_witness {
                block.extend(vec![0xee; 70]);
            }
            block.extend([filling, 1, 2, 3]);
            let transaction = RebuiltTransaction {
                start,
                end: u32::try_from(block.len()).unwrap(),
                witness_start,
                first_spend: 0,
                end_spend: 0,
            };
            members.push((place, transaction));
        }
        (block, members)
    }

    /// Each processor takes one of the two ways: they give the same txids, and leave the block as it was.
    #[test]
    fn neutral_a_level_hashed_at_once_has_the_txids_of_its_pairs() {
        let (block, members) = level_of_many_lengths();
        for count in [1, 2, 3, 9, members.len()] {
            let members = &members[..count];
            let mut hashed_block = block.clone();
            let mut at_once = vec![[0; TXID_SIZE_BYTES]; count];
            hash_level_at_once(&mut hashed_block, members, &mut at_once).unwrap();
            assert_eq!(hashed_block, block);
            let mut by_pairs = vec![[0; TXID_SIZE_BYTES]; count];
            hash_level_by_pairs(&mut hashed_block, members, &mut by_pairs).unwrap();
            assert_eq!(hashed_block, block);
            assert_eq!(at_once, by_pairs, "{count} transactions");
        }
    }

    /// A transaction said to end past the block is refused by both ways, not hashed in part.
    #[test]
    fn breaking_a_transaction_past_the_end_of_the_block_is_refused_by_both_ways() {
        let (block, mut members) = level_of_many_lengths();
        let last = members.last_mut().unwrap();
        last.1.witness_start = Some(last.1.end + 1);
        let mut txids = vec![[0; TXID_SIZE_BYTES]; members.len()];
        for hash_level in [hash_level_at_once, hash_level_by_pairs] {
            let refusal = hash_level(&mut block.clone(), &members, &mut txids);
            assert_eq!(refusal, Err(past_the_end()));
        }
    }

    /// The end of a chain names others and is named by none: hashing it would be for nothing.
    #[test]
    fn neutral_only_what_is_spent_is_hashed() {
        let chain = [
            transaction_at(0, 0, 0),
            transaction_at(1, 0, 1),
            transaction_at(2, 1, 2),
        ];
        let spends = [0, 1].map(|spent_place| InBlockSpend {
            txid_position: 0,
            spent_place,
        });
        let levels = Levels::find(&chain, &spends).unwrap();
        assert_eq!(levels.order, [0, 1, 2]);
        let are_spent = [0, 1, 2].map(|place| levels.is_spent(place));
        assert_eq!(are_spent, [true, true, false]);
    }
}
