// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The txid of a transaction, from its bytes and the size of its witnesses: neither the encoder nor
//! the decoder needs the wtxid, which costs one more hash of the whole transaction.

use bitcoin2050_primitives::{Hash256, Sha256, TransactionView, Txid, compact_size_length_bytes};

use crate::sizes::size_as_u64;

const VERSION_SIZE_BYTES: usize = 4;
/// The marker and the flag of BIP144.
const MARKER_AND_FLAG_SIZE_BYTES: usize = 2;
const LOCK_TIME_SIZE_BYTES: usize = 4;

/// The txid of the transaction `encoding`: the hash of all of it, or, with witnesses of
/// `witness_size_bytes` in all, of what is left without them (BIP144).
///
/// `None` when the transaction is too short for such witnesses.
pub(crate) fn txid_of(encoding: &[u8], witness_size_bytes: Option<usize>) -> Option<Txid> {
    let Some(witness_size_bytes) = witness_size_bytes else {
        return Some(Txid::from_hash(Hash256::double_sha256(encoding)));
    };
    let (version, after_version) = encoding.split_at_checked(VERSION_SIZE_BYTES)?;
    let (_, rest) = after_version.split_at_checked(MARKER_AND_FLAG_SIZE_BYTES)?;
    let lock_time_position = rest.len().checked_sub(LOCK_TIME_SIZE_BYTES)?;
    let (before_lock_time, lock_time) = rest.split_at_checked(lock_time_position)?;
    let witness_position = before_lock_time.len().checked_sub(witness_size_bytes)?;
    let (inputs_and_outputs, _) = before_lock_time.split_at_checked(witness_position)?;
    let mut first_pass = Sha256::new();
    for part in [version, inputs_and_outputs, lock_time] {
        first_pass.update(part);
    }
    Some(Txid::from_hash(Hash256::from_first_sha256_pass(first_pass)))
}

/// The size of the witnesses of `transaction`, counts and lengths included; `None` when it is
/// serialized without them.
pub(crate) fn witness_size_bytes(transaction: &TransactionView<'_>) -> Option<usize> {
    if !transaction.has_witness() {
        return None;
    }
    let mut size_bytes = 0;
    for input in transaction.inputs() {
        let witness = input.witness();
        size_bytes += compact_size_length_bytes(size_as_u64(witness.item_count()));
        for item in witness.items() {
            size_bytes += compact_size_length_bytes(size_as_u64(item.len())) + item.len();
        }
    }
    Some(size_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn breaking_witnesses_larger_than_the_transaction_give_no_txid() {
        for size_bytes in 0..10 {
            assert_eq!(txid_of(&vec![0; size_bytes], Some(0)), None);
        }
        assert_eq!(txid_of(&[0; 60], Some(51)), None);
        assert!(txid_of(&[0; 60], Some(50)).is_some());
    }
}
