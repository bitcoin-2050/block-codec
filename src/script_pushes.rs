// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Input scripts made only of pushes, stored as their pushed items.
//!
//! The input script of a legacy or nested `SegWit` output is a list of pushes: signature, key,
//! redeem script. The length of an item gives the opcode that pushes it, when the script uses the
//! shortest form: `OP_0` for an empty item, a direct push up to 75 bytes, `OP_PUSHDATA1` up to
//! 255, `OP_PUSHDATA2` up to 65,535. A script that uses anything else (a longer form,
//! `OP_PUSHDATA4`, `OP_1` to `OP_16`, an opcode that pushes nothing) is kept as it is: the round
//! trip is exact either way.

use std::fmt;

/// `OP_0`: pushes an empty item.
const OP_0: u8 = 0x00;
/// Largest direct push: opcodes `0x01` to `0x4b` push that many bytes.
const MAX_DIRECT_PUSH_SIZE_BYTES: usize = 0x4b;
/// `OP_PUSHDATA1`: a one-byte length follows.
const OP_PUSHDATA1: u8 = 0x4c;
/// `OP_PUSHDATA2`: a two-byte little-endian length follows.
const OP_PUSHDATA2: u8 = 0x4d;
/// Largest length `OP_PUSHDATA1` holds.
const MAX_PUSHDATA1_SIZE_BYTES: usize = 0xff;
/// Largest length `OP_PUSHDATA2` holds.
const MAX_PUSHDATA2_SIZE_BYTES: usize = 0xffff;

/// The opcode [`append_push_opcode`] writes for an item of this size, `None` above `OP_PUSHDATA2`.
fn push_opcode_for(item_size_bytes: usize) -> Option<u8> {
    if item_size_bytes == 0 {
        return Some(OP_0);
    }
    if item_size_bytes <= MAX_DIRECT_PUSH_SIZE_BYTES {
        return u8::try_from(item_size_bytes).ok();
    }
    if item_size_bytes <= MAX_PUSHDATA1_SIZE_BYTES {
        return Some(OP_PUSHDATA1);
    }
    if item_size_bytes <= MAX_PUSHDATA2_SIZE_BYTES {
        return Some(OP_PUSHDATA2);
    }
    None
}

/// Splits the first push of `script` into its item and the rest, when that push uses the
/// form [`append_push_opcode`] writes for the item's length.
fn split_first_push(script: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&opcode, after_opcode) = script.split_first()?;
    let (item_size_bytes, after_length) = match opcode {
        OP_0 => (0, after_opcode),
        OP_PUSHDATA1 => {
            let (&size, after_size) = after_opcode.split_first()?;
            (usize::from(size), after_size)
        }
        OP_PUSHDATA2 => {
            let (size_bytes, after_size) = after_opcode.split_first_chunk::<2>()?;
            (usize::from(u16::from_le_bytes(*size_bytes)), after_size)
        }
        direct_size if usize::from(direct_size) <= MAX_DIRECT_PUSH_SIZE_BYTES => {
            (usize::from(direct_size), after_opcode)
        }
        _ => return None,
    };
    let is_written_form = push_opcode_for(item_size_bytes) == Some(opcode);
    if !is_written_form {
        return None;
    }
    after_length.split_at_checked(item_size_bytes)
}

/// The number of pushes when `script` is a non-empty list of canonical pushes.
#[must_use]
pub(crate) fn count_canonical_pushes(script: &[u8]) -> Option<usize> {
    let mut rest = script;
    let mut push_count = 0_usize;
    while !rest.is_empty() {
        let (_, after_push) = split_first_push(rest)?;
        rest = after_push;
        push_count += 1;
    }
    if push_count == 0 {
        return None;
    }
    Some(push_count)
}

/// The items of a script that [`count_canonical_pushes`] accepted, in order.
pub(crate) fn canonical_push_items(script: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = script;
    std::iter::from_fn(move || {
        let (item, after_push) = split_first_push(rest)?;
        rest = after_push;
        Some(item)
    })
}

/// Why a push could not be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushError {
    /// The item is longer than `OP_PUSHDATA2` can push.
    ItemTooLong {
        /// Bytes of the item.
        size_bytes: usize,
    },
}

impl fmt::Display for PushError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let PushError::ItemTooLong { size_bytes } = self;
        write!(
            formatter,
            "an item of {size_bytes} bytes, longer than the {MAX_PUSHDATA2_SIZE_BYTES} of a push"
        )
    }
}

impl std::error::Error for PushError {}

/// Appends what pushes an item of `item_size_bytes`, in the one form this module reads back. The
/// item follows.
///
/// # Errors
///
/// [`PushError::ItemTooLong`] above 65,535 bytes.
pub(crate) fn append_push_opcode(
    item_size_bytes: usize,
    output: &mut Vec<u8>,
) -> Result<(), PushError> {
    let too_long = PushError::ItemTooLong {
        size_bytes: item_size_bytes,
    };
    let opcode = push_opcode_for(item_size_bytes).ok_or(too_long)?;
    output.push(opcode);
    match opcode {
        OP_PUSHDATA1 => {
            let size = u8::try_from(item_size_bytes).map_err(|_| too_long)?;
            output.push(size);
        }
        OP_PUSHDATA2 => {
            let size = u16::try_from(item_size_bytes).map_err(|_| too_long)?;
            output.extend_from_slice(&size.to_le_bytes());
        }
        _ => {}
    }
    Ok(())
}

/// Appends the push of `item`.
#[cfg(test)]
fn append_push(item: &[u8], output: &mut Vec<u8>) -> Result<(), PushError> {
    append_push_opcode(item.len(), output)?;
    output.extend_from_slice(item);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pushed(items: &[&[u8]]) -> Vec<u8> {
        let mut script = Vec::new();
        for item in items {
            append_push(item, &mut script).unwrap();
        }
        script
    }

    #[test]
    fn passing_signature_and_key_script_splits_into_its_two_items() {
        let signature = [0x30; 72];
        let key = [0x02; 33];
        let script = pushed(&[&signature, &key]);
        assert_eq!(count_canonical_pushes(&script), Some(2));
        let items: Vec<&[u8]> = canonical_push_items(&script).collect();
        assert_eq!(items, vec![&signature[..], &key[..]]);
    }

    #[test]
    fn inverse_items_of_every_length_class_rebuild_the_script() {
        let lengths = [0, 1, 75, 76, 255, 256, 520, MAX_PUSHDATA2_SIZE_BYTES];
        for length in lengths {
            let item = vec![0x5a; length];
            let script = pushed(&[&item, b"x"]);
            let mut rebuilt = Vec::new();
            for found in canonical_push_items(&script) {
                append_push(found, &mut rebuilt).unwrap();
            }
            assert_eq!(rebuilt, script, "length {length}");
        }
    }

    #[test]
    fn neutral_longer_forms_and_non_push_opcodes_are_not_canonical() {
        let pushdata1_for_short_item = [OP_PUSHDATA1, 0x01, 0xaa];
        let pushdata2_for_short_item = [OP_PUSHDATA2, 0x01, 0x00, 0xaa];
        let op_1 = [0x51];
        let pushdata4 = [0x4e, 0x01, 0x00, 0x00, 0x00, 0xaa];
        let truncated_push = [0x05, 0xaa];
        for script in [
            &pushdata1_for_short_item[..],
            &pushdata2_for_short_item[..],
            &op_1[..],
            &pushdata4[..],
            &truncated_push[..],
            &[][..],
        ] {
            assert_eq!(count_canonical_pushes(script), None, "{script:?}");
        }
    }

    #[test]
    fn breaking_item_longer_than_pushdata2_is_refused() {
        let item = vec![0; MAX_PUSHDATA2_SIZE_BYTES + 1];
        assert_eq!(
            append_push(&item, &mut Vec::new()),
            Err(PushError::ItemTooLong {
                size_bytes: MAX_PUSHDATA2_SIZE_BYTES + 1
            })
        );
    }

    #[test]
    fn derived_nested_segwit_script_is_one_push_of_22_bytes() {
        let redeem_script = [[0x00, 0x14].as_slice(), &[0x77; 20]].concat();
        let script = pushed(&[&redeem_script]);
        assert_eq!(script.first(), Some(&0x16));
        assert_eq!(count_canonical_pushes(&script), Some(1));
    }
}
