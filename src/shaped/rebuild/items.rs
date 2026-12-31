// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Witnesses and input scripts that no form of their own holds: rebuilt item by item.

use super::cursors::Cursors;
use super::signatures::write_signature;
use super::{Rebuilder, offset_of};
use crate::shaped::error::{Rebuilt, ShapeError, past_the_end, refused};
use crate::shaped::shape_codes::{InputScriptForm, ItemForm, USUAL_SIGHASH};
use crate::shaped::signature_numbers::NumberSizes;
use crate::shaped::window::{in_memory, put, read, window};

/// Largest item pushed by its size alone (`0x01` to `0x4b`), then after `OP_PUSHDATA1` and
/// `OP_PUSHDATA2`.
const MAX_DIRECT_PUSH_SIZE_BYTES: u32 = 75;
const MAX_PUSHDATA1_SIZE_BYTES: u32 = 0xff;
const MAX_PUSHDATA2_SIZE_BYTES: u32 = 0xffff;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
/// The largest size a transaction writes on one byte.
const MAX_SINGLE_BYTE_SIZE: u32 = 0xfc;
/// What is copied at once of a script or an item: most are shorter.
const SHORT_COPY_SIZE_BYTES: usize = 32;
/// The tags, the sizes and the sighash of a signature, around its numbers.
const SIGNATURE_FRAMING_SIZE_BYTES: usize = 7;

/// Whether an item is in a witness, after its size, or in a script, after the opcode that pushes it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ItemPlace {
    Witness,
    Push,
}

impl Rebuilder<'_, '_> {
    /// Copies a script or an item that matches no template.
    #[inline(always)]
    pub(super) fn copy_verbatim(
        &mut self,
        position: u32,
        size_bytes: u32,
        cursors: &mut Cursors,
    ) -> Rebuilt<u32> {
        let start = cursors.next_verbatim(size_bytes)?;
        if in_memory(size_bytes) <= SHORT_COPY_SIZE_BYTES {
            let bytes = read::<SHORT_COPY_SIZE_BYTES>(self.buffers.decoded, start)?;
            put(window(self.block, position)?, 0, bytes);
            return Ok(position + size_bytes);
        }
        self.lent().copy_long(position, start, size_bytes)
    }

    #[inline(never)]
    fn copy_long(self, position: u32, start: u32, size_bytes: u32) -> Rebuilt<u32> {
        let source_start = in_memory(start);
        let source = source_start..source_start.saturating_add(in_memory(size_bytes));
        let bytes = self.buffers.decoded.get(source);
        let end = position
            .checked_add(size_bytes)
            .filter(|end| *end <= self.block_size_bytes)
            .ok_or_else(past_the_end)?;
        let target = self.block.get_mut(in_memory(position)..in_memory(end));
        let (Some(bytes), Some(target)) = (bytes, target) else {
            return Err(past_the_end());
        };
        target.copy_from_slice(bytes);
        Ok(end)
    }

    #[inline(never)]
    pub(super) fn rebuild_witness_items(
        mut self,
        position: u32,
        mut cursors: Cursors,
    ) -> Rebuilt<(u32, Cursors)> {
        let item_count = cursors.next_count(self.buffers)?;
        let mut end = self.write_size(position, item_count)?;
        for _ in 0..item_count {
            end = self.rebuild_item(end, ItemPlace::Witness, &mut cursors)?;
        }
        Ok((end, cursors))
    }

    #[inline(never)]
    pub(super) fn rebuild_other_script(
        mut self,
        position: u32,
        form: InputScriptForm,
        mut cursors: Cursors,
    ) -> Rebuilt<(u32, Cursors)> {
        let end = match form {
            InputScriptForm::KeyHashProgram => {
                let hash = cursors.next_short_hash(self.buffers)?;
                let window = window(self.block, position)?;
                // The size of the script, the push of 22 bytes, `OP_0` and the push of the hash.
                put(window, 0, &[23, 22, 0, 20]);
                put(window, 4, hash);
                position + 24
            }
            InputScriptForm::Pushes => self.rebuild_pushes(position, &mut cursors)?,
            InputScriptForm::Verbatim => {
                let size_bytes = cursors.next_size(self.buffers)?;
                let script_start = self.write_size(position, size_bytes)?;
                self.copy_verbatim(script_start, size_bytes, &mut cursors)?
            }
            // Written where they are read: they never come here.
            InputScriptForm::Empty
            | InputScriptForm::SignatureAndKey
            | InputScriptForm::ShortSignatureAndKey => position,
        };
        Ok((end, cursors))
    }

    /// The pushes of a script, after its size: known at the end, it takes one byte nearly always, and
    /// the script moves when it takes more.
    fn rebuild_pushes(&mut self, position: u32, cursors: &mut Cursors) -> Rebuilt<u32> {
        let push_count = cursors.next_count(self.buffers)?;
        let script_start = position + 1;
        let mut end = script_start;
        for _ in 0..push_count {
            end = self.rebuild_item(end, ItemPlace::Push, cursors)?;
        }
        let size_bytes = end - script_start;
        if size_bytes <= MAX_SINGLE_BYTE_SIZE {
            return self.write_size(position, size_bytes).map(|_| end);
        }
        let moved_start = if size_bytes <= MAX_PUSHDATA2_SIZE_BYTES {
            position + 3
        } else {
            position + 5
        };
        let moved_end = moved_start + size_bytes;
        if moved_end > self.block_size_bytes {
            return Err(past_the_end());
        }
        let script = in_memory(script_start)..in_memory(end);
        self.block.copy_within(script, in_memory(moved_start));
        self.write_size(position, size_bytes)?;
        Ok(moved_end)
    }

    #[inline(always)]
    fn rebuild_item(
        &mut self,
        position: u32,
        place: ItemPlace,
        cursors: &mut Cursors,
    ) -> Rebuilt<u32> {
        let code = cursors.next_code(self.buffers)?;
        let form =
            ItemForm::from_code(code).ok_or_else(|| refused(ShapeError::UnknownCode { code }))?;
        if form == ItemForm::Verbatim {
            let size_bytes = cursors.next_size(self.buffers)?;
            let item_start = match place {
                ItemPlace::Witness => self.write_size(position, size_bytes)?,
                ItemPlace::Push => self.write_push_opcode(position, size_bytes)?,
            };
            return self.copy_verbatim(item_start, size_bytes, cursors);
        }
        self.write_known_item(position, form, cursors)
    }

    /// The opcode that pushes `size_bytes`, and the size when the opcode does not hold it.
    fn write_push_opcode(&mut self, position: u32, size_bytes: u32) -> Rebuilt<u32> {
        let window = window(self.block, position)?;
        let [low_byte, high_byte, _, _] = size_bytes.to_le_bytes();
        if size_bytes <= MAX_DIRECT_PUSH_SIZE_BYTES {
            put(window, 0, &[low_byte]);
            return Ok(position + 1);
        }
        if size_bytes <= MAX_PUSHDATA1_SIZE_BYTES {
            put(window, 0, &[OP_PUSHDATA1, low_byte]);
            return Ok(position + 2);
        }
        if size_bytes <= MAX_PUSHDATA2_SIZE_BYTES {
            put(window, 0, &[OP_PUSHDATA2, low_byte, high_byte]);
            return Ok(position + 3);
        }
        Err(refused(ShapeError::PushTooLong { size_bytes }))
    }

    /// An item of 75 bytes at most, after its size on one byte: the same in a witness and in a push.
    #[inline(always)]
    fn write_known_item(
        &mut self,
        position: u32,
        form: ItemForm,
        cursors: &mut Cursors,
    ) -> Rebuilt<u32> {
        let end = match form {
            ItemForm::Signature => {
                let numbers = cursors.next_numbers(self.buffers)?;
                let window = window(self.block, position)?;
                write_signature(window, 0, numbers, NumberSizes::Full, USUAL_SIGHASH)
            }
            ItemForm::ShortSignature => {
                let numbers = cursors.next_numbers(self.buffers)?;
                let window = window(self.block, position)?;
                write_signature(window, 0, numbers, NumberSizes::Short, USUAL_SIGHASH)
            }
            ItemForm::SignatureWithSighash => {
                let numbers = cursors.next_numbers(self.buffers)?;
                let sighash = cursors.next_small_value(self.buffers)?;
                let window = window(self.block, position)?;
                write_signature(window, 0, numbers, NumberSizes::Full, sighash)
            }
            ItemForm::FramedSignature => self.write_framed_signature(position, cursors)?,
            ItemForm::CompressedKey => {
                let (x_coordinate, is_odd) = cursors.next_key(self.buffers)?;
                self.write_after(position, [33, 2 + is_odd], x_coordinate, 32)?
            }
            ItemForm::Schnorr => {
                let signature = cursors.next_numbers(self.buffers)?;
                self.write_after(position, [64], signature, 64)?
            }
            ItemForm::SchnorrWithSighash => {
                let signature = cursors.next_numbers(self.buffers)?;
                let sighash = cursors.next_small_value(self.buffers)?;
                let sighash_position = self.write_after(position, [65], signature, 64)?;
                put(window(self.block, position)?, sighash_position, &[sighash]);
                sighash_position + 1
            }
            ItemForm::Empty => self.write_after(position, [0], &[], 0)?,
            ItemForm::KeyHashProgram => {
                let hash = cursors.next_short_hash(self.buffers)?;
                self.write_after(position, [22, 0, 20], hash, 20)?
            }
            ItemForm::ScriptHashProgram => {
                let hash = cursors.next_long_hash(self.buffers)?;
                self.write_after(position, [34, 0, 32], hash, 32)?
            }
            // Its size is not known beforehand: the caller writes it.
            ItemForm::Verbatim => 0,
        };
        Ok(position + offset_of(end))
    }

    /// Writes `before`, then `bytes`, of which the first `size_bytes` count; gives where they end.
    #[inline(always)]
    fn write_after<const BEFORE: usize, const SIZE: usize>(
        &mut self,
        position: u32,
        before: [u8; BEFORE],
        bytes: &[u8; SIZE],
        size_bytes: usize,
    ) -> Rebuilt<usize> {
        let window = window(self.block, position)?;
        put(window, 0, &before);
        put(window, BEFORE, bytes);
        Ok(BEFORE + size_bytes)
    }

    /// A signature that DER would write otherwise, or with a very short number: stored with its sizes.
    fn write_framed_signature(&mut self, position: u32, cursors: &mut Cursors) -> Rebuilt<usize> {
        let r_size = cursors.next_small_value(self.buffers)?;
        let s_size = cursors.next_small_value(self.buffers)?;
        let sighash = cursors.next_small_value(self.buffers)?;
        let numbers_size = usize::from(r_size) + usize::from(s_size);
        let size_bytes = SIGNATURE_FRAMING_SIZE_BYTES + numbers_size;
        let too_long = || refused(ShapeError::SignatureTooLong { size_bytes });
        if size_bytes > in_memory(MAX_DIRECT_PUSH_SIZE_BYTES) {
            return Err(too_long());
        }
        let stored = cursors.next_number_bytes(self.buffers, offset_of(numbers_size))?;
        let (numbers, _) = stored.split_at_checked(numbers_size).ok_or_else(too_long)?;
        let (r_value, s_value) = numbers
            .split_at_checked(usize::from(r_size))
            .ok_or_else(too_long)?;
        let size = u8::try_from(size_bytes).map_err(|_| too_long())?;
        let parts: [&[u8]; 5] = [
            &[size, 0x30, size - 3, 0x02, r_size],
            r_value,
            &[0x02, s_size],
            s_value,
            &[sighash],
        ];
        let window = window(self.block, position)?;
        let bytes = parts.into_iter().flatten();
        for (slot, byte) in window.iter_mut().zip(bytes) {
            *slot = *byte;
        }
        Ok(1 + size_bytes)
    }
}
