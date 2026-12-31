// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Reads and writes of a fixed size, whatever part of them counts.
//!
//! A copy whose size is known beforehand is two instructions, and one bound to compare. So a value is
//! read with the bytes that follow it, and written over the bytes after it, that the next write
//! covers. Positions are `u32`: adding a size to one cannot wrap, on 64 bits, and the compiler then
//! compares one bound instead of two.

use super::error::{Rebuilt, past_the_end};

/// What a write may touch: more than any fixed part of a transaction takes.
pub(super) const WINDOW_SIZE_BYTES: usize = 128;

/// The bytes of the block from a position on.
pub(super) type Window = [u8; WINDOW_SIZE_BYTES];

/// A position in memory. Exact on every 32- and 64-bit target.
#[inline(always)]
#[expect(
    clippy::inline_always,
    reason = "part of the reads and writes of the rebuilding loop, which must stay free of calls"
)]
pub(super) fn in_memory(position: u32) -> usize {
    usize::try_from(position).unwrap_or(usize::MAX)
}

/// The `SIZE` bytes at `position`.
#[inline(always)]
#[expect(clippy::inline_always, reason = "as `in_memory`")]
pub(super) fn read<const SIZE: usize>(bytes: &[u8], position: u32) -> Rebuilt<&[u8; SIZE]> {
    let start = in_memory(position);
    bytes
        .get(start..start.wrapping_add(SIZE))
        .and_then(<[u8]>::first_chunk::<SIZE>)
        .ok_or_else(past_the_end)
}

/// The window at `position` of a block that ends with room for one more.
#[inline(always)]
#[expect(clippy::inline_always, reason = "as `in_memory`")]
pub(super) fn window(block: &mut [u8], position: u32) -> Rebuilt<&mut Window> {
    let start = in_memory(position);
    block
        .get_mut(start..start.wrapping_add(WINDOW_SIZE_BYTES))
        .and_then(<[u8]>::first_chunk_mut::<WINDOW_SIZE_BYTES>)
        .ok_or_else(past_the_end)
}

/// Writes `bytes` at `position` of a window. Every caller stays inside, by the sizes it adds up.
#[inline(always)]
#[expect(clippy::inline_always, reason = "as `in_memory`")]
pub(super) fn put<const SIZE: usize>(window: &mut Window, position: usize, bytes: &[u8; SIZE]) {
    let slot = window
        .get_mut(position..)
        .and_then(<[u8]>::first_chunk_mut::<SIZE>);
    debug_assert!(slot.is_some(), "{SIZE} bytes at {position} of a window");
    if let Some(slot) = slot {
        *slot = *bytes;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_a_read_gives_the_bytes_at_its_position() {
        assert_eq!(read::<2>(&[1, 2, 3, 4], 2), Ok(&[3, 4]));
    }

    #[test]
    fn breaking_a_read_or_a_window_past_the_end_is_refused() {
        let mut bytes = [0; WINDOW_SIZE_BYTES];
        for position in [1, u32::MAX] {
            let refused = Err(past_the_end());
            assert_eq!(read::<WINDOW_SIZE_BYTES>(&bytes, position), refused);
            assert_eq!(window(&mut bytes, position), Err(past_the_end()));
        }
        assert_eq!(window(&mut bytes, 0), Ok(&mut [0; WINDOW_SIZE_BYTES]));
    }

    #[test]
    fn neutral_a_write_leaves_the_bytes_around_it() {
        let mut bytes = [7; WINDOW_SIZE_BYTES];
        put(&mut bytes, 3, &[1, 2]);
        assert_eq!(bytes[..6], [7, 7, 7, 1, 2, 7]);
    }
}
