// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Sizes in memory, as the format writes them.

/// A size in memory as a `u64`: exact on every 32- and 64-bit target.
pub(crate) fn size_as_u64(size: usize) -> u64 {
    u64::try_from(size).unwrap_or(u64::MAX)
}
