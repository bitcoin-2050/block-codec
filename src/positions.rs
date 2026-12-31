// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! For who keeps the whole chain: the txids of earlier blocks, replaced by a position.
//!
//! A packed block still holds 32 bytes for each input that spends an earlier block. If you keep
//! a table of the txids of the chain ([`TxidTable`]), each txid is written once, and an input
//! only says where it is: how many blocks below, and at which place in that block. That is a few
//! bytes in place of 32. Do not forget to count the table: 32 bytes for each transaction.
//!
//! 1. [`external_txids_of`] lists the txids a packed block still holds, and you find where each
//!    transaction is;
//! 2. [`position_external_txids`] gives the **positioned** block, smaller;
//! 3. [`restore_external_txids`] gives the packed block back.
//!
//! In a positioned block, the stream of txids holds their checksum (XXH64, seed 0, little-endian),
//! then references, one for each input that spends an earlier block, in the same order:
//!
//! ```text
//! height gap (LEB128, 1 or more) | rank (little-endian)
//! 0 | txid (32 bytes)               no position known: the txid itself
//! ```
//!
//! The first transaction of a block has rank 0. A rank takes as many bytes as the highest one of its block needs: one byte up
//! to 256 transactions, two up to 65,536. Every gap and rank is checked against the table, and the references are counted: no
//! more than the inputs a block can hold.
//!
//! # Example
//!
//! ```
//! use std::collections::HashMap;
//!
//! use bitcoin2050_block_codec::positions::{
//!     ExternalPosition, ExternalReference, PositionError, TxidTable, external_txids_of,
//!     position_external_txids, restore_external_txids,
//! };
//!
//! /// The txids of the chain: those of a block at its height, in the order of the block.
//! struct Txids(Vec<Vec<[u8; 32]>>);
//!
//! impl TxidTable for Txids {
//!     fn transaction_count(&self, height: u32) -> Option<u32> {
//!         u32::try_from(self.0.get(usize::try_from(height).ok()?)?.len()).ok()
//!     }
//!
//!     fn txid(&self, height: u32, rank: u32) -> Option<[u8; 32]> {
//!         let block = self.0.get(usize::try_from(height).ok()?)?;
//!         block.get(usize::try_from(rank).ok()?).copied()
//!     }
//! }
//!
//! /// `packed`, the block at `height`, made smaller. `places` gives the height and the rank of each txid of the table.
//! fn make_smaller(
//!     packed: &[u8],
//!     height: u32,
//!     table: &Txids,
//!     places: &HashMap<[u8; 32], (u32, u32)>,
//! ) -> Result<Vec<u8>, PositionError> {
//!     let mut references = Vec::new();
//!     for txid in external_txids_of(packed)? {
//!         references.push(match places.get(&txid) {
//!             Some((created_at, rank)) => ExternalReference::Position(ExternalPosition {
//!                 height_gap: height - created_at,
//!                 rank: *rank,
//!             }),
//!             None => ExternalReference::Verbatim,
//!         });
//!     }
//!     let positioned = position_external_txids(packed, height, &references, table)?;
//!     assert_eq!(restore_external_txids(&positioned, height, table)?, packed);
//!     Ok(positioned)
//! }
//! ```
//!
//! # A table that changed
//!
//! Restore a block with the table it was written with. When the chain changes branch, or when the
//! table is damaged, a position can name another transaction: the checksum catches it. It is made
//! against such accidents, not against someone who chooses the txids. If you do not trust the bytes
//! or the table, compare the Merkle root of the block you get with its header.

use std::fmt;

use bitcoin2050_compact_encoding::{
    ContainerError, Leb128Error, leb128_size_bytes, open_container, read_leb128, write_container,
    write_leb128,
};
use bitcoin2050_primitives::ByteReader;
use bitcoin2050_primitives::constants::MIN_INPUT_SIZE_BYTES;
use twox_hash::XxHash64;

use crate::format::{
    BLOCK_STREAM_COUNT, MAX_BLOCK_SIZE_BYTES, PACKED_FORMAT_VERSION, TXID_SIZE_BYTES,
};
use crate::sizes::size_as_u64;

/// First byte of a positioned block.
pub const POSITIONED_FORMAT_VERSION: u8 = 2;
/// The gap that announces a verbatim txid: no block is its own predecessor.
const VERBATIM_GAP: u64 = 0;
/// The most txids a block's txid stream can hold: one per input, at most as many inputs
/// as the largest block has room for.
pub const MAX_EXTERNAL_TXIDS: usize = MAX_BLOCK_SIZE_BYTES / MIN_INPUT_SIZE_BYTES;
/// Bytes of the widest rank: a transaction count is a `u32`.
const MAX_RANK_WIDTH_BYTES: usize = 4;
/// Room made for a reference: a gap of one byte, a rank of two.
const USUAL_REFERENCE_SIZE_BYTES: usize = 3;
/// Position of the txid stream in a packed block.
const TXID_STREAM_POSITION: usize = 2;
/// The checksum of the txids, before the references.
const CHECKSUM_SIZE_BYTES: usize = 8;
const CHECKSUM_SEED: u64 = 0;
/// The streams of a block, borrowed from its bytes.
type BlockStreams<'block> = [&'block [u8]; BLOCK_STREAM_COUNT];

/// Where the transaction an input spends from was created: `height_gap` blocks below the
/// spending block, at `rank` in its block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalPosition {
    /// The spending block's height minus the creating block's: at least 1.
    pub height_gap: u32,
    /// The creating transaction's position in its block, from 0.
    pub rank: u32,
}

/// How an input spending another block refers to its transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalReference {
    /// By position.
    Position(ExternalPosition),
    /// By its txid, written in full: no position is known.
    Verbatim,
}

/// The txids of the chain, that you keep.
pub trait TxidTable {
    /// The number of transactions of the block at `height`, `None` when unknown.
    fn transaction_count(&self, height: u32) -> Option<u32>;
    /// The txid at `rank` in the block at `height`, `None` when unknown.
    fn txid(&self, height: u32, rank: u32) -> Option<[u8; 32]>;
}

/// Why a block could not be positioned or restored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PositionError {
    /// The streams of the block cannot be told apart.
    Container(ContainerError),
    /// The txid stream is not a whole number of txids.
    TxidStreamNotWhole {
        /// Its length.
        length_bytes: usize,
    },
    /// The references do not match the txids one for one.
    ReferenceCountMismatch {
        /// Txids of the stream.
        txids: usize,
        /// References given.
        references: usize,
    },
    /// A position given names another txid than the one it replaces.
    PositionMismatch {
        /// The input's place among those spending other blocks.
        reference_index: usize,
    },
    /// A gap or a rank cannot be read.
    Leb128(Leb128Error),
    /// A gap points below the genesis block.
    GapOutOfRange {
        /// The gap read.
        height_gap: u64,
        /// The spending block's height.
        block_height: u32,
    },
    /// The table does not know the creating block.
    UnknownHeight {
        /// The creating height.
        height: u32,
    },
    /// A rank at or above its block's transaction count.
    RankOutOfRange {
        /// The creating height.
        height: u32,
        /// The rank read.
        rank: u32,
        /// The block's transaction count.
        transaction_count: u32,
    },
    /// The table has no txid at a rank below the transaction count of the block.
    UnknownTransaction {
        /// The creating height.
        height: u32,
        /// The rank.
        rank: u32,
    },
    /// The stream ends inside a reference, or inside the checksum before them.
    ReferenceTruncated,
    /// The table gives other txids than those of the block: it is not the one the block was written
    /// with, or one of the two is damaged.
    TxidsChecksumMismatch {
        /// The checksum of the block.
        stored: u64,
        /// The checksum of the txids found.
        computed: u64,
    },
    /// More references than a block can have inputs.
    TooManyReferences,
}

impl fmt::Display for PositionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PositionError::Container(error) => write!(formatter, "{error}"),
            PositionError::TxidStreamNotWhole { length_bytes } => {
                write!(
                    formatter,
                    "txids in {length_bytes} bytes, not a multiple of 32"
                )
            }
            PositionError::ReferenceCountMismatch { txids, references } => {
                write!(formatter, "{references} references given for {txids} txids")
            }
            PositionError::PositionMismatch { reference_index } => {
                write!(formatter, "reference {reference_index} names another txid")
            }
            PositionError::Leb128(error) => write!(formatter, "{error}"),
            PositionError::GapOutOfRange {
                height_gap,
                block_height,
            } => write!(
                formatter,
                "no block is {height_gap} blocks below the height {block_height}"
            ),
            PositionError::UnknownHeight { height } => {
                write!(
                    formatter,
                    "the table does not know the block at height {height}"
                )
            }
            PositionError::RankOutOfRange {
                height,
                rank,
                transaction_count,
            } => write!(
                formatter,
                "transaction {rank} of the {transaction_count} at height {height}"
            ),
            PositionError::UnknownTransaction { height, rank } => write!(
                formatter,
                "the table has no txid for transaction {rank} at height {height}"
            ),
            PositionError::ReferenceTruncated => formatter.write_str("a reference ends early"),
            PositionError::TxidsChecksumMismatch { stored, computed } => write!(
                formatter,
                "the table gives other txids than those of the block: checksum {computed:016x}, not {stored:016x}"
            ),
            PositionError::TooManyReferences => write!(
                formatter,
                "more than {MAX_EXTERNAL_TXIDS} references, the most inputs of a block"
            ),
        }
    }
}

impl std::error::Error for PositionError {}

/// Bytes a rank takes in a block of `transaction_count` transactions: what the highest one needs, the count less one.
#[must_use]
pub fn rank_width_bytes(transaction_count: u32) -> usize {
    let highest_rank = transaction_count.saturating_sub(1);
    let significant_bits = u32::BITS - highest_rank.leading_zeros();
    let width =
        usize::try_from(significant_bits.div_ceil(u8::BITS)).unwrap_or(MAX_RANK_WIDTH_BYTES);
    width.max(1)
}

/// The txids of the inputs of a packed block that spend earlier blocks, in order.
///
/// # Errors
///
/// [`PositionError::Container`] or [`PositionError::TxidStreamNotWhole`].
pub fn external_txids_of(packed_block: &[u8]) -> Result<Vec<[u8; 32]>, PositionError> {
    let streams = open_streams(packed_block, PACKED_FORMAT_VERSION)?;
    Ok(whole_txids(txid_stream_of(&streams))?.to_vec())
}

fn open_streams(block: &[u8], format_version: u8) -> Result<BlockStreams<'_>, PositionError> {
    open_container(block, format_version).map_err(PositionError::Container)
}

/// The stream of txids, or of the references that replace them.
fn txid_stream_of<'block>(streams: &BlockStreams<'block>) -> &'block [u8] {
    streams
        .get(TXID_STREAM_POSITION)
        .copied()
        .unwrap_or_default()
}

/// The container of `streams` with `txid_stream` in place of theirs.
fn write_with_txid_stream(
    format_version: u8,
    streams: BlockStreams<'_>,
    txid_stream: &[u8],
) -> Vec<u8> {
    let mut replaced = streams;
    if let Some(stream) = replaced.get_mut(TXID_STREAM_POSITION) {
        *stream = txid_stream;
    }
    write_container(format_version, &replaced)
}

fn whole_txids(txid_stream: &[u8]) -> Result<&[[u8; TXID_SIZE_BYTES]], PositionError> {
    let (txids, rest) = txid_stream.as_chunks::<TXID_SIZE_BYTES>();
    if !rest.is_empty() {
        return Err(PositionError::TxidStreamNotWhole {
            length_bytes: txid_stream.len(),
        });
    }
    Ok(txids)
}

/// The positioned form of a packed block, with one reference for each txid of
/// [`external_txids_of`]. Each is checked against the table, so that the same table always restores
/// the same block.
///
/// # Errors
///
/// Any [`PositionError`]: a damaged block, references that do not match its txids, a position
/// where the table has another txid.
pub fn position_external_txids(
    packed_block: &[u8],
    block_height: u32,
    references: &[ExternalReference],
    table: &dyn TxidTable,
) -> Result<Vec<u8>, PositionError> {
    let streams = open_streams(packed_block, PACKED_FORMAT_VERSION)?;
    let txids = whole_txids(txid_stream_of(&streams))?;
    if txids.len() != references.len() {
        return Err(PositionError::ReferenceCountMismatch {
            txids: txids.len(),
            references: references.len(),
        });
    }
    let mut reference_stream =
        Vec::with_capacity(CHECKSUM_SIZE_BYTES + references.len() * USUAL_REFERENCE_SIZE_BYTES);
    let checksum = checksum_of(txid_stream_of(&streams));
    reference_stream.extend_from_slice(&checksum.to_le_bytes());
    for (reference_index, (txid, reference)) in txids.iter().zip(references).enumerate() {
        let resolved =
            write_reference(&mut reference_stream, txid, *reference, block_height, table)?;
        if resolved != *txid {
            return Err(PositionError::PositionMismatch { reference_index });
        }
    }
    Ok(write_with_txid_stream(
        POSITIONED_FORMAT_VERSION,
        streams,
        &reference_stream,
    ))
}

fn checksum_of(txid_stream: &[u8]) -> u64 {
    XxHash64::oneshot(CHECKSUM_SEED, txid_stream)
}

/// Writes one reference; returns the txid it resolves to.
fn write_reference(
    output: &mut Vec<u8>,
    txid: &[u8; 32],
    reference: ExternalReference,
    block_height: u32,
    table: &dyn TxidTable,
) -> Result<[u8; 32], PositionError> {
    let ExternalReference::Position(position) = reference else {
        write_leb128(output, VERBATIM_GAP);
        output.extend_from_slice(txid);
        return Ok(*txid);
    };
    let (height, transaction_count) =
        creating_block(u64::from(position.height_gap), block_height, table)?;
    write_leb128(output, u64::from(position.height_gap));
    let width = rank_width_bytes(transaction_count);
    let rank_bytes = position.rank.to_le_bytes();
    output.extend_from_slice(rank_bytes.get(..width).unwrap_or(&rank_bytes));
    resolve(height, position.rank, transaction_count, table)
}

/// The creating height of a gap, and its block's transaction count.
fn creating_block(
    height_gap: u64,
    block_height: u32,
    table: &dyn TxidTable,
) -> Result<(u32, u32), PositionError> {
    let out_of_range = PositionError::GapOutOfRange {
        height_gap,
        block_height,
    };
    let gap = u32::try_from(height_gap).map_err(|_| out_of_range.clone())?;
    if gap == 0 {
        return Err(out_of_range);
    }
    let height = block_height.checked_sub(gap).ok_or(out_of_range)?;
    let transaction_count = table
        .transaction_count(height)
        .ok_or(PositionError::UnknownHeight { height })?;
    Ok((height, transaction_count))
}

fn resolve(
    height: u32,
    rank: u32,
    transaction_count: u32,
    table: &dyn TxidTable,
) -> Result<[u8; 32], PositionError> {
    if rank >= transaction_count {
        return Err(PositionError::RankOutOfRange {
            height,
            rank,
            transaction_count,
        });
    }
    table
        .txid(height, rank)
        .ok_or(PositionError::UnknownTransaction { height, rank })
}

/// The packed block a positioned one stands for, every reference resolved.
///
/// # Errors
///
/// Any [`PositionError`]: a damaged block, a reference the table cannot resolve, or a table that
/// gives other txids than the one the block was written with.
pub fn restore_external_txids(
    positioned_block: &[u8],
    block_height: u32,
    table: &dyn TxidTable,
) -> Result<Vec<u8>, PositionError> {
    let streams = open_streams(positioned_block, POSITIONED_FORMAT_VERSION)?;
    let (checksum, reference_stream) = txid_stream_of(&streams)
        .split_first_chunk::<CHECKSUM_SIZE_BYTES>()
        .ok_or(PositionError::ReferenceTruncated)?;
    let txid_stream = resolve_references(reference_stream, block_height, table)?;
    let stored = u64::from_le_bytes(*checksum);
    let computed = checksum_of(&txid_stream);
    if stored != computed {
        return Err(PositionError::TxidsChecksumMismatch { stored, computed });
    }
    Ok(write_with_txid_stream(
        PACKED_FORMAT_VERSION,
        streams,
        &txid_stream,
    ))
}

/// The txid stream of a reference stream, bounded before it grows.
fn resolve_references(
    reference_stream: &[u8],
    block_height: u32,
    table: &dyn TxidTable,
) -> Result<Vec<u8>, PositionError> {
    let mut reader = ByteReader::new(reference_stream);
    let mut txid_stream = Vec::new();
    let mut reference_count = 0_usize;
    while reader.unread_byte_count() > 0 {
        reference_count += 1;
        if reference_count > MAX_EXTERNAL_TXIDS {
            return Err(PositionError::TooManyReferences);
        }
        let txid = read_reference(&mut reader, block_height, table)?;
        txid_stream.extend_from_slice(&txid);
    }
    Ok(txid_stream)
}

fn read_reference(
    reader: &mut ByteReader<'_>,
    block_height: u32,
    table: &dyn TxidTable,
) -> Result<[u8; 32], PositionError> {
    let height_gap = read_leb128(reader).map_err(PositionError::Leb128)?;
    if height_gap == VERBATIM_GAP {
        return reader
            .read_array::<TXID_SIZE_BYTES>()
            .map_err(|_| PositionError::ReferenceTruncated);
    }
    let (height, transaction_count) = creating_block(height_gap, block_height, table)?;
    let width = rank_width_bytes(transaction_count);
    let rank_bytes = reader
        .read_bytes(width)
        .map_err(|_| PositionError::ReferenceTruncated)?;
    let mut rank_le = [0_u8; MAX_RANK_WIDTH_BYTES];
    for (target, byte) in rank_le.iter_mut().zip(rank_bytes) {
        *target = *byte;
    }
    let rank = u32::from_le_bytes(rank_le);
    resolve(height, rank, transaction_count, table)
}

/// Bytes a reference takes, in place of a txid of 32 bytes.
#[must_use]
pub fn reference_size_bytes(reference: ExternalReference, transaction_count: u32) -> u64 {
    match reference {
        ExternalReference::Verbatim => size_as_u64(1 + TXID_SIZE_BYTES),
        ExternalReference::Position(position) => {
            let gap_size_bytes = leb128_size_bytes(u64::from(position.height_gap));
            size_as_u64(gap_size_bytes + rank_width_bytes(transaction_count))
        }
    }
}
