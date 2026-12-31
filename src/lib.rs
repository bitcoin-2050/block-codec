// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Packs a Bitcoin block into fewer bytes, and gives the exact same block back.
//!
//! A block repeats itself: script templates, the frame around each signature, the txids of its
//! own transactions. A packed block holds none of it, and what is left is sorted by kind.
//!
//! - [`store_block`] and [`read_stored_block`]: a record ready to write on disk, made to be read back
//!   fast, compressed with zstd and protected by a checksum;
//! - [`encode_block`] and [`decode_block`]: a packed form in one piece, to compress as you like. It ends
//!   a little smaller, and is longer to read back. It has no checksum: yours, or that of your compressor,
//!   is what sees a damaged byte;
//! - [`positions`]: for who keeps the whole chain, the txids of earlier blocks replaced by a
//!   position.
//!
//! What is read back may be damaged, or made to harm: a record that changed is refused with an error that says
//! why ([`error`]), and no block ever grows past [`MAX_BLOCK_SIZE_BYTES`]. No rule of Bitcoin is
//! checked: a packed block is as valid as the one it came from.
//!
//! This is not the compact block of BIP152, which peers send each other without its transactions:
//! here nothing is left out.

#![warn(missing_debug_implementations)]

mod decode;
mod encode;
mod format;
pub mod positions;
mod record;
mod script_pushes;
mod shaped;
mod shaped_record;
mod sizes;
mod stack_item;
mod stored;
mod txid;
mod txid_hash;

/// The parts of a [`BlockDecodeError`], of a [`RecordError`] and of a
/// [`PositionError`](positions::PositionError).
pub mod error {
    pub use bitcoin2050_compact_encoding::{
        AmountError, ContainerError, Leb128Error, OutputScriptKind, PayloadSizeMismatch,
        StreamReadError,
    };
    pub use bitcoin2050_zstd::error::DecodeError as ZstdError;

    pub use crate::format::BlockStream;
    pub use crate::script_pushes::PushError;
    pub use crate::shaped::{ShapeError, ShapedStream};
    pub use crate::stack_item::StackItemError;
}

/// How hard to compress: from -131,072, the fastest, to 22, the smallest. 0 is the default, 3.
pub use bitcoin2050_zstd::CompressionLevel;
pub use decode::{BlockDecodeError, decode_block};
pub use encode::{BlockEncodeError, encode_block};
pub use format::{MAX_BLOCK_SIZE_BYTES, MAX_PACKED_SIZE_BYTES, PACKED_FORMAT_VERSION};
pub use record::{BlockCompression, MAX_RECORD_SIZE_BYTES, RecordError};
pub use stored::{
    BlockLayout, SerializedReason, StoredBlock, StoredBlockError, StoredLayout, read_stored_block,
    store_block,
};

/// Compiles the examples of the README with the doctests, so that they never go stale.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExample;
