// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The form a stored block is packed in, made to be read back fast.
//!
//! Most transactions of a block look alike: the same counts, the same script templates, the same
//! kinds of signatures. All that is the **shape** of a transaction, one code for each input, output
//! and witness ([`shape_codes`]). A shape that several transactions share is written once, and each
//! of them names it with one byte.
//!
//! What differs from one transaction to the next goes to a stream of its kind ([`streams`]). Nearly
//! all of it has a fixed size, so that reading it back is a copy whose size is known beforehand:
//!
//! - a txid, a hash or a key that comes again is a distance back to where it was written first;
//! - a signature is its two numbers of 32 bytes: the bytes around them follow from them;
//! - the txid of a transaction spent in its own block is hashed again from its bytes, unless that
//!   would take too long ([`spent_in_block`]).
//!
//! `pack` and `rebuild` face each other. The first form, of [`encode_block`](crate::encode_block), is
//! smaller before zstd, and takes about three times longer to read back.

mod error;
mod in_block_txids;
mod pack;
mod rebuild;
mod repeated_values;
mod shape_codes;
mod signature_numbers;
mod spent_in_block;
mod streams;
mod window;

pub use error::{ShapeError, ShapedStream};
pub(crate) use pack::pack_block;
pub(crate) use rebuild::rebuild_block;
pub(crate) use streams::{
    READ_SLACK_BYTES, STREAM_COUNT, ShapedBlock, StreamSizes, UNCOMPRESSED_STREAM_COUNT,
};
