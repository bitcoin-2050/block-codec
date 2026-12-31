// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! How the streams lie one after the other, in the two buffers they are read from.

use super::error::ShapedStream;

/// How many streams there are.
pub(crate) const STREAM_COUNT: usize = 16;
/// The first streams, those stored as they are.
pub(crate) const UNCOMPRESSED_STREAM_COUNT: usize = 10;
/// What follows the last stream of each buffer: a value is read by a copy of a fixed size, that may
/// go past the end of its stream. The longest is that of a signature and eight bytes.
pub(crate) const READ_SLACK_BYTES: usize = 72;

/// Every stream, in the order written.
#[cfg(test)]
pub(crate) const STREAMS: [ShapedStream; STREAM_COUNT] = [
    ShapedStream::Header,
    ShapedStream::Txids,
    ShapedStream::ShortHashes,
    ShapedStream::LongHashes,
    ShapedStream::PublicKeys,
    ShapedStream::Signatures,
    ShapedStream::Flags,
    ShapedStream::Amounts,
    ShapedStream::ShapeNumbers,
    ShapedStream::OutputIndexes,
    ShapedStream::SharedShapes,
    ShapedStream::SingleShapes,
    ShapedStream::Distances,
    ShapedStream::Sizes,
    ShapedStream::WideValues,
    ShapedStream::Verbatim,
];

/// The size of each stream, in bytes, in the order written.
pub(crate) type StreamSizes = [usize; STREAM_COUNT];

/// A block packed by its shapes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ShapedBlock {
    pub(crate) sizes: StreamSizes,
    /// The streams stored as they are, one after the other.
    pub(crate) uncompressed: Vec<u8>,
    /// The others but the last.
    pub(crate) codes: Vec<u8>,
    /// The last one: what matches no template. It is compressed apart, for it looks like nothing else.
    pub(crate) verbatim: Vec<u8>,
}

impl ShapedBlock {
    /// Bytes of the streams, before any compression.
    pub(crate) fn size_bytes(&self) -> usize {
        self.uncompressed.len() + self.codes.len() + self.verbatim.len()
    }
}

/// Where each stream starts and ends in its buffer. Positions are held on 32 bits: no stream is
/// longer than a block, and adding a size known beforehand to a position never wraps.
pub(crate) struct StreamPlaces {
    starts: [u32; STREAM_COUNT],
    ends: [u32; STREAM_COUNT],
}

impl StreamPlaces {
    /// `None` when a stream ends beyond 32 bits: no block is that large.
    pub(crate) fn from_sizes(sizes: &StreamSizes) -> Option<StreamPlaces> {
        let mut places = StreamPlaces {
            starts: [0; STREAM_COUNT],
            ends: [0; STREAM_COUNT],
        };
        let mut position = 0_u32;
        let slots = places.starts.iter_mut().zip(&mut places.ends);
        for (index, ((start, end), size)) in slots.zip(sizes).enumerate() {
            if index == UNCOMPRESSED_STREAM_COUNT {
                position = 0;
            }
            *start = position;
            position = position.checked_add(u32::try_from(*size).ok()?)?;
            *end = position;
        }
        Some(places)
    }

    pub(crate) fn start_of(&self, stream: ShapedStream) -> u32 {
        self.starts
            .get(usize::from(stream as u8))
            .copied()
            .unwrap_or_default()
    }

    pub(crate) fn end_of(&self, stream: ShapedStream) -> u32 {
        self.ends
            .get(usize::from(stream as u8))
            .copied()
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_each_stream_is_at_the_place_its_number_says() {
        for (index, stream) in STREAMS.into_iter().enumerate() {
            assert_eq!(usize::from(stream as u8), index, "{stream:?}");
        }
    }

    #[test]
    fn passing_the_streams_of_each_buffer_follow_one_another() {
        let mut sizes = [3; STREAM_COUNT];
        sizes[UNCOMPRESSED_STREAM_COUNT] = 5;
        let places = StreamPlaces::from_sizes(&sizes).unwrap();
        assert_eq!(places.start_of(ShapedStream::Header), 0);
        assert_eq!(places.start_of(ShapedStream::OutputIndexes), 27);
        assert_eq!(places.end_of(ShapedStream::OutputIndexes), 30);
        assert_eq!(places.start_of(ShapedStream::SharedShapes), 0);
        assert_eq!(places.start_of(ShapedStream::SingleShapes), 5);
        assert_eq!(places.end_of(ShapedStream::Verbatim), 20);
    }

    #[test]
    fn breaking_streams_beyond_32_bits_have_no_place() {
        let mut sizes = [0; STREAM_COUNT];
        sizes[0] = usize::try_from(u32::MAX).unwrap();
        assert!(StreamPlaces::from_sizes(&sizes).is_some());
        sizes[1] = 1;
        assert!(StreamPlaces::from_sizes(&sizes).is_none());
    }
}
