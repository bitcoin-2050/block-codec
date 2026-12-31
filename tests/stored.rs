// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Stored blocks: read back exactly from every form, never read as another block when damaged.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

mod support;

use bitcoin2050_block_codec::error::ContainerError;
use bitcoin2050_block_codec::{
    BlockCompression, BlockDecodeError, BlockEncodeError, BlockLayout, CompressionLevel,
    MAX_BLOCK_SIZE_BYTES, MAX_RECORD_SIZE_BYTES, PACKED_FORMAT_VERSION, RecordError,
    SerializedReason, StoredBlock, StoredBlockError, StoredLayout, encode_block, read_stored_block,
    store_block,
};
use bitcoin2050_primitives::{
    Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid,
    Witness,
};
use support::{
    GATE_SEED, SeededRandom, block_413567, block_965001, generated_block, leb128, serialized,
    test_file,
};
use twox_hash::XxHash64;

const LAYOUTS: [BlockLayout; 3] = [
    BlockLayout::Serialized,
    BlockLayout::PackedWhenSmaller,
    BlockLayout::Smallest,
];
const COMPRESSIONS: [BlockCompression; 3] = [
    BlockCompression::None,
    BlockCompression::Zstd(CompressionLevel::FASTEST),
    BlockCompression::Zstd(CompressionLevel::DEFAULT),
];
/// Bytes of the version, content and compression codes, then of the checksum.
const CODES_AND_CHECKSUM_BYTES: usize = 3 + 8;
/// No envelope is longer: three codes and two sizes of at most four bytes.
const LARGEST_ENVELOPE_BYTES: usize = 3 + 2 * 4;

/// A record packed and compressed, as most will be.
fn smallest_record(block_bytes: &[u8]) -> Vec<u8> {
    let compression = BlockCompression::Zstd(CompressionLevel::DEFAULT);
    store_block(block_bytes, BlockLayout::PackedWhenSmaller, compression)
        .unwrap()
        .record
}

#[test]
fn passing_real_blocks_read_back_from_every_layout_and_compression() {
    for block_bytes in [block_413567(), block_965001()] {
        for layout in LAYOUTS {
            for compression in COMPRESSIONS {
                let stored = store_block(&block_bytes, layout, compression).unwrap();
                assert_eq!(
                    read_stored_block(&stored.record).unwrap(),
                    block_bytes,
                    "{layout:?} {compression:?}"
                );
            }
        }
    }
}

#[test]
fn inverse_generated_blocks_read_back_after_compression() {
    let mut random = SeededRandom::new(GATE_SEED ^ 3);
    for _ in 0..50 {
        let transaction_count = random.below(10);
        let block_bytes = serialized(&generated_block(&mut random, transaction_count));
        let record = smallest_record(&block_bytes);
        assert_eq!(read_stored_block(&record).unwrap(), block_bytes);
    }
}

/// Each of the eight bits of each byte, in turn: a zstd frame has a few that change nothing of what
/// it holds, and those only are not seen.
#[test]
fn breaking_any_flipped_bit_never_yields_another_block() {
    let mut random = SeededRandom::new(GATE_SEED ^ 5);
    let block_bytes = serialized(&generated_block(&mut random, 2));
    for compression in COMPRESSIONS {
        let layout = BlockLayout::PackedWhenSmaller;
        let record = store_block(&block_bytes, layout, compression)
            .unwrap()
            .record;
        let mut refused_count = 0;
        for bit_position in 0..record.len() * 8 {
            let mut damaged = record.clone();
            damaged[bit_position / 8] ^= 1 << (bit_position % 8);
            match read_stored_block(&damaged) {
                Ok(read_back) => assert_eq!(read_back, block_bytes, "bit {bit_position}"),
                Err(_) => refused_count += 1,
            }
        }
        assert!(
            refused_count * 10 >= record.len() * 8 * 9,
            "{refused_count} of {} bits, {compression:?}",
            record.len() * 8
        );
    }
}

/// The codes that say how to read a stored block are as well protected as the block: one of them
/// changed would give the packed bytes in place of the block.
#[test]
fn breaking_no_flipped_bit_of_the_envelope_gives_another_block() {
    let block_bytes = block_413567();
    let mut wrong = Vec::new();
    for compression in COMPRESSIONS {
        let stored =
            store_block(&block_bytes, BlockLayout::PackedWhenSmaller, compression).unwrap();
        assert_eq!(stored.layout, StoredLayout::Packed);
        for position in 0..LARGEST_ENVELOPE_BYTES {
            for bit in 0..8 {
                let mut damaged = stored.record.clone();
                damaged[position] ^= 1 << bit;
                if read_stored_block(&damaged).is_ok_and(|read| read != block_bytes) {
                    wrong.push((compression, position, bit));
                }
            }
        }
    }
    assert_eq!(wrong, Vec::new(), "another block, without an error");
}

/// The packed block inside is checked too: a record can be well made around bytes that are not
/// a packed block, when who wrote it is not this crate.
#[test]
fn breaking_a_sound_record_around_a_damaged_packed_block_is_refused() {
    let block_bytes = block_413567();
    let stored = store_block(
        &block_bytes,
        BlockLayout::Serialized,
        BlockCompression::None,
    )
    .unwrap();
    let mut record = stored.record;
    // The content code: a serialized block now said to be packed, under a checksum made again. What
    // is not compressed follows its envelope: the two are hashed as they stand.
    record[1] = 1;
    let checksum_position = record.len() - 8;
    let checksum = XxHash64::oneshot(0, &record[..checksum_position]);
    record[checksum_position..].copy_from_slice(&checksum.to_le_bytes());
    assert_eq!(
        read_stored_block(&record),
        Err(StoredBlockError::Packed(BlockDecodeError::Container(
            ContainerError::UnknownFormatVersion {
                found: block_bytes[0],
                expected: PACKED_FORMAT_VERSION,
            }
        )))
    );
}

#[test]
fn breaking_bytes_larger_than_any_block_are_not_stored() {
    let oversized_block = vec![0; MAX_BLOCK_SIZE_BYTES + 1];
    for layout in LAYOUTS {
        assert_eq!(
            store_block(&oversized_block, layout, BlockCompression::None),
            Err(RecordError::ContentSizeAboveBound {
                announced_bytes: u64::try_from(MAX_BLOCK_SIZE_BYTES).unwrap() + 1,
                bound_bytes: MAX_BLOCK_SIZE_BYTES,
            })
        );
    }
}

#[test]
fn neutral_a_block_that_cannot_be_packed_is_stored_as_it_is_with_the_reason() {
    let mut block = generated_block(&mut SeededRandom::new(GATE_SEED), 1);
    let last_transaction = block.transactions.last_mut().unwrap();
    last_transaction.outputs[0].value = SerializedAmount(-5);
    let block_bytes = serialized(&block);
    let stored = store_block(
        &block_bytes,
        BlockLayout::PackedWhenSmaller,
        BlockCompression::None,
    )
    .unwrap();
    assert_eq!(
        stored.layout,
        StoredLayout::Serialized(SerializedReason::PackingRefused(
            BlockEncodeError::AmountOutOfRange {
                serialized_amount: -5
            }
        ))
    );
    assert_eq!(read_stored_block(&stored.record).unwrap(), block_bytes);
}

#[test]
fn neutral_a_block_larger_once_packed_is_stored_as_it_is() {
    // A header and no transaction: nothing to remove, and the streams have their lengths.
    let block_bytes = [vec![0; 80], vec![0]].concat();
    assert!(encode_block(&block_bytes).unwrap().len() >= block_bytes.len());
    let stored = store_block(
        &block_bytes,
        BlockLayout::PackedWhenSmaller,
        BlockCompression::None,
    )
    .unwrap();
    assert_eq!(
        stored.layout,
        StoredLayout::Serialized(SerializedReason::PackedNotSmaller)
    );
    assert_eq!(read_stored_block(&stored.record).unwrap(), block_bytes);
}

/// The first blocks of the chain hold one transaction, and what is written around a block packed by its
/// shapes costs more than packing saves there: the first packed form is kept for them, or none.
#[test]
fn derived_a_small_block_is_stored_in_the_smallest_of_its_records() {
    const CONTENT_POSITION: usize = 1;
    const FIRST_VERSION: u8 = 1;
    const SERIALIZED_CONTENT: u8 = 0;
    let mut random = SeededRandom::new(GATE_SEED);
    let header_alone = [vec![0; 80], vec![0]].concat();
    let small_blocks = (0..200)
        .map(|index| serialized(&generated_block(&mut random, index % 8)))
        .filter(|block_bytes| block_bytes.len() < 4_096)
        .chain([test_file("block0.raw"), header_alone]);
    let (mut serialized_count, mut first_form_count) = (0, 0);
    for block_bytes in small_blocks {
        for compression in COMPRESSIONS {
            let [as_serialized, stored, smallest] =
                LAYOUTS.map(|layout| store_block(&block_bytes, layout, compression).unwrap());
            assert!(stored.record.len() <= as_serialized.record.len());
            assert!(smallest.record.len() <= stored.record.len());
            assert_eq!(read_stored_block(&smallest.record).unwrap(), block_bytes);
            assert_eq!(read_stored_block(&stored.record).unwrap(), block_bytes);
            let is_of_the_first_version = stored.record[0] == FIRST_VERSION;
            let is_serialized =
                is_of_the_first_version && stored.record[CONTENT_POSITION] == SERIALIZED_CONTENT;
            assert_eq!(is_serialized, stored.layout != StoredLayout::Packed);
            serialized_count += u32::from(is_serialized);
            first_form_count += u32::from(is_of_the_first_version && !is_serialized);
        }
    }
    assert_ne!(serialized_count, 0);
    assert_ne!(first_form_count, 0);
}

/// The first block of the chain takes less room stored than on the network, in each compression.
#[test]
fn derived_the_first_block_of_the_chain_takes_less_room_stored() {
    let first_block = test_file("block0.raw");
    for compression in COMPRESSIONS {
        let stored = store_block(&first_block, BlockLayout::PackedWhenSmaller, compression);
        assert!(stored.unwrap().record.len() < first_block.len());
    }
}

#[test]
fn derived_an_uncompressed_record_costs_its_envelope_only() {
    let block_bytes = block_413567();
    let stored = store_block(
        &block_bytes,
        BlockLayout::Serialized,
        BlockCompression::None,
    )
    .unwrap();
    assert_eq!(
        stored.layout,
        StoredLayout::Serialized(SerializedReason::Requested)
    );
    let size_field_bytes = leb128(u64::try_from(block_bytes.len()).unwrap()).len();
    assert_eq!(
        stored.record.len(),
        block_bytes.len() + CODES_AND_CHECKSUM_BYTES + 2 * size_field_bytes
    );
}

/// The smallest layout makes the two others and keeps one: never more bytes than either, on small blocks as on large ones.
#[test]
fn derived_the_smallest_layout_is_never_larger_than_the_two_others() {
    let mut random = SeededRandom::new(GATE_SEED ^ 0x51);
    let mut blocks: Vec<Vec<u8>> = (0..60)
        .map(|count| serialized(&generated_block(&mut random, count)))
        .collect();
    blocks.extend([test_file("block0.raw"), block_965001()]);
    for block_bytes in &blocks {
        for compression in COMPRESSIONS {
            let [as_serialized, packed, smallest] = LAYOUTS.map(|layout| {
                let stored = store_block(block_bytes, layout, compression);
                stored.unwrap().record.len()
            });
            assert_eq!(smallest, as_serialized.min(packed), "{compression:?}");
        }
    }
}

/// Packing first leaves less to zstd than zstd alone does: what the packed form is for.
#[test]
fn derived_packing_before_zstd_is_smaller_than_zstd_alone() {
    let compression = BlockCompression::Zstd(CompressionLevel::DEFAULT);
    for block_bytes in [block_413567(), block_965001()] {
        let alone = store_block(&block_bytes, BlockLayout::Serialized, compression).unwrap();
        let packed = smallest_record(&block_bytes);
        assert!(
            packed.len() < alone.record.len(),
            "{} bytes, {} with zstd alone",
            packed.len(),
            alone.record.len()
        );
    }
}

/// The first byte of a record of the first version, and of one of a block packed by its shapes.
const FIRST_VERSION: u8 = 1;
const BY_SHAPES: u8 = 2;
const PAY_TO_KEY_HASH: [u8; 25] = {
    let mut script = [0x77; 25];
    (script[0], script[1], script[2]) = (0x76, 0xa9, 0x14);
    (script[23], script[24]) = (0x88, 0xac);
    script
};

/// A block of one transaction, that spends an earlier block with `script_sig` and pays `scripts`.
fn block_paying(scripts: Vec<Vec<u8>>, script_sig: Vec<u8>, lock_time: u32) -> Vec<u8> {
    let mut block = generated_block(&mut SeededRandom::new(GATE_SEED), 0);
    let input = TransactionInput {
        previous_output: OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes([7; 32])),
            output_index: 0,
        },
        script_sig,
        sequence: u32::MAX,
        witness: Witness::default(),
    };
    let payment = |script_pubkey: Vec<u8>| TransactionOutput {
        value: SerializedAmount(100_000),
        script_pubkey: script_pubkey.into(),
    };
    block.transactions = vec![Transaction {
        version: 1,
        inputs: vec![input],
        outputs: scripts.into_iter().map(payment).collect(),
        lock_time,
    }];
    serialized(&block)
}

fn uncompressed(block_bytes: &[u8], layout: BlockLayout) -> StoredBlock {
    store_block(block_bytes, layout, BlockCompression::None).unwrap()
}

/// A block of the most bytes there can be is stored in each layout: only a longer one is refused.
#[test]
fn neutral_a_block_as_large_as_consensus_allows_is_stored_in_every_layout() {
    let outputs = vec![PAY_TO_KEY_HASH.to_vec(); 117_000];
    let without_script = block_paying(outputs.clone(), Vec::new(), 0).len();
    // The size of the script then takes three bytes and not one.
    let script_size = MAX_BLOCK_SIZE_BYTES - without_script - 2;
    let block_bytes = block_paying(outputs, vec![0x51; script_size], 0);
    assert_eq!(block_bytes.len(), MAX_BLOCK_SIZE_BYTES);
    let requested = StoredLayout::Serialized(SerializedReason::Requested);
    let expected_layouts: [StoredLayout; LAYOUTS.len()] =
        [requested, StoredLayout::Packed, StoredLayout::Packed];
    for (layout, expected) in LAYOUTS.into_iter().zip(expected_layouts) {
        let stored = uncompressed(&block_bytes, layout);
        assert_eq!(stored.layout, expected);
        assert!(read_stored_block(&stored.record).unwrap() == block_bytes);
    }
}

/// The first form suits this block, whatever its size: it is tried below 4,096 bytes only.
#[test]
fn derived_from_4096_bytes_on_a_block_is_packed_by_its_shapes_alone() {
    let version_at = |size_bytes| {
        let mut scripts = vec![PAY_TO_KEY_HASH.to_vec(), vec![0x6a; 3_000]];
        let missing_bytes = size_bytes - block_paying(scripts.clone(), Vec::new(), 0).len();
        scripts[1].resize(3_000 + missing_bytes, 0x6a);
        let block_bytes = block_paying(scripts, Vec::new(), 0);
        assert_eq!(block_bytes.len(), size_bytes);
        let stored = uncompressed(&block_bytes, BlockLayout::PackedWhenSmaller);
        assert_eq!(stored.layout, StoredLayout::Packed);
        stored.record[0]
    };
    assert_eq!(version_at(4_095), FIRST_VERSION);
    assert_eq!(version_at(4_096), BY_SHAPES);
}

/// The same hash forty times: written once by its shapes, forty times in the first form.
#[test]
fn derived_a_small_block_is_packed_by_its_shapes_when_that_is_smaller() {
    let block_bytes = block_paying(vec![PAY_TO_KEY_HASH.to_vec(); 40], Vec::new(), 0);
    let stored = uncompressed(&block_bytes, BlockLayout::PackedWhenSmaller);
    assert_eq!(stored.record[0], BY_SHAPES);
    assert!(stored.record.len() < encode_block(&block_bytes).unwrap().len());
}

/// Packing this block saves nothing and costs nothing: as it is, it takes no time to read back.
#[test]
fn neutral_a_block_as_long_once_packed_is_stored_as_it_is() {
    let block_bytes = block_paying(Vec::new(), Vec::new(), 3_000_000);
    assert_eq!(encode_block(&block_bytes).unwrap().len(), block_bytes.len());
    let stored = uncompressed(&block_bytes, BlockLayout::PackedWhenSmaller);
    let not_smaller = StoredLayout::Serialized(SerializedReason::PackedNotSmaller);
    assert_eq!(stored.layout, not_smaller);
}

/// Someone who gives half a file has a record without an error: the form says it, in words.
#[test]
fn derived_the_form_of_a_block_says_why_it_was_not_packed() {
    let block_bytes = block_paying(vec![PAY_TO_KEY_HASH.to_vec(); 40], Vec::new(), 0);
    let half = &block_bytes[..block_bytes.len() / 2];
    let packed = uncompressed(&block_bytes, BlockLayout::PackedWhenSmaller);
    assert_eq!(packed.layout.to_string(), "packed");
    let asked = uncompressed(&block_bytes, BlockLayout::Serialized);
    assert_eq!(
        asked.layout.to_string(),
        "stored as it was: you asked for it"
    );
    let cut = uncompressed(half, BlockLayout::PackedWhenSmaller);
    let error = encode_block(half).unwrap_err();
    assert_eq!(
        cut.layout.to_string(),
        format!("stored as it was: it could not be packed, {error}")
    );
    let not_smaller = StoredLayout::Serialized(SerializedReason::PackedNotSmaller);
    assert_eq!(
        not_smaller.to_string(),
        "stored as it was: the packed block is not smaller"
    );
}

/// Bytes that nothing shrinks, as many as the largest block has: no record is longer than the size announced.
#[test]
fn derived_the_longest_record_is_within_its_bound() {
    let mut random = SeededRandom::new(GATE_SEED ^ 0x7ec0);
    let block_bytes = random.bytes(MAX_BLOCK_SIZE_BYTES);
    for layout in LAYOUTS {
        for compression in COMPRESSIONS {
            let record = store_block(&block_bytes, layout, compression)
                .unwrap()
                .record;
            assert!(record.len() > MAX_BLOCK_SIZE_BYTES);
            assert!(record.len() <= MAX_RECORD_SIZE_BYTES, "{}", record.len());
        }
    }
}

/// Transactions that differ by the coin they spend alone: compressed as it is, such a block is smaller than packed.
#[test]
fn passing_the_smallest_of_two_records_is_kept_when_asked_for() {
    let compression = BlockCompression::Zstd(CompressionLevel::DEFAULT);
    let size_of = |block: &[u8], layout| {
        store_block(block, layout, compression)
            .unwrap()
            .record
            .len()
    };
    let alike = block_of_transactions_alike(1_000);
    let serialized = size_of(&alike, BlockLayout::Serialized);
    assert!(size_of(&alike, BlockLayout::PackedWhenSmaller) > serialized);

    let smallest = store_block(&alike, BlockLayout::Smallest, compression).unwrap();
    assert_eq!(smallest.record.len(), serialized);
    let not_smaller = StoredLayout::Serialized(SerializedReason::PackedNotSmaller);
    assert_eq!(smallest.layout, not_smaller);
    assert_eq!(read_stored_block(&smallest.record).unwrap(), alike);
}

/// On real blocks, asking for the smallest changes nothing but the time.
#[test]
fn neutral_the_smallest_record_of_a_real_block_is_the_packed_one() {
    let compression = BlockCompression::Zstd(CompressionLevel::DEFAULT);
    for block in [block_413567(), block_965001()] {
        let packed = store_block(&block, BlockLayout::PackedWhenSmaller, compression).unwrap();
        let smallest = store_block(&block, BlockLayout::Smallest, compression).unwrap();
        assert_eq!(smallest, packed);
    }
}

/// Each transaction spends one coin of its own, and makes one that anybody may spend.
fn block_of_transactions_alike(count: u16) -> Vec<u8> {
    let mut block = vec![0; 80];
    block.push(0xfd);
    block.extend(count.to_le_bytes());
    for number in 0..count {
        let coin = Hash256::double_sha256(&number.to_le_bytes());
        // Version 2, one input.
        block.extend([2, 0, 0, 0, 1]);
        block.extend(coin.as_bytes());
        // Output 0, no script, any sequence, one output of 546 sats to the script `OP_TRUE`, no lock.
        block.extend([0, 0, 0, 0, 0, 0xfd, 0xff, 0xff, 0xff, 1]);
        block.extend(546_u64.to_le_bytes());
        block.extend([1, 0x51, 0, 0, 0, 0]);
    }
    block
}
