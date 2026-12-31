// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Real blocks, and blocks built from a fixed seed with every shape the packed form knows and the
//! near misses it must keep as they are. The same seed always gives the same data.

#![allow(
    dead_code,
    reason = "each test file uses its own part of the shared support"
)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers on generated data: a failure is the test failure, with its location"
)]

pub(crate) mod transactions;

use bitcoin2050_primitives::{
    Block, BlockHash, BlockHeader, Hash256, MerkleRoot, OutPoint, SerializedAmount, Transaction,
    TransactionEncoding, TransactionInput, TransactionOutput, Txid, Witness,
};

/// The largest amount of an output, in satoshis.
const MAX_MONEY_SATS: u64 = 21_000_000 * 100_000_000;

/// The seed of every generated case of the suite.
pub(crate) const GATE_SEED: u64 = 0x5eed_0010_c0de_2026;

/// A xorshift64* generator: deterministic, no dependency, good enough to spread cases.
pub(crate) struct SeededRandom {
    state: u64,
}

impl SeededRandom {
    pub(crate) fn new(seed: u64) -> SeededRandom {
        SeededRandom { state: seed | 1 }
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.state ^= self.state >> 12;
        self.state ^= self.state << 25;
        self.state ^= self.state >> 27;
        self.state.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// A value in `0..bound`.
    pub(crate) fn below(&mut self, bound: usize) -> usize {
        let bound_u64 = u64::try_from(bound.max(1)).unwrap();
        usize::try_from(self.next_u64() % bound_u64).unwrap()
    }

    pub(crate) fn bytes(&mut self, size_bytes: usize) -> Vec<u8> {
        (0..size_bytes)
            .map(|_| self.next_u64().to_le_bytes()[0])
            .collect()
    }

    pub(crate) fn array32(&mut self) -> [u8; 32] {
        let mut array = [0; 32];
        array.copy_from_slice(&self.bytes(32));
        array
    }
}

/// A DER-framed signature with `r` and `s` of the given sizes.
pub(crate) fn der_signature(
    random: &mut SeededRandom,
    r_size: usize,
    s_size: usize,
    sighash: u8,
) -> Vec<u8> {
    let r_value = random.bytes(r_size);
    let s_value = random.bytes(s_size);
    let sequence_size = u8::try_from(4 + r_size + s_size).unwrap();
    let mut item = vec![0x30, sequence_size, 0x02, u8::try_from(r_size).unwrap()];
    item.extend_from_slice(&r_value);
    item.extend_from_slice(&[0x02, u8::try_from(s_size).unwrap()]);
    item.extend_from_slice(&s_value);
    item.push(sighash);
    item
}

pub(crate) fn compressed_key(random: &mut SeededRandom) -> Vec<u8> {
    let parity = if random.below(2) == 0 { 0x02 } else { 0x03 };
    [&[parity][..], &random.array32()].concat()
}

/// One output script: each template, near misses, and arbitrary scripts.
pub(crate) fn output_script(random: &mut SeededRandom) -> Vec<u8> {
    let hash20 = random.bytes(20);
    let hash32 = random.bytes(32);
    match random.below(13) {
        0 => [&[0x76, 0xa9, 0x14][..], &hash20, &[0x88, 0xac]].concat(),
        1 => [&[0xa9, 0x14][..], &hash20, &[0x87]].concat(),
        2 => [&[0x00, 0x14][..], &hash20].concat(),
        3 => [&[0x00, 0x20][..], &hash32].concat(),
        4 => [&[0x51, 0x20][..], &hash32].concat(),
        5 => [&[0x21][..], &compressed_key(random), &[0xac]].concat(),
        6 => [&[0x41, 0x04][..], &random.bytes(64), &[0xac]].concat(),
        7 => vec![0x51, 0x02, 0x4e, 0x73],
        8 => [&[0x6a, 0x10][..], &random.bytes(16)].concat(),
        9 => [&[0x00, 0x14][..], &hash20, &[0x00]].concat(),
        10 => Vec::new(),
        11 => [&[0x21, 0x04][..], &hash32, &[0xac]].concat(),
        _ => {
            let size_bytes = random.below(120);
            random.bytes(size_bytes)
        }
    }
}

/// One amount: zero, dust, round values, odd values, the largest.
pub(crate) fn amount_sats(random: &mut SeededRandom) -> u64 {
    match random.below(6) {
        0 => 0,
        1 => 546,
        2 => 100_000 * u64::try_from(random.below(1_000) + 1).unwrap(),
        3 => MAX_MONEY_SATS,
        4 => 330,
        _ => random.next_u64() % (MAX_MONEY_SATS + 1),
    }
}

/// One witness stack: P2WPKH, key path, script path, multisig, odd items.
pub(crate) fn witness(random: &mut SeededRandom) -> Witness {
    let stack_items = match random.below(8) {
        0 => vec![der_signature(random, 32, 32, 0x01), compressed_key(random)],
        1 => vec![random.bytes(64)],
        2 => vec![random.bytes(65)],
        3 => vec![random.bytes(64), random.bytes(80), random.bytes(33)],
        4 => vec![
            Vec::new(),
            der_signature(random, 33, 32, 0x01),
            der_signature(random, 32, 31, 0x81),
            random.bytes(71),
        ],
        5 => vec![random.bytes(520), Vec::new(), random.bytes(1)],
        6 => {
            let mut wrong_frame = der_signature(random, 32, 32, 0x01);
            let sequence_size = wrong_frame.get_mut(1).unwrap();
            *sequence_size = sequence_size.wrapping_add(1);
            vec![wrong_frame, [&[0x04][..], &random.bytes(32)].concat()]
        }
        _ => Vec::new(),
    };
    Witness::from_items(stack_items)
}

/// One input script: empty, canonical pushes, nested `SegWit`, non-canonical forms.
pub(crate) fn script_sig(random: &mut SeededRandom) -> Vec<u8> {
    match random.below(7) {
        0 | 1 => Vec::new(),
        2 => {
            let signature = der_signature(random, 32, 32, 0x01);
            let key = compressed_key(random);
            let mut script = vec![u8::try_from(signature.len()).unwrap()];
            script.extend_from_slice(&signature);
            script.push(33);
            script.extend_from_slice(&key);
            script
        }
        3 => [&[0x16, 0x00, 0x14][..], &random.bytes(20)].concat(),
        4 => [&[0x4c, 0x02][..], &random.bytes(2)].concat(),
        5 => {
            let redeem_script = random.bytes(105);
            [&[0x00, 0x4c, 105][..], &redeem_script].concat()
        }
        _ => vec![0x51, 0x52, 0xae],
    }
}

pub(crate) fn sequence(random: &mut SeededRandom) -> u32 {
    match random.below(6) {
        0 => u32::MAX,
        1 => u32::MAX - 1,
        2 => u32::MAX - 2,
        3 => 0,
        _ => u32::try_from(random.next_u64() >> 32).unwrap(),
    }
}

fn coinbase_transaction(random: &mut SeededRandom, has_witness: bool) -> Transaction {
    let witness = if has_witness {
        Witness::from_items(vec![vec![0; 32]])
    } else {
        Witness::default()
    };
    let script_size = 2 + random.below(90);
    Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint::NULL,
            script_sig: random.bytes(script_size),
            sequence: u32::MAX,
            witness,
        }],
        outputs: vec![
            TransactionOutput {
                value: SerializedAmount(312_500_000),
                script_pubkey: output_script(random).into(),
            },
            TransactionOutput {
                value: SerializedAmount(0),
                script_pubkey: [&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed][..], &random.bytes(32)]
                    .concat()
                    .into(),
            },
        ],
        lock_time: 0,
    }
}

fn spending_transaction(random: &mut SeededRandom, earlier_txids: &[Txid]) -> Transaction {
    let input_count = 1 + random.below(4);
    let mut inputs = Vec::with_capacity(input_count);
    for _ in 0..input_count {
        let spends_earlier_transaction = !earlier_txids.is_empty() && random.below(3) == 0;
        let txid = if spends_earlier_transaction {
            *earlier_txids
                .get(random.below(earlier_txids.len()))
                .unwrap()
        } else {
            Txid::from_hash(Hash256::from_bytes(random.array32()))
        };
        let output_index = u32::try_from(random.below(5)).unwrap();
        inputs.push(TransactionInput {
            previous_output: OutPoint { txid, output_index },
            script_sig: script_sig(random),
            sequence: sequence(random),
            witness: witness(random),
        });
    }
    let output_count = 1 + random.below(4);
    let outputs = (0..output_count)
        .map(|_| TransactionOutput {
            value: SerializedAmount(i64::try_from(amount_sats(random)).unwrap()),
            script_pubkey: output_script(random).into(),
        })
        .collect();
    let version = *[1, 2, 3, -1].get(random.below(4)).unwrap();
    let lock_time =
        u32::try_from(random.next_u64() >> 40).unwrap() * u32::from(random.below(2) == 0);
    Transaction {
        version,
        inputs,
        outputs,
        lock_time,
    }
}

/// A block of `transaction_count` transactions after the coinbase, some of which spend
/// outputs of earlier transactions of the same block.
pub(crate) fn generated_block(random: &mut SeededRandom, transaction_count: usize) -> Block {
    let mut transactions = Vec::with_capacity(transaction_count + 1);
    let coinbase_has_witness = random.below(2) == 0;
    let coinbase = coinbase_transaction(random, coinbase_has_witness);
    let mut earlier_txids = vec![coinbase.txid()];
    transactions.push(coinbase);
    for _ in 0..transaction_count {
        let transaction = spending_transaction(random, &earlier_txids);
        earlier_txids.push(transaction.txid());
        transactions.push(transaction);
    }
    Block {
        header: BlockHeader {
            version: 0x2000_0000,
            previous_block_hash: BlockHash::from_hash(Hash256::from_bytes(random.array32())),
            merkle_root: MerkleRoot::from_hash(Hash256::from_bytes(random.array32())),
            time: 1_765_000_000,
            bits: 0x1702_3a04,
            nonce: u32::try_from(random.next_u64() >> 32).unwrap(),
        },
        transactions,
    }
}

pub(crate) fn serialized(block: &Block) -> Vec<u8> {
    block.encode(TransactionEncoding::WithWitness)
}

/// Block 413,567 of mainnet: 1 MB, from before witnesses.
pub(crate) fn block_413567() -> Vec<u8> {
    test_file("block413567.raw")
}

/// Block 965,001 of mainnet: 1.5 MB, most of its transactions with witnesses.
pub(crate) fn block_965001() -> Vec<u8> {
    test_file("block965001.raw")
}

/// A file of `tests/data`.
pub(crate) fn test_file(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|error| panic!("{path}: {error}"))
}

/// LEB128 of `value`, written independently of the crate for forged containers.
pub(crate) fn leb128(value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut rest = value;
    loop {
        let low_bits = u8::try_from(rest & 0x7f).unwrap();
        rest >>= 7;
        if rest == 0 {
            bytes.push(low_bits);
            return bytes;
        }
        bytes.push(low_bits | 0x80);
    }
}

/// A container written by hand: format byte, stream lengths, streams.
pub(crate) fn forged_container(format_version: u8, streams: &[&[u8]]) -> Vec<u8> {
    let mut container = vec![format_version];
    for stream in streams {
        container.extend(leb128(u64::try_from(stream.len()).unwrap()));
    }
    for stream in streams {
        container.extend_from_slice(stream);
    }
    container
}

/// The records of a file of `tests/data`, each with its block: a count, then for each record the size of the block, its own, the
/// block and the record.
pub(crate) fn records_with_their_blocks(file: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let (count, mut rest) = file.split_first_chunk::<4>().unwrap();
    let mut records = Vec::new();
    for _ in 0..u32::from_le_bytes(*count) {
        let (block_size, after) = rest.split_first_chunk::<4>().unwrap();
        let (record_size, after) = after.split_first_chunk::<4>().unwrap();
        let in_memory = |size: &[u8; 4]| usize::try_from(u32::from_le_bytes(*size)).unwrap();
        let (block, after) = after.split_at(in_memory(block_size));
        let (record, after) = after.split_at(in_memory(record_size));
        records.push((block.to_vec(), record.to_vec()));
        rest = after;
    }
    assert_eq!(rest.len(), 0);
    records
}
