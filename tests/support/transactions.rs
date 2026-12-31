// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Transactions of a chosen shape, and a block around them that is smaller once packed.

use bitcoin2050_primitives::{
    Block, Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput,
    Txid, Witness,
};

use super::{GATE_SEED, SeededRandom, compressed_key, generated_block};

pub(crate) fn spend_of(
    txid: Txid,
    script_sig: Vec<u8>,
    stack_items: Vec<Vec<u8>>,
) -> TransactionInput {
    TransactionInput {
        previous_output: OutPoint {
            txid,
            output_index: 1,
        },
        script_sig,
        sequence: u32::MAX,
        witness: Witness::from_items(stack_items),
    }
}

pub(crate) fn payment(script_pubkey: Vec<u8>) -> TransactionOutput {
    TransactionOutput {
        value: SerializedAmount(100_000),
        script_pubkey: script_pubkey.into(),
    }
}

pub(crate) fn transaction(
    inputs: Vec<TransactionInput>,
    outputs: Vec<TransactionOutput>,
) -> Transaction {
    Transaction {
        version: 2,
        inputs,
        outputs,
        lock_time: 0,
    }
}

/// A block of a coinbase and `transactions`, each after enough usual ones for the block to be
/// smaller once packed.
pub(crate) fn block_of(transactions: Vec<Transaction>) -> Block {
    let mut random = SeededRandom::new(GATE_SEED ^ 0x15);
    let mut block = generated_block(&mut random, 0);
    for transaction in transactions {
        block.transactions.push(usual_transaction(&mut random));
        block.transactions.push(transaction);
    }
    for _ in 0..8 {
        block.transactions.push(usual_transaction(&mut random));
    }
    block
}

/// One P2WPKH input and two P2WPKH outputs.
pub(crate) fn usual_transaction(random: &mut SeededRandom) -> Transaction {
    let txid = txid_of(random);
    let stack_items = vec![usual_signature(random), compressed_key(random)];
    let outputs = (0..2)
        .map(|_| payment([&[0x00, 0x14][..], &random.bytes(20)].concat()))
        .collect();
    transaction(vec![spend_of(txid, Vec::new(), stack_items)], outputs)
}

pub(crate) fn txid_of(random: &mut SeededRandom) -> Txid {
    Txid::from_hash(Hash256::from_bytes(random.array32()))
}

/// A number of `size` bytes as DER writes it: a zero before it when its first bit is set.
pub(crate) fn der_number(random: &mut SeededRandom, size: usize) -> Vec<u8> {
    let mut number = random.bytes(size);
    number[0] = number[0].max(1);
    if number[0] >= 0x80 {
        number.insert(0, 0);
    }
    number
}

pub(crate) fn signature_of_sizes(
    random: &mut SeededRandom,
    r_size: usize,
    s_size: usize,
    sighash: u8,
) -> Vec<u8> {
    let (r_value, s_value) = (der_number(random, r_size), der_number(random, s_size));
    let size_of = |bytes: &[u8]| u8::try_from(bytes.len()).unwrap();
    let sequence_size = 4 + size_of(&r_value) + size_of(&s_value);
    let sequence = [0x30, sequence_size, 0x02, size_of(&r_value)];
    let before_s = [0x02, size_of(&s_value)];
    [&sequence[..], &r_value, &before_s, &s_value, &[sighash]].concat()
}

pub(crate) fn usual_signature(random: &mut SeededRandom) -> Vec<u8> {
    signature_of_sizes(random, 32, 32, 1)
}

/// The shortest push of an item.
pub(crate) fn push_of(item: &[u8]) -> Vec<u8> {
    let size = item.len();
    let opcode = match size {
        0..=75 => vec![u8::try_from(size).unwrap()],
        76..=255 => vec![0x4c, u8::try_from(size).unwrap()],
        _ => [&[0x4d][..], &u16::try_from(size).unwrap().to_le_bytes()].concat(),
    };
    [opcode, item.to_vec()].concat()
}
