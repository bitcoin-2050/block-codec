// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The packed form: its streams, the code of an input, and the largest block.
//!
//! A block becomes eight streams ([`BlockStream`]). For each transaction, the structure stream
//! holds the version, whether there is a witness, the counts, one code per input, the kinds of the
//! output scripts, the shapes of the items and the lock time; what is random (txids, hashes, keys,
//! signatures) goes to its own stream. An input that spends an earlier transaction of the same
//! block names it by its position, not by its txid of 32 bytes.

use bitcoin2050_primitives::constants::MAX_BLOCK_WEIGHT_UNITS;

/// First byte of a packed block.
pub const PACKED_FORMAT_VERSION: u8 = 1;

/// Largest serialized block consensus allows: every byte weighs at least one unit (BIP141), so
/// the size is at most the weight. Every decoder of this crate stops there.
#[expect(
    clippy::cast_possible_truncation,
    reason = "4,000,000 fits in the usize of every 32- and 64-bit target"
)]
pub const MAX_BLOCK_SIZE_BYTES: usize = MAX_BLOCK_WEIGHT_UNITS as usize;

/// The most bytes [`encode_block`](crate::encode_block) gives, before you compress them: twice the largest block.
///
/// Nearly every block is packed into fewer bytes than it had. The worst one is full of empty witness items, which take
/// one byte each in a block and two here, their kind and their length; nothing else grows as much.
pub const MAX_PACKED_SIZE_BYTES: usize = 2 * MAX_BLOCK_SIZE_BYTES;

/// Bytes of a txid.
pub(crate) const TXID_SIZE_BYTES: usize = 32;

/// The streams of a packed block, in the order they are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlockStream {
    /// The 80-byte header.
    Header,
    /// Versions, flags, counts, codes and other small values.
    Structure,
    /// Txids of outputs spent from outside the block.
    Txids,
    /// Compressed output amounts.
    Amounts,
    /// Payloads of templated output scripts (hashes and keys).
    ScriptPayloads,
    /// `r` and `s` of ECDSA signatures, and Schnorr signatures.
    Signatures,
    /// x coordinates of compressed keys.
    PublicKeys,
    /// Scripts and items that match no template, with their length in the structure.
    Verbatim,
}

/// Number of streams of a packed block.
pub(crate) const BLOCK_STREAM_COUNT: usize = 8;

/// How the spent output of an input is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PrevoutForm {
    /// The txid in [`BlockStream::Txids`], then the output index.
    External,
    /// The position of an earlier transaction of the block, then the output index.
    InBlock,
    /// The null outpoint of a coinbase input: zero txid, index `u32::MAX`.
    Null,
}

/// How the input script is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScriptSigForm {
    /// Empty, as in every native `SegWit` input.
    Empty,
    /// A list of canonical pushes: count, then one item per push.
    Pushes,
    /// Verbatim, with its length.
    Verbatim,
}

/// How the sequence is stored: the four values that cover nearly every input get a code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SequenceCode {
    /// `0xffffffff`: final, no relative lock time.
    Final,
    /// `0xfffffffe`: lock time enabled, not replaceable.
    FinalMinusOne,
    /// `0xfffffffd`: replaceable (BIP125).
    FinalMinusTwo,
    /// `0`.
    Zero,
    /// Any other value, stored after the shape as LEB128.
    Other,
}

const SEQUENCE_FINAL: u32 = u32::MAX;
const SEQUENCE_FINAL_MINUS_ONE: u32 = u32::MAX - 1;
const SEQUENCE_FINAL_MINUS_TWO: u32 = u32::MAX - 2;

impl SequenceCode {
    pub(crate) fn for_sequence(sequence: u32) -> SequenceCode {
        match sequence {
            SEQUENCE_FINAL => SequenceCode::Final,
            SEQUENCE_FINAL_MINUS_ONE => SequenceCode::FinalMinusOne,
            SEQUENCE_FINAL_MINUS_TWO => SequenceCode::FinalMinusTwo,
            0 => SequenceCode::Zero,
            _ => SequenceCode::Other,
        }
    }

    /// The sequence the code stands for; `None` for [`SequenceCode::Other`].
    pub(crate) const fn implied_sequence(self) -> Option<u32> {
        match self {
            SequenceCode::Final => Some(SEQUENCE_FINAL),
            SequenceCode::FinalMinusOne => Some(SEQUENCE_FINAL_MINUS_ONE),
            SequenceCode::FinalMinusTwo => Some(SEQUENCE_FINAL_MINUS_TWO),
            SequenceCode::Zero => Some(0),
            SequenceCode::Other => None,
        }
    }
}

const PREVOUT_FORMS: [PrevoutForm; 3] = [
    PrevoutForm::External,
    PrevoutForm::InBlock,
    PrevoutForm::Null,
];
const SCRIPT_SIG_FORMS: [ScriptSigForm; 3] = [
    ScriptSigForm::Empty,
    ScriptSigForm::Pushes,
    ScriptSigForm::Verbatim,
];
const SEQUENCE_CODES: [SequenceCode; 5] = [
    SequenceCode::Final,
    SequenceCode::FinalMinusOne,
    SequenceCode::FinalMinusTwo,
    SequenceCode::Zero,
    SequenceCode::Other,
];

/// The three choices of an input, packed into one byte of the structure stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InputShape {
    pub(crate) prevout: PrevoutForm,
    pub(crate) script_sig: ScriptSigForm,
    pub(crate) sequence: SequenceCode,
}

impl InputShape {
    /// `sequence + 5 * (script_sig + 3 * prevout)`: 45 codes.
    pub(crate) fn code(self) -> u8 {
        let prevout_index = position_of(&PREVOUT_FORMS, self.prevout);
        let script_sig_index = position_of(&SCRIPT_SIG_FORMS, self.script_sig);
        let sequence_index = position_of(&SEQUENCE_CODES, self.sequence);
        let combined = sequence_index
            + SEQUENCE_CODES.len() * (script_sig_index + SCRIPT_SIG_FORMS.len() * prevout_index);
        // At most 44: always a byte.
        u8::try_from(combined).unwrap_or(u8::MAX)
    }

    /// The shape stored under `code`, `None` for a code above 44.
    pub(crate) fn from_code(code: u8) -> Option<InputShape> {
        let combined = usize::from(code);
        let sequence = SEQUENCE_CODES.get(combined % SEQUENCE_CODES.len())?;
        let rest = combined / SEQUENCE_CODES.len();
        let script_sig = SCRIPT_SIG_FORMS.get(rest % SCRIPT_SIG_FORMS.len())?;
        let prevout = PREVOUT_FORMS.get(rest / SCRIPT_SIG_FORMS.len())?;
        Some(InputShape {
            prevout: *prevout,
            script_sig: *script_sig,
            sequence: *sequence,
        })
    }
}

fn position_of<Choice: PartialEq + Copy>(choices: &[Choice], choice: Choice) -> usize {
    choices
        .iter()
        .position(|candidate| *candidate == choice)
        .unwrap_or_default()
}

/// The witness flag of a transaction: whether it is serialized with its witnesses (BIP144).
pub(crate) const TRANSACTION_WITHOUT_WITNESS: u8 = 0;
pub(crate) const TRANSACTION_WITH_WITNESS: u8 = 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inverse_every_input_shape_code_round_trips() {
        for prevout in PREVOUT_FORMS {
            for script_sig in SCRIPT_SIG_FORMS {
                for sequence in SEQUENCE_CODES {
                    let shape = InputShape {
                        prevout,
                        script_sig,
                        sequence,
                    };
                    assert_eq!(InputShape::from_code(shape.code()), Some(shape));
                }
            }
        }
    }

    #[test]
    fn breaking_input_shape_code_above_44_is_refused() {
        assert_eq!(InputShape::from_code(45), None);
        assert_eq!(InputShape::from_code(u8::MAX), None);
    }

    #[test]
    fn passing_common_sequences_have_a_code() {
        assert_eq!(SequenceCode::for_sequence(u32::MAX), SequenceCode::Final);
        assert_eq!(
            SequenceCode::for_sequence(0xffff_fffd),
            SequenceCode::FinalMinusTwo
        );
        assert_eq!(SequenceCode::for_sequence(144), SequenceCode::Other);
        assert_eq!(SequenceCode::Other.implied_sequence(), None);
    }

    #[test]
    fn neutral_each_coded_sequence_maps_back_to_itself() {
        for code in SEQUENCE_CODES {
            if let Some(sequence) = code.implied_sequence() {
                assert_eq!(SequenceCode::for_sequence(sequence), code);
            }
        }
    }

    #[test]
    fn derived_block_bound_is_the_consensus_weight() {
        assert_eq!(MAX_BLOCK_SIZE_BYTES, 4_000_000);
        assert_eq!(
            bitcoin2050_primitives::constants::BLOCK_HEADER_SIZE_BYTES,
            80
        );
    }
}
