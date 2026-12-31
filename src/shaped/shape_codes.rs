// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The codes a shape is made of.
//!
//! ```text
//! shape   = flags | input count | inputs | output count | outputs | witnesses
//! input   = code, then for a list of pushes: count | item codes
//! output  = code of the script template
//! witness = code, then for a list of items: count | item codes
//! ```
//!
//! Counts are LEB128. There is one witness for each input, when the transaction has any.

use bitcoin2050_compact_encoding::OutputScriptKind;

use crate::format::SequenceCode;

/// The bits of the flags that hold the version: 1 to 3, or 0 for a version written in full.
pub(super) const VERSION_MASK: u8 = 0b0000_0011;
/// Set when the transaction is serialized with its witnesses (BIP144).
pub(super) const HAS_WITNESS_FLAG: u8 = 0b0000_0100;
/// Set when the lock time is not zero.
pub(super) const HAS_LOCK_TIME_FLAG: u8 = 0b0000_1000;
/// Every bit that means something.
pub(super) const KNOWN_FLAGS: u8 = VERSION_MASK | HAS_WITNESS_FLAG | HAS_LOCK_TIME_FLAG;

/// The number of a transaction whose shape no other one has.
pub(super) const SINGLE_SHAPE: u8 = 0;
/// The most shapes that are shared: each has a number of one byte.
pub(super) const MAX_SHARED_SHAPES: usize = u8::MAX as usize;

/// The byte that stands for a value written on four bytes, in a stream of small ones.
pub(super) const WIDE_VALUE: u8 = u8::MAX;

/// `SIGHASH_ALL`: the last byte of nearly every signature. It is not written, and is understood where it is missing.
pub(super) const USUAL_SIGHASH: u8 = 0x01;

/// How the output an input spends is named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PreviousOutputForm {
    /// Its txid is written, here or earlier.
    WrittenTxid,
    /// A transaction of this block, by its distance.
    InBlock,
    /// The null outpoint of a coinbase.
    Null,
}

/// How an input script is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum InputScriptForm {
    /// Empty, as in every native `SegWit` input.
    Empty,
    /// A signature with full numbers, then a compressed key.
    SignatureAndKey,
    /// The same, where a number of the signature is short.
    ShortSignatureAndKey,
    /// The push of a P2WPKH program: a nested `SegWit` input.
    KeyHashProgram,
    /// Other canonical pushes, item by item.
    Pushes,
    /// Any other script.
    Verbatim,
}

const PREVIOUS_OUTPUT_FORMS: [PreviousOutputForm; 3] = [
    PreviousOutputForm::WrittenTxid,
    PreviousOutputForm::InBlock,
    PreviousOutputForm::Null,
];
const INPUT_SCRIPT_FORMS: [InputScriptForm; 6] = [
    InputScriptForm::Empty,
    InputScriptForm::SignatureAndKey,
    InputScriptForm::ShortSignatureAndKey,
    InputScriptForm::KeyHashProgram,
    InputScriptForm::Pushes,
    InputScriptForm::Verbatim,
];
const SEQUENCE_CODES: [SequenceCode; 5] = [
    SequenceCode::Final,
    SequenceCode::FinalMinusOne,
    SequenceCode::FinalMinusTwo,
    SequenceCode::Zero,
    SequenceCode::Other,
];
const INPUT_CODE_COUNT: usize =
    PREVIOUS_OUTPUT_FORMS.len() * INPUT_SCRIPT_FORMS.len() * SEQUENCE_CODES.len();

/// The three choices of an input, in one code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct InputForm {
    pub(super) previous_output: PreviousOutputForm,
    pub(super) script: InputScriptForm,
    pub(super) sequence: SequenceCode,
}

/// Every input form, at the place its code gives.
#[expect(
    clippy::indexing_slicing,
    reason = "a table built by the compiler: a wrong index stops the build"
)]
pub(super) const INPUT_FORMS: [InputForm; INPUT_CODE_COUNT] = {
    let mut forms = [InputForm {
        previous_output: PreviousOutputForm::WrittenTxid,
        script: InputScriptForm::Empty,
        sequence: SequenceCode::Final,
    }; INPUT_CODE_COUNT];
    let mut code = 0;
    while code < INPUT_CODE_COUNT {
        let without_sequence = code / SEQUENCE_CODES.len();
        forms[code] = InputForm {
            previous_output: PREVIOUS_OUTPUT_FORMS[without_sequence / INPUT_SCRIPT_FORMS.len()],
            script: INPUT_SCRIPT_FORMS[without_sequence % INPUT_SCRIPT_FORMS.len()],
            sequence: SEQUENCE_CODES[code % SEQUENCE_CODES.len()],
        };
        code += 1;
    }
    forms
};

/// Whether a value is there, for a form that may have none. A number that sizes are multiplied by, and
/// not a branch: nothing foretells it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Presence {
    Absent = 0,
    Present = 1,
}

/// What an input reads, from its form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct InputReads {
    /// A txid, written here or earlier.
    pub(super) written_txid: Presence,
    /// The distance to a transaction of the block.
    pub(super) spend_distance: Presence,
    pub(super) script: InputScriptForm,
    /// Whether its previous output is null, or its sequence is written: neither is usual.
    pub(super) is_unusual: bool,
    /// The sequence, when it is not written.
    pub(super) sequence: u32,
}

/// What each input form reads, at the place its code gives.
#[expect(
    clippy::indexing_slicing,
    reason = "a table built by the compiler: a wrong index stops the build"
)]
pub(super) static INPUT_READS: [InputReads; INPUT_CODE_COUNT] = {
    let mut reads = [reads_of(INPUT_FORMS[0]); INPUT_CODE_COUNT];
    let mut code = 0;
    while code < INPUT_CODE_COUNT {
        reads[code] = reads_of(INPUT_FORMS[code]);
        code += 1;
    }
    reads
};

const fn reads_of(form: InputForm) -> InputReads {
    let (written_txid, spend_distance) = match form.previous_output {
        PreviousOutputForm::WrittenTxid => (Presence::Present, Presence::Absent),
        PreviousOutputForm::InBlock => (Presence::Absent, Presence::Present),
        PreviousOutputForm::Null => (Presence::Absent, Presence::Absent),
    };
    let is_null = matches!(form.previous_output, PreviousOutputForm::Null);
    let (sequence, has_written_sequence) = match form.sequence.implied_sequence() {
        Some(implied) => (implied, false),
        None => (0, true),
    };
    InputReads {
        written_txid,
        spend_distance,
        script: form.script,
        is_unusual: is_null || has_written_sequence,
        sequence,
    }
}

impl InputForm {
    /// `sequence + 5 * (script + 6 * previous output)`: 90 codes.
    pub(super) fn code(self) -> u8 {
        let without_sequence =
            self.script as usize + INPUT_SCRIPT_FORMS.len() * self.previous_output as usize;
        let code = self.sequence as usize + SEQUENCE_CODES.len() * without_sequence;
        // At most 89: always a byte.
        u8::try_from(code).unwrap_or(u8::MAX)
    }
}

/// The bytes of an output script that never change, its size first, on fixed widths.
#[derive(Debug, Clone, Copy)]
pub(super) struct OutputForm {
    pub(super) prefix: [u8; MAX_PREFIX_SIZE_BYTES],
    pub(super) prefix_size_bytes: u8,
    pub(super) suffix: [u8; MAX_SUFFIX_SIZE_BYTES],
    pub(super) suffix_size_bytes: u8,
    pub(super) payload: OutputPayload,
    /// For the first three payloads: whether there is a hash, and its size.
    pub(super) hash: Presence,
    pub(super) hash_size: HashSize,
    pub(super) hash_size_bytes: u8,
}

/// The two sizes of a hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HashSize {
    /// 20 bytes.
    Short,
    /// 32 bytes.
    Long,
}

/// What is written between the fixed bytes of an output script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OutputPayload {
    /// Nothing.
    Absent,
    /// A hash of 20 bytes.
    ShortHash,
    /// A hash or a key of 32 bytes.
    LongHash,
    /// The two coordinates of an uncompressed key.
    TwoCoordinates,
    /// There is no template: the script is written whole.
    WholeScript,
}

/// The longest prefix, and one byte for the size of the script; then rounded to eight.
const MAX_PREFIX_SIZE_BYTES: usize = 8;
const MAX_SUFFIX_SIZE_BYTES: usize = 2;
const SHORT_HASH_SIZE_BYTES: usize = 20;
const LONG_HASH_SIZE_BYTES: usize = 32;

/// A script without a template: code 0.
const WHOLE_SCRIPT: OutputForm = OutputForm {
    prefix: [0; MAX_PREFIX_SIZE_BYTES],
    prefix_size_bytes: 0,
    suffix: [0; MAX_SUFFIX_SIZE_BYTES],
    suffix_size_bytes: 0,
    payload: OutputPayload::WholeScript,
    hash: Presence::Absent,
    hash_size: HashSize::Long,
    hash_size_bytes: 0,
};

/// The forms of the output scripts, at the place their code gives.
#[expect(
    clippy::indexing_slicing,
    reason = "a table built by the compiler: a wrong index stops the build"
)]
pub(super) static OUTPUT_FORMS: [OutputForm; 1 + OutputScriptKind::TEMPLATED.len()] = {
    let mut forms = [WHOLE_SCRIPT; 1 + OutputScriptKind::TEMPLATED.len()];
    let mut index = 0;
    while index < OutputScriptKind::TEMPLATED.len() {
        forms[1 + index] = output_form(OutputScriptKind::TEMPLATED[index]);
        index += 1;
    }
    forms
};

#[expect(
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    reason = "run by the compiler alone, which stops on a wrong index; sizes are below 128"
)]
const fn output_form(kind: OutputScriptKind) -> OutputForm {
    let mut form = WHOLE_SCRIPT;
    let Some(fixed) = kind.fixed_bytes() else {
        return form;
    };
    let script_size_bytes = fixed.prefix.len() + fixed.payload_size_bytes + fixed.suffix.len();
    assert!(script_size_bytes < 128);
    form.prefix_size_bytes = 1 + fixed.prefix.len() as u8;
    form.suffix_size_bytes = fixed.suffix.len() as u8;
    form.prefix[0] = script_size_bytes as u8;
    let mut position = 0;
    while position < fixed.prefix.len() {
        form.prefix[1 + position] = fixed.prefix[position];
        position += 1;
    }
    position = 0;
    while position < fixed.suffix.len() {
        form.suffix[position] = fixed.suffix[position];
        position += 1;
    }
    match fixed.payload_size_bytes {
        0 => form.payload = OutputPayload::Absent,
        SHORT_HASH_SIZE_BYTES => {
            form.payload = OutputPayload::ShortHash;
            form.hash = Presence::Present;
            form.hash_size = HashSize::Short;
            form.hash_size_bytes = SHORT_HASH_SIZE_BYTES as u8;
        }
        LONG_HASH_SIZE_BYTES => {
            form.payload = OutputPayload::LongHash;
            form.hash = Presence::Present;
            form.hash_size_bytes = LONG_HASH_SIZE_BYTES as u8;
        }
        _ => form.payload = OutputPayload::TwoCoordinates,
    }
    form
}

/// How the witness of an input is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum WitnessForm {
    /// Item by item.
    Items = 0,
    /// A signature with full numbers, then a compressed key: P2WPKH.
    SignatureAndKey = 1,
    /// The same, where a number of the signature is short.
    ShortSignatureAndKey = 2,
    /// A signature of 64 bytes: a taproot key path.
    Schnorr = 3,
    /// No item.
    Empty = 4,
}

impl WitnessForm {
    #[inline]
    pub(super) fn from_code(code: u8) -> Option<WitnessForm> {
        match code {
            0 => Some(WitnessForm::Items),
            1 => Some(WitnessForm::SignatureAndKey),
            2 => Some(WitnessForm::ShortSignatureAndKey),
            3 => Some(WitnessForm::Schnorr),
            4 => Some(WitnessForm::Empty),
            _ => None,
        }
    }
}

/// How an item of a witness or of an input script is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum ItemForm {
    /// Whole, with its size.
    Verbatim = 0,
    /// A signature with full numbers and the usual sighash.
    Signature = 1,
    /// The same, where a number is short.
    ShortSignature = 2,
    /// Full numbers, and another sighash.
    SignatureWithSighash = 3,
    /// Any other ECDSA signature: the sizes of its numbers, and its sighash.
    FramedSignature = 4,
    /// A compressed key.
    CompressedKey = 5,
    /// 64 bytes.
    Schnorr = 6,
    /// 64 bytes, and a sighash.
    SchnorrWithSighash = 7,
    /// No byte.
    Empty = 8,
    /// `OP_0 <20 bytes>`.
    KeyHashProgram = 9,
    /// `OP_0 <32 bytes>`.
    ScriptHashProgram = 10,
}

impl ItemForm {
    #[inline]
    pub(super) fn from_code(code: u8) -> Option<ItemForm> {
        match code {
            0 => Some(ItemForm::Verbatim),
            1 => Some(ItemForm::Signature),
            2 => Some(ItemForm::ShortSignature),
            3 => Some(ItemForm::SignatureWithSighash),
            4 => Some(ItemForm::FramedSignature),
            5 => Some(ItemForm::CompressedKey),
            6 => Some(ItemForm::Schnorr),
            7 => Some(ItemForm::SchnorrWithSighash),
            8 => Some(ItemForm::Empty),
            9 => Some(ItemForm::KeyHashProgram),
            10 => Some(ItemForm::ScriptHashProgram),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use bitcoin2050_compact_encoding::append_output_script;

    use super::*;

    #[test]
    fn inverse_each_input_form_is_at_the_place_of_its_code() {
        for (place, form) in INPUT_FORMS.iter().enumerate() {
            assert_eq!(usize::from(form.code()), place, "{form:?}");
        }
        assert_eq!(INPUT_FORMS.len(), 90);
    }

    #[test]
    fn inverse_each_code_of_a_witness_and_of_an_item_reads_back() {
        for code in 0..=u8::MAX {
            let witness = WitnessForm::from_code(code).map(|form| form as u8);
            assert_eq!(witness, (code <= 4).then_some(code));
            let item = ItemForm::from_code(code).map(|form| form as u8);
            assert_eq!(item, (code <= 10).then_some(code));
        }
    }

    /// Blocks are on disks with these numbers, written here by hand: one that changes makes them unreadable, or others. Each place is
    /// the code of what stands there.
    #[test]
    fn neutral_each_code_keeps_the_number_that_is_on_the_disks() {
        use ItemForm as Item;

        let items = [
            Item::Verbatim,
            Item::Signature,
            Item::ShortSignature,
            Item::SignatureWithSighash,
            Item::FramedSignature,
            Item::CompressedKey,
            Item::Schnorr,
            Item::SchnorrWithSighash,
            Item::Empty,
            Item::KeyHashProgram,
            Item::ScriptHashProgram,
        ];
        assert_eq!(
            items.map(|form| form as u8),
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]
        );
        let witnesses = [
            WitnessForm::Items,
            WitnessForm::SignatureAndKey,
            WitnessForm::ShortSignatureAndKey,
            WitnessForm::Schnorr,
            WitnessForm::Empty,
        ];
        assert_eq!(witnesses.map(|form| form as u8), [0, 1, 2, 3, 4]);

        assert_eq!(
            [VERSION_MASK, HAS_WITNESS_FLAG, HAS_LOCK_TIME_FLAG],
            [3, 4, 8]
        );
        assert_eq!([SINGLE_SHAPE, WIDE_VALUE, USUAL_SIGHASH], [0, 255, 1]);
    }

    /// The same for an input, whose code says three things.
    #[test]
    fn neutral_each_input_code_keeps_the_number_that_is_on_the_disks() {
        use {InputScriptForm as Script, PreviousOutputForm as Previous};

        let code_of = |previous_output, script, sequence| {
            let form = InputForm {
                previous_output,
                script,
                sequence,
            };
            form.code()
        };
        let sequences = [
            SequenceCode::Final,
            SequenceCode::FinalMinusOne,
            SequenceCode::FinalMinusTwo,
            SequenceCode::Zero,
            SequenceCode::Other,
        ];
        let of_sequence = |code| code_of(Previous::WrittenTxid, Script::Empty, code);
        assert_eq!(sequences.map(of_sequence), [0, 1, 2, 3, 4]);
        let scripts = [
            Script::Empty,
            Script::SignatureAndKey,
            Script::ShortSignatureAndKey,
            Script::KeyHashProgram,
            Script::Pushes,
            Script::Verbatim,
        ];
        let of_script = |script| code_of(Previous::WrittenTxid, script, SequenceCode::Final);
        assert_eq!(scripts.map(of_script), [0, 5, 10, 15, 20, 25]);
        let previous_outputs = [Previous::WrittenTxid, Previous::InBlock, Previous::Null];
        let of_previous = |previous| code_of(previous, Script::Empty, SequenceCode::Final);
        assert_eq!(previous_outputs.map(of_previous), [0, 30, 60]);
    }

    /// The table says the same as the crate that knows the templates.
    #[test]
    fn derived_the_output_forms_rebuild_the_script_of_each_kind() {
        for kind in OutputScriptKind::TEMPLATED {
            let form = &OUTPUT_FORMS[usize::from(kind.code())];
            let payload = vec![0x77; kind.payload_size_bytes().unwrap()];
            let mut script = Vec::new();
            append_output_script(kind, &payload, &mut script).unwrap();
            let prefix = &form.prefix[..usize::from(form.prefix_size_bytes)];
            let suffix = &form.suffix[..usize::from(form.suffix_size_bytes)];
            let sized = [&[u8::try_from(script.len()).unwrap()][..], &script].concat();
            assert_eq!([prefix, &payload, suffix].concat(), sized, "{kind:?}");
        }
    }
}
