// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What an item of a witness, or one that a script pushes, is written as.

use crate::shaped::shape_codes::USUAL_SIGHASH;
use crate::shaped::signature_numbers::{NumberSizes, SignatureNumbers, numbers_of};
use crate::stack_item::{
    ClassifiedItem, EcdsaSignatureParts, KeyParity, StackItemShape, classify_stack_item,
};

/// The longest signature written with its sizes: above, a push has another opcode.
const MAX_FRAMED_SIGNATURE_SIZE_BYTES: usize = 75;
/// Three tags, three sizes and a sighash.
const FRAMING_SIZE_BYTES: usize = 7;

/// An item, by what is stored of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ShapedItem<'item> {
    /// No byte.
    Empty,
    /// Matches nothing below.
    Verbatim(&'item [u8]),
    /// An ECDSA signature with the usual sighash.
    Signature {
        numbers: SignatureNumbers,
        sizes: NumberSizes,
    },
    /// Another sighash, and numbers of 32 bytes.
    SignatureWithSighash {
        numbers: SignatureNumbers,
        sighash: u8,
    },
    /// Any other ECDSA signature.
    FramedSignature {
        r_value: &'item [u8],
        s_value: &'item [u8],
        /// The size of `r`, that of `s`, the sighash.
        sizes_and_sighash: [u8; 3],
    },
    CompressedKey {
        is_odd: bool,
        x_coordinate: &'item [u8; 32],
    },
    Schnorr(&'item [u8; 64]),
    SchnorrWithSighash {
        signature: &'item [u8; 64],
        sighash: u8,
    },
    /// `OP_0 <20 bytes>`.
    KeyHashProgram(&'item [u8; 20]),
    /// `OP_0 <32 bytes>`.
    ScriptHashProgram(&'item [u8; 32]),
}

pub(super) fn shape_of_item(item: &[u8]) -> ShapedItem<'_> {
    if item.is_empty() {
        return ShapedItem::Empty;
    }
    if let Some(program) = shape_of_program(item) {
        return program;
    }
    match classify_stack_item(item) {
        ClassifiedItem::Verbatim(bytes) => ShapedItem::Verbatim(bytes),
        ClassifiedItem::EcdsaSignature(parts) => shape_of_signature(item, &parts),
        ClassifiedItem::CompressedKey {
            parity,
            x_coordinate,
        } => match x_coordinate.try_into() {
            Ok(x_coordinate) => ShapedItem::CompressedKey {
                is_odd: parity == KeyParity::Odd,
                x_coordinate,
            },
            Err(_) => ShapedItem::Verbatim(item),
        },
        ClassifiedItem::Schnorr { shape, signature } => shape_of_schnorr(shape, signature),
    }
}

fn shape_of_program(item: &[u8]) -> Option<ShapedItem<'_>> {
    match item {
        [0, 20, hash @ ..] => hash.try_into().ok().map(ShapedItem::KeyHashProgram),
        [0, 32, hash @ ..] => hash.try_into().ok().map(ShapedItem::ScriptHashProgram),
        _ => None,
    }
}

fn shape_of_signature<'item>(
    item: &'item [u8],
    parts: &EcdsaSignatureParts<'item>,
) -> ShapedItem<'item> {
    let sighash = parts.sighash;
    match numbers_of(parts) {
        Some((numbers, sizes)) if sighash == USUAL_SIGHASH => {
            return ShapedItem::Signature { numbers, sizes };
        }
        Some((numbers, NumberSizes::Full)) => {
            return ShapedItem::SignatureWithSighash { numbers, sighash };
        }
        Some((_, NumberSizes::Short)) | None => {}
    }
    let numbers_size = parts.r_value.len() + parts.s_value.len();
    let sizes = (
        u8::try_from(parts.r_value.len()),
        u8::try_from(parts.s_value.len()),
    );
    if let (Ok(r_size), Ok(s_size)) = sizes
        && FRAMING_SIZE_BYTES + numbers_size <= MAX_FRAMED_SIGNATURE_SIZE_BYTES
    {
        return ShapedItem::FramedSignature {
            r_value: parts.r_value,
            s_value: parts.s_value,
            sizes_and_sighash: [r_size, s_size, sighash],
        };
    }
    ShapedItem::Verbatim(item)
}

fn shape_of_schnorr(shape: StackItemShape, signature: &[u8]) -> ShapedItem<'_> {
    match (shape, signature) {
        (StackItemShape::SchnorrSignatureWithSighash, [first @ .., sighash]) => {
            match first.try_into() {
                Ok(first) => ShapedItem::SchnorrWithSighash {
                    signature: first,
                    sighash: *sighash,
                },
                Err(_) => ShapedItem::Verbatim(signature),
            }
        }
        _ => match signature.try_into() {
            Ok(signature) => ShapedItem::Schnorr(signature),
            Err(_) => ShapedItem::Verbatim(signature),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A signature whose numbers have these sizes and need no zero before them.
    fn signature(r_size: u8, s_size: u8, sighash: u8) -> Vec<u8> {
        let number = |size: u8| [&[0x02, size][..], &vec![0x42; usize::from(size)]].concat();
        let numbers = [number(r_size), number(s_size)].concat();
        let sequence_size = u8::try_from(numbers.len()).unwrap();
        [&[0x30, sequence_size][..], &numbers, &[sighash]].concat()
    }

    /// Any of them kept whole would read back as well, and take more room without a word.
    #[test]
    fn derived_an_item_is_kept_whole_only_when_no_shape_holds_it() {
        let hash = [0x77; 32];
        let key_hash_program = [&[0, 20][..], &hash[..20]].concat();
        let script_hash_program = [&[0, 32][..], &hash].concat();
        let numbers = [0x42; 64];
        let short_numbers = [&[0; 2][..], &[0x42; 62]].concat();
        for (item, expected) in [
            (vec![], ShapedItem::Empty),
            (
                key_hash_program,
                ShapedItem::KeyHashProgram(hash.first_chunk().unwrap()),
            ),
            (script_hash_program, ShapedItem::ScriptHashProgram(&hash)),
            (
                signature(32, 32, 0x01),
                ShapedItem::Signature {
                    numbers,
                    sizes: NumberSizes::Full,
                },
            ),
            (
                signature(30, 32, 0x01),
                ShapedItem::Signature {
                    numbers: short_numbers.try_into().unwrap(),
                    sizes: NumberSizes::Short,
                },
            ),
            (
                signature(32, 32, 0x83),
                ShapedItem::SignatureWithSighash {
                    numbers,
                    sighash: 0x83,
                },
            ),
            (
                vec![0x11; 65],
                ShapedItem::SchnorrWithSighash {
                    signature: &[0x11; 64],
                    sighash: 0x11,
                },
            ),
        ] {
            assert_eq!(shape_of_item(&item), expected, "{item:x?}");
        }
    }

    /// Numbers that DER writes otherwise keep their sizes, up to what one opcode pushes.
    #[test]
    fn neutral_the_longest_signature_kept_with_its_sizes_has_75_bytes() {
        let framed_sizes = |r_size, s_size| {
            let item = signature(r_size, s_size, 0x01);
            let ShapedItem::FramedSignature {
                sizes_and_sighash, ..
            } = shape_of_item(&item)
            else {
                return None;
            };
            Some(sizes_and_sighash)
        };
        assert_eq!(framed_sizes(20, 32), Some([20, 32, 0x01]));
        assert_eq!(framed_sizes(34, 34), Some([34, 34, 0x01]));
        assert_eq!(framed_sizes(34, 35), None);
    }
}
