// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Witness items and pushed data, stored by shape.
//!
//! Signatures and keys are random bytes that nothing shrinks, but what surrounds them is not: six
//! bytes of DER around `r` and `s`, one byte for the parity of a key, and the length of every
//! item. One code replaces all that; the random part goes to its own stream. Only the layout
//! counts, never the validity: a wrong signature with the right layout comes back the same.

use std::fmt;

/// DER `SEQUENCE` tag that opens an ECDSA signature.
const DER_SEQUENCE_TAG: u8 = 0x30;
/// DER `INTEGER` tag before `r` and before `s`.
const DER_INTEGER_TAG: u8 = 0x02;
/// Bytes of DER framing inside the sequence: two tags and two lengths.
const DER_INTEGER_FRAMING_SIZE_BYTES: usize = 4;
/// Bytes of a compressed public key: parity prefix and x coordinate.
pub(crate) const COMPRESSED_KEY_SIZE_BYTES: usize = 33;
/// Prefix of a compressed key whose y is even.
const EVEN_KEY_PREFIX: u8 = 0x02;
/// Prefix of a compressed key whose y is odd.
const ODD_KEY_PREFIX: u8 = 0x03;
/// Bytes of a BIP340 signature with the default sighash.
pub(crate) const SCHNORR_SIGNATURE_SIZE_BYTES: usize = 64;
/// Bytes of a BIP340 signature followed by an explicit sighash byte.
pub(crate) const SCHNORR_SIGNATURE_WITH_SIGHASH_SIZE_BYTES: usize = 65;

/// The layout of one item. The discriminant is the stored code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub(crate) enum StackItemShape {
    /// Any other item, stored with its length.
    Verbatim = 0,
    /// `30 L 02 rl r 02 sl s h`: the two sizes and the sighash byte are stored as codes,
    /// `r` and `s` as random bytes.
    EcdsaSignature = 1,
    /// `02 x`: x only.
    EvenCompressedKey = 2,
    /// `03 x`: x only.
    OddCompressedKey = 3,
    /// 64 bytes.
    SchnorrSignature = 4,
    /// 65 bytes.
    SchnorrSignatureWithSighash = 5,
}

impl StackItemShape {
    /// The shape stored under `code`, `None` for an unknown code.
    #[must_use]
    pub(crate) fn from_code(code: u8) -> Option<StackItemShape> {
        let shape = match code {
            0 => StackItemShape::Verbatim,
            1 => StackItemShape::EcdsaSignature,
            2 => StackItemShape::EvenCompressedKey,
            3 => StackItemShape::OddCompressedKey,
            4 => StackItemShape::SchnorrSignature,
            5 => StackItemShape::SchnorrSignatureWithSighash,
            _ => return None,
        };
        Some(shape)
    }

    /// The stored code.
    #[must_use]
    pub(crate) fn code(self) -> u8 {
        self as u8
    }
}

/// The parity of the y coordinate of a compressed key, its prefix byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum KeyParity {
    /// Prefix `02`.
    Even,
    /// Prefix `03`.
    Odd,
}

impl KeyParity {
    /// The shape that stores a key of this parity.
    #[must_use]
    pub(crate) fn shape(self) -> StackItemShape {
        match self {
            KeyParity::Even => StackItemShape::EvenCompressedKey,
            KeyParity::Odd => StackItemShape::OddCompressedKey,
        }
    }

    fn prefix(self) -> u8 {
        match self {
            KeyParity::Even => EVEN_KEY_PREFIX,
            KeyParity::Odd => ODD_KEY_PREFIX,
        }
    }
}

/// The parts of a DER-framed signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EcdsaSignatureParts<'item> {
    /// The bytes of `r`, exactly as framed.
    pub(crate) r_value: &'item [u8],
    /// The bytes of `s`, exactly as framed.
    pub(crate) s_value: &'item [u8],
    /// The trailing sighash byte.
    pub(crate) sighash: u8,
}

/// An item split by its shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClassifiedItem<'item> {
    /// Stored as is, with its length.
    Verbatim(&'item [u8]),
    /// Stored as its parts.
    EcdsaSignature(EcdsaSignatureParts<'item>),
    /// Stored as its x coordinate.
    CompressedKey {
        /// The parity of y, held by the shape code.
        parity: KeyParity,
        /// The 32 bytes of x.
        x_coordinate: &'item [u8],
    },
    /// A 64- or 65-byte item, stored whole without its length.
    Schnorr {
        /// The shape, which holds the size.
        shape: StackItemShape,
        /// The whole item.
        signature: &'item [u8],
    },
}

impl ClassifiedItem<'_> {
    /// The size of the item once rebuilt.
    ///
    /// # Errors
    ///
    /// [`StackItemError::EcdsaPartTooLong`], as when it is appended.
    pub(crate) fn size_bytes(&self) -> Result<usize, StackItemError> {
        match self {
            ClassifiedItem::Verbatim(bytes) => Ok(bytes.len()),
            ClassifiedItem::EcdsaSignature(parts) => {
                let lengths = parts.der_lengths()?;
                // The tag and the length of the sequence before it, the sighash after.
                Ok(2 + usize::from(lengths.sequence) + 1)
            }
            ClassifiedItem::CompressedKey { x_coordinate, .. } => Ok(1 + x_coordinate.len()),
            ClassifiedItem::Schnorr { signature, .. } => Ok(signature.len()),
        }
    }

    /// Appends the item as it was before it was split.
    ///
    /// # Errors
    ///
    /// [`StackItemError::EcdsaPartTooLong`]: nothing is appended.
    pub(crate) fn append_to(&self, output: &mut Vec<u8>) -> Result<(), StackItemError> {
        match self {
            ClassifiedItem::Verbatim(bytes)
            | ClassifiedItem::Schnorr {
                signature: bytes, ..
            } => output.extend_from_slice(bytes),
            ClassifiedItem::EcdsaSignature(parts) => append_ecdsa_signature(*parts, output)?,
            ClassifiedItem::CompressedKey {
                parity,
                x_coordinate,
            } => append_compressed_key(*parity, x_coordinate, output),
        }
        Ok(())
    }
}

/// The one-byte lengths of a DER frame: of the whole sequence, of `r` and of `s`.
struct DerLengths {
    sequence: u8,
    r_value: u8,
    s_value: u8,
}

impl EcdsaSignatureParts<'_> {
    /// The lengths around the parts, when each fits its byte.
    fn der_lengths(&self) -> Result<DerLengths, StackItemError> {
        let too_long = StackItemError::EcdsaPartTooLong {
            r_size_bytes: self.r_value.len(),
            s_size_bytes: self.s_value.len(),
        };
        let sequence_size_bytes =
            DER_INTEGER_FRAMING_SIZE_BYTES + self.r_value.len() + self.s_value.len();
        Ok(DerLengths {
            sequence: u8::try_from(sequence_size_bytes).map_err(|_| too_long)?,
            r_value: u8::try_from(self.r_value.len()).map_err(|_| too_long)?,
            s_value: u8::try_from(self.s_value.len()).map_err(|_| too_long)?,
        })
    }
}

/// Splits `item` by its layout.
#[must_use]
pub(crate) fn classify_stack_item(item: &[u8]) -> ClassifiedItem<'_> {
    if let Some(classified_key) = classify_compressed_key(item) {
        return classified_key;
    }
    match item.len() {
        SCHNORR_SIGNATURE_SIZE_BYTES => {
            return ClassifiedItem::Schnorr {
                shape: StackItemShape::SchnorrSignature,
                signature: item,
            };
        }
        SCHNORR_SIGNATURE_WITH_SIGHASH_SIZE_BYTES => {
            return ClassifiedItem::Schnorr {
                shape: StackItemShape::SchnorrSignatureWithSighash,
                signature: item,
            };
        }
        _ => {}
    }
    match split_der_signature(item) {
        Some(parts) => ClassifiedItem::EcdsaSignature(parts),
        None => ClassifiedItem::Verbatim(item),
    }
}

fn classify_compressed_key(item: &[u8]) -> Option<ClassifiedItem<'_>> {
    if item.len() != COMPRESSED_KEY_SIZE_BYTES {
        return None;
    }
    let (prefix, x_coordinate) = item.split_first()?;
    let parity = match *prefix {
        EVEN_KEY_PREFIX => KeyParity::Even,
        ODD_KEY_PREFIX => KeyParity::Odd,
        _ => return None,
    };
    Some(ClassifiedItem::CompressedKey {
        parity,
        x_coordinate,
    })
}

/// The parts of `30 L 02 rl r 02 sl s h` when every length agrees with the item's size.
fn split_der_signature(item: &[u8]) -> Option<EcdsaSignatureParts<'_>> {
    let (&sequence_tag, after_tag) = item.split_first()?;
    let (&sequence_size, sequence_and_sighash) = after_tag.split_first()?;
    if sequence_tag != DER_SEQUENCE_TAG {
        return None;
    }
    let (sequence_body, sighash_bytes) =
        sequence_and_sighash.split_at_checked(usize::from(sequence_size))?;
    let [sighash] = *sighash_bytes else {
        return None;
    };
    let (r_value, after_r) = split_der_integer(sequence_body)?;
    let (s_value, after_s) = split_der_integer(after_r)?;
    if !after_s.is_empty() || r_value.is_empty() || s_value.is_empty() {
        return None;
    }
    Some(EcdsaSignatureParts {
        r_value,
        s_value,
        sighash,
    })
}

/// Splits `02 size bytes…` into the integer's bytes and what follows.
fn split_der_integer(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&integer_tag, after_tag) = bytes.split_first()?;
    let (&integer_size, after_size) = after_tag.split_first()?;
    if integer_tag != DER_INTEGER_TAG {
        return None;
    }
    after_size.split_at_checked(usize::from(integer_size))
}

/// Appends the DER-framed signature that `parts` describe.
///
/// # Errors
///
/// [`StackItemError::EcdsaPartTooLong`] when a part or the whole sequence does not fit
/// the one-byte lengths of the frame: such parts never come from [`classify_stack_item`].
pub(crate) fn append_ecdsa_signature(
    parts: EcdsaSignatureParts<'_>,
    output: &mut Vec<u8>,
) -> Result<(), StackItemError> {
    let lengths = parts.der_lengths()?;
    output.extend_from_slice(&[
        DER_SEQUENCE_TAG,
        lengths.sequence,
        DER_INTEGER_TAG,
        lengths.r_value,
    ]);
    output.extend_from_slice(parts.r_value);
    output.extend_from_slice(&[DER_INTEGER_TAG, lengths.s_value]);
    output.extend_from_slice(parts.s_value);
    output.push(parts.sighash);
    Ok(())
}

/// Appends a compressed key from its parity and x coordinate.
pub(crate) fn append_compressed_key(parity: KeyParity, x_coordinate: &[u8], output: &mut Vec<u8>) {
    output.push(parity.prefix());
    output.extend_from_slice(x_coordinate);
}

/// Why an item could not be rebuilt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackItemError {
    /// The parts of an ECDSA item do not fit its one-byte DER lengths.
    EcdsaPartTooLong {
        /// Bytes of `r`.
        r_size_bytes: usize,
        /// Bytes of `s`.
        s_size_bytes: usize,
    },
}

impl fmt::Display for StackItemError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let StackItemError::EcdsaPartTooLong {
            r_size_bytes,
            s_size_bytes,
        } = self;
        write!(
            formatter,
            "an ECDSA signature of {r_size_bytes} and {s_size_bytes} bytes does not fit its DER frame"
        )
    }
}

impl std::error::Error for StackItemError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn der_signature(r_value: &[u8], s_value: &[u8], sighash: u8) -> Vec<u8> {
        let parts = EcdsaSignatureParts {
            r_value,
            s_value,
            sighash,
        };
        let mut item = Vec::new();
        append_ecdsa_signature(parts, &mut item).unwrap();
        item
    }

    fn rebuilt(item: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        let classified = classify_stack_item(item);
        classified.append_to(&mut output).unwrap();
        assert_eq!(classified.size_bytes(), Ok(output.len()));
        output
    }

    #[test]
    fn passing_typical_signature_splits_into_r_s_and_sighash() {
        let item = der_signature(&[0x41; 32], &[0x52; 32], 0x01);
        assert_eq!(item.len(), 71);
        let ClassifiedItem::EcdsaSignature(parts) = classify_stack_item(&item) else {
            panic!("a DER signature is classified as such");
        };
        assert_eq!(
            (parts.r_value.len(), parts.s_value.len(), parts.sighash),
            (32, 32, 0x01)
        );
    }

    #[test]
    fn inverse_every_layout_rebuilds_exactly() {
        let mut items = vec![
            Vec::new(),
            vec![0x00],
            der_signature(&[0x80; 33], &[0x7f; 32], 0x81),
            der_signature(&[0x01], &[0x01], 0x00),
            [&[EVEN_KEY_PREFIX][..], &[0x33; 32]].concat(),
            [&[ODD_KEY_PREFIX][..], &[0x33; 32]].concat(),
            [&[0x04][..], &[0x33; 32]].concat(),
            vec![0x99; SCHNORR_SIGNATURE_SIZE_BYTES],
            vec![0x99; SCHNORR_SIGNATURE_WITH_SIGHASH_SIZE_BYTES],
            vec![0x30; 520],
        ];
        let mut truncated_signature = der_signature(&[0x41; 32], &[0x52; 32], 0x01);
        truncated_signature.pop();
        items.push(truncated_signature);
        for item in items {
            assert_eq!(rebuilt(&item), item);
        }
    }

    #[test]
    fn neutral_inconsistent_der_lengths_stay_verbatim() {
        let mut wrong_sequence_size = der_signature(&[0x41; 32], &[0x52; 32], 0x01);
        if let Some(sequence_size) = wrong_sequence_size.get_mut(1) {
            *sequence_size += 1;
        }
        assert_eq!(
            classify_stack_item(&wrong_sequence_size),
            ClassifiedItem::Verbatim(&wrong_sequence_size)
        );
        let empty_r = [
            DER_SEQUENCE_TAG,
            0x05,
            DER_INTEGER_TAG,
            0x00,
            DER_INTEGER_TAG,
            0x01,
            0x01,
            0x01,
        ];
        assert_eq!(
            classify_stack_item(&empty_r),
            ClassifiedItem::Verbatim(&empty_r)
        );
    }

    #[test]
    fn breaking_parts_too_long_for_der_lengths_are_refused() {
        let long_r = [0x41; 256];
        let parts = EcdsaSignatureParts {
            r_value: &long_r,
            s_value: &[0x01],
            sighash: 0x01,
        };
        let too_long = StackItemError::EcdsaPartTooLong {
            r_size_bytes: 256,
            s_size_bytes: 1,
        };
        let mut output = Vec::new();
        assert_eq!(append_ecdsa_signature(parts, &mut output), Err(too_long));
        assert_eq!(output, Vec::<u8>::new());
        assert_eq!(
            ClassifiedItem::EcdsaSignature(parts).size_bytes(),
            Err(too_long)
        );
    }

    #[test]
    fn derived_item_size_is_the_parts_plus_seven_framing_bytes() {
        let item = der_signature(&[0x41; 33], &[0x52; 31], 0x03);
        assert_eq!(item.len(), 33 + 31 + 7);
        for code in 0..=5 {
            assert_eq!(StackItemShape::from_code(code).unwrap().code(), code);
        }
        assert_eq!(StackItemShape::from_code(6), None);
    }
}
