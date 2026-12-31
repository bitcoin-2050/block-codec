// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The packed form never changes: blocks packed by the first version, on somebody's disk, must
//! read back for ever. `tests/data/packed-forms.txt` holds what that version wrote.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "helpers of this test file: a failure is the test failure, with its location"
)]

mod support;

use std::fmt::Write;

use bitcoin2050_block_codec::{decode_block, encode_block};
use bitcoin2050_primitives::Sha256;
use support::{GATE_SEED, SeededRandom, generated_block, serialized, test_file};

/// Generated blocks of the file: every shape the form knows appears in them.
const GENERATED_BLOCK_COUNT: usize = 64;

/// One line of `packed-forms.txt`.
#[derive(Debug, PartialEq, Eq)]
struct PackedForm {
    name: String,
    block_size_bytes: usize,
    packed_size_bytes: usize,
    packed_sha256: String,
}

impl PackedForm {
    fn of_line(line: &str) -> PackedForm {
        let fields: Vec<&str> = line.split(' ').collect();
        let [name, block_size, packed_size, sha256] = fields.as_slice() else {
            panic!("not four fields: {line}");
        };
        PackedForm {
            name: (*name).to_owned(),
            block_size_bytes: block_size.parse().unwrap(),
            packed_size_bytes: packed_size.parse().unwrap(),
            packed_sha256: (*sha256).to_owned(),
        }
    }

    fn of_block(name: &str, block_bytes: &[u8]) -> PackedForm {
        let packed_block = encode_block(block_bytes).unwrap();
        assert_eq!(decode_block(&packed_block).unwrap(), block_bytes, "{name}");
        PackedForm {
            name: name.to_owned(),
            block_size_bytes: block_bytes.len(),
            packed_size_bytes: packed_block.len(),
            packed_sha256: hex(&Sha256::digest(&packed_block)),
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::new();
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

fn forms_of_the_first_version() -> Vec<PackedForm> {
    let text = String::from_utf8(test_file("packed-forms.txt")).unwrap();
    let lines = text.lines().filter(|line| !line.starts_with('#'));
    lines.map(PackedForm::of_line).collect()
}

fn is_generated(form: &PackedForm) -> bool {
    form.name.starts_with("generated-")
}

#[test]
fn neutral_real_blocks_are_packed_as_by_the_first_version() {
    let mut expected = forms_of_the_first_version();
    expected.retain(|form| !is_generated(form));
    assert_ne!(expected.len(), 0);
    for form in expected {
        let block_bytes = test_file(&form.name);
        assert_eq!(PackedForm::of_block(&form.name, &block_bytes), form);
    }
}

#[test]
fn neutral_blocks_of_every_shape_are_packed_as_by_the_first_version() {
    let mut expected = forms_of_the_first_version();
    expected.retain(is_generated);
    assert_eq!(expected.len(), GENERATED_BLOCK_COUNT);
    let mut random = SeededRandom::new(GATE_SEED);
    for (case, form) in expected.iter().enumerate() {
        let transaction_count = random.below(12);
        let block_bytes = serialized(&generated_block(&mut random, transaction_count));
        let packed = PackedForm::of_block(&format!("generated-{case}"), &block_bytes);
        assert_eq!(&packed, form);
    }
}
