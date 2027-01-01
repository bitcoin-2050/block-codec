# bitcoin2050-block-codec

[![tests](https://github.com/bitcoin-2050/block-codec/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/bitcoin-2050/block-codec/actions/workflows/tests.yml) [![crates.io](https://img.shields.io/crates/v/bitcoin2050-block-codec)](https://crates.io/crates/bitcoin2050-block-codec) [![docs.rs](https://img.shields.io/docsrs/bitcoin2050-block-codec)](https://docs.rs/bitcoin2050-block-codec) [![license](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/bitcoin-2050/block-codec/blob/main/LICENSE)

![bitcoin2050-block-codec packs two blocks of 2.53 MB into 1.74 MB, and gives the exact same blocks back.](https://bitcoin2050.org/pictures/block-codec/cover.svg)

This crate makes a Bitcoin block smaller, and gives the exact same block back. Use it when you keep many blocks: a node, an explorer, an indexer, an archive.

```sh
cargo add bitcoin2050-block-codec
```

You need the bytes of a block, in a file `block.raw`. A node gives them in hexadecimal, with `getblock <hash> 0`: write its answer in `block.hex`, then `xxd -r -p block.hex > block.raw`. Put the file in the folder of a new project, paste this in `src/main.rs`, then `cargo run --release`:

```rust,no_run
use bitcoin2050_block_codec::{
    BlockCompression, BlockLayout, CompressionLevel, read_stored_block, store_block,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let block = std::fs::read("block.raw")?;

    let compression = BlockCompression::Zstd(CompressionLevel::DEFAULT);
    let stored = store_block(&block, BlockLayout::PackedWhenSmaller, compression)?;
    std::fs::write("block.packed", &stored.record)?;
    // Any bytes are taken: the layout says whether these were a whole block.
    println!("{} bytes became {}, {}", block.len(), stored.record.len(), stored.layout);

    let record = std::fs::read("block.packed")?;
    assert_eq!(read_stored_block(&record)?, block);
    Ok(())
}
```

```text
1531075 bytes became 943912, packed
```

That was the block 965,001 of the main network. In a program, `bitcoin2050_primitives::hex::decode(text.trim())?` gives the bytes of the hexadecimal.

| You want to | Look at |
| --- | --- |
| keep many blocks, and take one back | [one file](#keep-many-blocks-in-one-file) |
| be sure that a block came whole | [the layout says it](#know-when-a-block-was-not-packed) |
| make the smallest archive, or use a compressor of yours | [pack, then compress](#make-the-smallest-archive) |
| know what a damaged record gives | [when the bytes are damaged](#when-the-bytes-are-damaged) |
| keep the whole chain | [the txids in a table](#if-you-keep-the-whole-chain) |

**Want a whole program?** The [cookbook](https://bitcoin2050.org/cookbook/block-codec/) has whole programs made with this crate, to run as they are and to take in your project: [recipes](#recipes).

An ordinary block takes about a third less room than its raw bytes. One where every address and every key is new takes a sixth less. Two blocks of the main network:

| Your aim | What to call | Both, 2,530,962 bytes | Smaller by |
| --- | --- | ---: | ---: |
| Read the blocks often | `store_block`, level 3 | 1,744,949 bytes | 31 % |
| The smallest archive | `encode_block`, then zstd at level 19 | 1,692,272 bytes | 33 % |
| The usual way | zstd at level 3 on the raw block | 1,893,522 bytes | 25 % |

`store_block` gains almost nothing above level 3: 0.15 % at level 19. The smallest archive takes three to six times longer to read back. A block of a few hundred bytes gains nothing: it takes a few bytes more than with zstd alone.

| | **This crate** | zstd alone | |
| --- | ---: | ---: | ---: |
| Size of a block of 1.5 MB | **943,912 bytes** | 1,050,657 bytes | 1.11× smaller |
| Size of a block of 1 MB without witnesses | **801,037 bytes** | 842,865 bytes | 1.05× smaller |
| Store the block of 1.5 MB | **2.8 ms** | 3.9 ms | 1.4× faster |
| Read it back | **276 µs** | 326 µs | 1.18× faster |
| Store the block of 1 MB | **1.8 ms** | 2.9 ms | 1.6× faster |
| Read it back | **123 µs** | 197 µs | 1.6× faster |

The blocks are those of heights 965,001 and 413,567. "zstd alone" is the zstd library on the raw block, the usual way to make it smaller. Both sides compress at level 3 and add a checksum. One thread of a 64-bit ARM processor, `zstd` 0.13.6. Measure it again: `cargo bench`. Built with `lto = "fat"` and `codegen-units = 1`: put both in the `[profile.release]` of your program to get these times.

<!-- x86-64 -->
The same on an x86-64 processor:

| | **This crate** | zstd alone | |
| --- | ---: | ---: | ---: |
| Size of a block of 1.5 MB | **943,912 bytes** | 1,050,657 bytes | 1.11× smaller |
| Size of a block of 1 MB without witnesses | **801,037 bytes** | 842,865 bytes | 1.05× smaller |
| Store the block of 1.5 MB | **7.2 ms** | 7.9 ms | 1.10× faster |
| Read it back | 821 µs | 715 µs | 1.15× slower |
| Store the block of 1 MB | **4.0 ms** | 5.9 ms | 1.5× faster |
| Read it back | **294 µs** | 414 µs | 1.4× faster |

<!-- end of x86-64 -->

There, zstd alone reads the block of 1.5 MB back sooner. This crate does not store 1,544 of its txids, and hashes each of them again; that processor has no instructions for SHA-256.

A block repeats itself in ways a general compressor does not see: the opcodes around each address, the frame around each signature, the txids of transactions it already holds. Most of its transactions have the same shape: as many inputs and outputs, of the same kinds. This crate writes each shape once, then only what differs. Random bytes, such as hashes and signatures, are stored as they are: nothing shrinks them, and they are copied back at once.

A block where most transactions spend the one just before is read back slower than with zstd alone, and is smaller: the txids that it holds already are not stored, and each has to be computed again before the transaction that spends it. Of 35 blocks of mainnet, one in ten from 980,121 on, 13 were: 1.02 to 4.9 times slower, and 1.1 to 2.2 times smaller. The 35 together took 0.86 of the time of zstd, and 0.91 of its bytes.

## Keep many blocks in one file

![Blocks are packed one after the other in a file; with the place and the length of a record, its block comes back.](https://bitcoin2050.org/pictures/block-codec/one-file.svg)

**A record does not say its length**: keep it beside, with the place where the record starts. A byte more or less, and the record is refused. This adds blocks to a file, and takes one back:

```rust
use std::error::Error;
use std::io::{Read, Seek, SeekFrom, Write};

use bitcoin2050_block_codec::{
    BlockCompression, BlockLayout, CompressionLevel, read_stored_block, store_block,
};

/// Where a record is in the file. Keep these in the order of the blocks, or by their hash.
struct Place {
    offset: u64,
    length: usize,
}

fn add(archive: &mut (impl Write + Seek), block: &[u8]) -> Result<Place, Box<dyn Error>> {
    let compression = BlockCompression::Zstd(CompressionLevel::DEFAULT);
    let record = store_block(block, BlockLayout::PackedWhenSmaller, compression)?.record;
    let offset = archive.seek(SeekFrom::End(0))?;
    archive.write_all(&record)?;
    Ok(Place { offset, length: record.len() })
}

fn take(archive: &mut (impl Read + Seek), place: &Place) -> Result<Vec<u8>, Box<dyn Error>> {
    archive.seek(SeekFrom::Start(place.offset))?;
    let mut record = vec![0; place.length];
    archive.read_exact(&mut record)?;
    Ok(read_stored_block(&record)?)
}
```

The hash of a block is that of its first 80 bytes, `Hash256::double_sha256(&block[..80])` with [`bitcoin2050-primitives`](https://github.com/bitcoin-2050/primitives): to be sure that you took out the one you wanted.

`BlockLayout::PackedWhenSmaller` is the one to take. It packs the block when that makes fewer bytes before zstd, as with every block of the main network that we tried, and compresses once. `Smallest` makes both records and keeps the smaller, in twice the time: it differs on unusual blocks alone, thousands of transactions that are nearly the same for example. `Serialized` compresses the bytes of the block as they are: it is there to compare. For anything else than blocks, take [`bitcoin2050-zstd`](https://github.com/bitcoin-2050/zstd).

## Know when a block was not packed

`store_block` takes any bytes, up to the 4,000,000 of the largest block. Those that are not a whole block are compressed as they are, without an error: `stored.layout` says it. An archive looks at it, or a file cut in two goes in unseen:

```rust
use bitcoin2050_block_codec::{
    BlockCompression, BlockLayout, CompressionLevel, SerializedReason, StoredLayout, store_block,
};

fn pack(block: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let compression = BlockCompression::Zstd(CompressionLevel::DEFAULT);
    let stored = store_block(block, BlockLayout::PackedWhenSmaller, compression)?;
    match stored.layout {
        StoredLayout::Serialized(SerializedReason::PackingRefused(why)) => {
            Err(format!("not a whole block: {why}").into())
        }
        // Packed, or a block so small that packing gains nothing: both read back.
        StoredLayout::Packed | StoredLayout::Serialized(_) => Ok(stored.record),
    }
}

fn main() {
    assert!(pack(b"half a block").is_err());
}
```

## Make the smallest archive

![encode_block removes and sorts, zstd compresses what is left.](https://bitcoin2050.org/pictures/block-codec/smallest.svg)

`encode_block` compresses nothing: it only removes and sorts, in one piece that you give to zstd or to anything else. Here with [`bitcoin2050-zstd`](https://github.com/bitcoin-2050/zstd):

```sh
cargo add bitcoin2050-zstd
```

```rust
use std::error::Error;

use bitcoin2050_block_codec::{MAX_PACKED_SIZE_BYTES, decode_block, encode_block};
use bitcoin2050_zstd::{CompressionLevel, DecoderLimits, EncoderOptions, compress, decompress};

fn pack(block: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let options = EncoderOptions::new(CompressionLevel::new(19)?);
    Ok(compress(&encode_block(block)?, &options))
}

fn unpack(record: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let limits = DecoderLimits::for_output(MAX_PACKED_SIZE_BYTES as u64);
    let packed = decompress(record, &limits, None)?;
    Ok(decode_block(&packed)?)
}
```

`encode_block` decodes its result once before you get it: you never receive bytes that would not give your block back.

**A packed block has no checksum of its own.** Here zstd adds one. If your compressor does not, keep one yourself: with a byte changed in the middle of a signature, `decode_block` gives a block, and not yours.

## When the bytes are damaged

Every record of `store_block` ends with a checksum. When one was damaged by accident, you get an error that says what is wrong, and not another block:

```rust
use bitcoin2050_block_codec::read_stored_block;

fn main() {
    let error = read_stored_block(&[42, 0, 0]).unwrap_err();
    assert_eq!(
        error.to_string(),
        "stored block: not a stored block: its first byte is 42"
    );
}
```

A checksum is for accidents. Whoever writes a record also writes its checksum, and may put any block in it: when it comes from a stranger, compare the hash of the block with the one you asked for.

Reading is safe for your program, on bytes from strangers too: sizes are checked before memory is reserved, and no block grows past the 4,000,000 bytes the network allows. No record is longer than `MAX_RECORD_SIZE_BYTES`: when somebody sends you its length, refuse one above it before you read.

## If you keep the whole chain

An input still holds the txid of the transaction it spends, 32 random bytes. With a table of all txids, written once, it can say "transaction 812 of the block 140 below" in a few bytes. The module `positions` does that: you give it the table, a `TxidTable`. That table takes 32 bytes for each transaction of the chain, and without it the blocks cannot be read: it is worth it for the whole chain, not for a part of it.

## Recipes

Whole programs made with this crate, to run as they are and to take in your project: `cookbook play block-archive` shows the first one at work, once you have [the command](https://bitcoin2050.org/cookbook/#play-one).

| You want to | Take |
| --- | --- |
| make a folder of blocks smaller, and give them back | [block-archive](https://bitcoin2050.org/cookbook/block-codec/block-archive/) |
| hold more blocks in the same memory | [blocks-in-memory](https://bitcoin2050.org/cookbook/block-codec/blocks-in-memory/) |
| keep all your blocks in one file | [one-file](https://bitcoin2050.org/cookbook/block-codec/one-file/) |
| copy blocks to another computer | [send-blocks](https://bitcoin2050.org/cookbook/block-codec/send-blocks/) |

It is also in [archive-new-blocks](https://bitcoin2050.org/cookbook/together/archive-new-blocks/). [Every recipe](https://bitcoin2050.org/cookbook/all/), by trade or by a word.

## Check it yourself

It takes a few seconds. The last line looks for blocks that break it, until you stop it: it needs the nightly compiler and `cargo-fuzz`.

```sh
git clone https://github.com/bitcoin-2050/block-codec && cd block-codec
cargo test
(cd fuzz && cargo +nightly fuzz run --fuzz-dir . shaped_block)
```

- Real blocks and drawn ones come back byte for byte, whatever the shape of their transactions.
- One bit flipped anywhere in a stored block: an error, or the same block when that bit says nothing; never another block.
- Blocks packed and stored in each form that this crate ever wrote are kept in the repository, and must read back for ever.
- Counts and sizes made to lie are refused before any loop or any memory.

To read the code, start with `src/shaped/mod.rs`, what a stored block is made of, then `src/shaped/pack.rs` and `src/shaped/rebuild.rs`, which face each other.

## Limits

It checks no rule of Bitcoin: a packed block is as valid as the one it came from. It writes no file. It has nothing to do with the "compact blocks" nodes send each other (BIP152), which leave transactions out: here nothing is missing.

Rust 1.89 or later, on Linux, macOS and Windows.

## License

Copyright 2026 Mounir R'Quiba. Apache License 2.0: keep the LICENSE and NOTICE files if you reuse this code.

To report a bug or send a change, read [CONTRIBUTING.md](CONTRIBUTING.md) first. Part of [Bitcoin 2050](https://bitcoin2050.org).
