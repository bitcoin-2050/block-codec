# Changelog

Versions follow [semantic versioning](https://semver.org).

## 1.0.0

First version. Packs a Bitcoin block into fewer bytes, and gives the exact same block back.

- Make a record of a block, packed, compressed and with a checksum, ready to write on disk: `store_block`.
- Get the block of a record back, byte for byte, with `read_stored_block`: a record damaged by accident gives an error, and not another block.
- Choose the form with `BlockLayout`: packed when that is smaller, the smaller of both records, or the block as it is.
- Compress with zstd at the `CompressionLevel` you want, or not at all: `BlockCompression`.
- Know whether a block was packed, and why not, with `StoredBlock::layout`: `StoredLayout`, `SerializedReason`.
- Refuse a record that is too long before you read it, with `MAX_RECORD_SIZE_BYTES`.
- Pack a block in one piece, to compress as you like, with `encode_block`: its result is decoded once before you get it.
- Unpack it with `decode_block`; a packed block has no checksum of its own, so keep one, or let your compressor add it.
- Size buffers with `MAX_BLOCK_SIZE_BYTES`, the largest block, and `MAX_PACKED_SIZE_BYTES`, the largest packed one.
- Recognize a packed block by its first byte, `PACKED_FORMAT_VERSION`, and a positioned one by `POSITIONED_FORMAT_VERSION`.
- Keep the whole chain with the module `positions`: the txids of earlier blocks become a place in a `TxidTable` that you keep.
- List the txids of earlier blocks that a packed block holds with `external_txids_of`, at most `MAX_EXTERNAL_TXIDS`.
- Replace each one with an `ExternalPosition`, or leave it as it is: `position_external_txids`, `ExternalReference`.
- Get the packed block back with `restore_external_txids`: a table that gives other txids is refused.
- Know the bytes of a reference before you write it: `reference_size_bytes`, `rank_width_bytes`.
- Learn what is wrong from `StoredBlockError`, `RecordError`, `BlockDecodeError`, `BlockEncodeError` and `PositionError`.
- Match on the parts of these errors with the module `error`: `BlockStream`, `ShapeError`, `PushError`, `StackItemError`, `ZstdError` and more.
- Read bytes from strangers: sizes are checked before memory is reserved, and no block grows past the largest one.
- The checksum is for accidents: when a record comes from a stranger, compare the hash of its block with the one you asked for.
- No rule of Bitcoin is checked: a packed block is as valid as the one it came from.
- A record does not say its length, and no file is written: keep the length beside the place where the record starts.
- Rust 1.89 or later, on Linux, macOS and Windows, without `unsafe` code.
