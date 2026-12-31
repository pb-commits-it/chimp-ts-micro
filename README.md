# chimp-ts-micro

Single-file embedded columnar time-series store in pure Rust (`std` only, `#![forbid(unsafe_code)]`, zero external crates).

## Overview

`chimp-ts-micro` stores strictly monotonic `(timestamp, f64)` time-series samples in a single portable append-only binary file with:

- **Exact 64-bit Gorilla `Delta-of-Delta` timestamp coding** (`i64` or `u64`, canonical ULEB128 initial delta `d1`, 6-tier `T0`–`T5` canonical two's-complement prefixes).
- **Bit-exact `Chimp128` XOR float64 compression** (128-slot ring buffer, 14-bit suffix index table mirrored in the decoder for bijective canonicality, operating exclusively on `u64` IEEE-754 bit patterns so `+0.0`, `-0.0`, subnormals, `±Inf`, quiet NaN payloads, and signaling NaN payloads round-trip bit-for-bit).
- **Fixed 72-byte zone-map block headers & three-level CRC-32C integrity** (`header_crc32c`, `payload_crc32c`, `block_crc32c` using Castagnoli polynomial `0x82F63B78`).
- **True zero-decode `[t0, t1]` predicate pruning**: blocks outside `[t0, t1]` are skipped without seeking, reading payload bytes, or invoking bit decoders.
- **Fail-closed crash safety**: `open()` validates file framing, all block headers and `END1` footers, exact EOF alignment, and the final block's payload/footer CRCs, refusing torn tails without mutating the file.

### Scope & Explicit Non-Goals

- Pure Rust 2021 standard library only (`[dependencies]` and `[dev-dependencies]` empty, MSRV 1.85, `#![forbid(unsafe_code)]`).
- Completely offline: zero network I/O, zero subprocesses in shipped library/CLI code, zero runtime environment dependencies.
- **Explicit non-goals:** no Apache Arrow or Parquet export, no multi-writer locking or WAL sidecars, no silent torn-tail repair on `open()`, no multi-column schemas or background compaction, no `mmap` or `unsafe` SIMD.
- **Measurement policy:** this README states only exact wire specifications and analytical bit/memory bounds; no unmeasured throughput or corpus compression-ratio claims are made.
- **Integrity vs. authenticity:** CRC-32C detects accidental corruption and partial/torn writes only. It is **not** a cryptographic MAC and does not defend against an attacker who can modify file bytes and recompute CRCs.

---

## Binary Wire Format (Version 1)

All multi-byte header and footer integers are **little-endian**. Compressed bitstreams (`ts_bytes` and `val_bytes`) are packed **MSB-first** (bit 0 is bit 7 of byte 0), zero-padded in the final partial byte, with zero extra trailing bytes.

```text
[ FileHeader (32 B) ] [ BlockFrame 0 ] [ BlockFrame 1 ] ... [ BlockFrame K-1 ]
```

### File Header (32 Bytes)

| Offset | Size | Type | Field | Invariant |
|---:|---:|---|---|---|
| `0` | `8` | `[u8; 8]` | `magic` | ASCII `CHIMPTS1` |
| `8` | `2` | `u16 LE` | `format_version` | Must equal `1` |
| `10` | `1` | `u8` | `ts_kind` | `0` = `I64`, `1` = `U64` |
| `11` | `1` | `u8` | `flags` | Must equal `0` |
| `12` | `4` | `u32 LE` | `block_capacity` | `1 <= block_capacity <= 65_536` |
| `16` | `4` | `u32 LE` | `max_block_payload_bytes` | `16 <= max_block_payload_bytes <= 2_097_152` |
| `20` | `8` | `u64 LE` | `reserved` | Must equal `0` |
| `28` | `4` | `u32 LE` | `header_crc32c` | `crc32c(header[0..28])` |

### Block Frame

```text
[ BlockHeader (72 B) ] [ ts_bytes (ts_byte_len B) ] [ val_bytes (val_byte_len B) ] [ BlockFooter (8 B) ]
```

- **BlockHeader (72 B):** `block_magic = "BLK1"`, `block_seq` (`0, 1, 2, ...`), `count` (`1..=block_capacity`), `block_flags` (bit 0 `HAS_NAN`, bit 1 `HAS_INF`, bit 2 `HAS_NEG_ZERO`, bit 3 `HAS_SUBNORMAL`, bit 4 `ALL_NAN`; bits 5–15 must be `0`), `reserved = 0`, `min_ts_bits`, `max_ts_bits`, `min_val_bits`, `max_val_bits` (`f64::total_cmp` over non-NaN values), `sum_bits` (left-to-right fold canonicalized to `0x7FF8000000000000` if NaN), `ts_byte_len`, `val_byte_len`, `header_crc32c = crc32c(header[0..64])`, `payload_crc32c = crc32c(ts_bytes || val_bytes)`.
  - **`ALL_NAN` convention:** when every sample in a block is NaN, both `HAS_NAN` (`0x0001`) and `ALL_NAN` (`0x0010`) are set (`block_flags == 0x0011`), and `min_val_bits == max_val_bits == sum_bits == 0x7FF8000000000000`.
- **BlockFooter (8 B):** `commit_magic = "END1"`, `block_crc32c = crc32c(header[0..72] || ts_bytes || val_bytes)`.

### Per-Block Timestamp Delta Bound & Batching Semantics

Within any single block, consecutive timestamps must satisfy strict monotonicity (`t_i > t_{i-1}`) and `1 <= (t_i - t_{i-1}) <= i64::MAX` (`9_223_372_036_854_775_807`). Across block boundaries, only strict monotonicity (`block[k].min_ts > block[k-1].max_ts`) is required.

Because `StoreWriter::append_bits` partitions input into `block_capacity`-sized chunks, a gap exceeding `i64::MAX` (such as `[i64::MIN, i64::MAX]`) is rejected with `Error::DeltaOutOfRange` when both samples fall inside the same block chunk, but is accepted when placed in separate blocks (e.g., `block_capacity = 1` or separate append calls).

---

## Single-Writer Contract & Crash Recovery

- **Single-writer contract:** concurrent writers targeting the same store file are out of scope. `StoreWriter::create` opens with `create_new` (`O_EXCL`), syncs the 32-byte header, and fsyncs the parent directory. `StoreWriter::open_append` validates the existing file fail-closed and opens writes in POSIX append mode (`O_APPEND`) so an accidental second writer cannot overwrite an acknowledged block in place and instead fails closed with `Error::BlockSeqMismatch` on reopen.
- **All-or-nothing validation & writer poisoning:** `append_bits` validates and encodes every chunk in memory before issuing a single `write_all` + `sync_all`. After any I/O failure, the writer attempts best-effort truncation back to `committed_offset` and poisons itself (`Error::WriterPoisoned`) against subsequent writes.
- **Fail-closed tail error taxonomy:**
  - `file_len < 32` -> `Error::TruncatedHeader`
  - Fewer than 72 bytes remain after the last valid block, or a CRC-valid block header's frame overruns EOF -> `Error::TornTail { valid_blocks, committed_offset, file_len }`
  - Corrupt block magic / CRC / sequence / footer magic -> specific error variant carrying `(valid_blocks, committed_offset)` context via `Error::open_context()`.
- **Operator crash recovery:** `open()` never modifies or truncates a file. After an abrupt crash mid-append, inspect the reported `committed_offset` in the `TornTail` error and explicitly truncate the trailing incomplete frame before verifying:

```bash
truncate -s <committed_offset> store.chimpts
chimp-ts-micro verify --file store.chimpts
```

---

## Resource Bounds

| Constant | Value | Enforcement & Memory Bound |
|---|---:|---|
| `DEFAULT_BLOCK_SAMPLES` | `256` | Default `block_capacity` |
| `MAX_BLOCK_SAMPLES` | `65_536` | Caps per-block decode `Vec<SampleBits>` (~1.5 MiB at 24 B/`SampleBits`) |
| `MAX_BLOCK_PAYLOAD_BYTES` | `2_097_152` (2 MiB) | Hard upper bound on `ts_byte_len + val_byte_len` (exceeds analytical worst-case `1_130_496` B at `65_536` samples) |
| `MAX_BLOCKS_PER_FILE` | `1_048_576` | Caps in-memory block directory on `open()` |
| `MAX_FILE_BYTES` | `268_435_456` (256 MiB) | Enforced on `open()` and before `append_bits` growth |
| `MAX_QUERY_RESULT_SAMPLES` | `1_048_576` | Caps returned `Vec<SampleBits>` (~24 MiB) |
| `MAX_CLI_INPUT_BYTES` | `16_777_216` (16 MiB) | Bounded read via `Read::take(MAX_CLI_INPUT_BYTES + 1)` in CLI `append` |
| `MAX_CLI_LINES` | `1_048_576` | Caps non-empty input lines in CLI `append` |

Per-block payload lengths are checked against `8 <= ts_byte_len <= worst_ts_bytes(count)` and `8 <= val_byte_len <= worst_val_bytes(count)` before allocating any payload buffer.

---

## Library API

Crate name: `chimp_ts_micro`.

- **Store API:** `StoreWriter::create`, `StoreWriter::open_append`, `StoreWriter::append_bits`, `StoreWriter::append_f64`, `StoreReader::open<R: Read + Seek>`, `StoreReader::blocks`, `StoreReader::block_entries`, `StoreReader::query_bits`, `StoreReader::query_f64`, `StoreReader::verify_all`.
- **Codec & Header API:** `encode_dod`, `decode_dod`, `encode_chimp128`, `decode_chimp128`, `parse_file_header`, `parse_block_header`, `worst_ts_bytes`, `worst_val_bytes`, `crc32c`.

---

## CLI Usage & Deterministic Exit Codes

Binary name: `chimp-ts-micro`. All JSON outputs use fixed key ordering, `0x%016x` hex strings for exact IEEE-754 bit patterns, and string display values (`"-0.0"`, `"+Inf"`, `"-Inf"`, `"NaN"`) so `NaN` and `±Inf` are never emitted as bare JSON numbers. File paths are parsed via `std::env::args_os()`.

```bash
# Create a new store file (fails if path already exists)
chimp-ts-micro init --file store.chimpts --ts-kind i64 --block-capacity 256

# Append lines of "<ts> <f64_or_0x16hex>" from file or stdin (-)
chimp-ts-micro append --file store.chimpts --input samples.txt

# Inspect file header and block zone maps without decoding payloads
chimp-ts-micro inspect --file store.chimpts

# Execute inclusive [start, end] zone-map-pruned query (json or tsv)
chimp-ts-micro query --file store.chimpts --start 2000 --end 2040 --format json

# Full CRC-32C + canonical decode + zone-map verification across all blocks
chimp-ts-micro verify --file store.chimpts
```

### Exhaustive Exit Code Table

| Exit Code | Meaning | `Error` Variants |
|---:|---|---|
| `0` | Success | — |
| `1` | Data integrity, on-disk format corruption, torn tail, checksum mismatch, or non-canonical bitstream | `TruncatedHeader`, `InvalidFileHeader`, `FileHeaderChecksumMismatch`, `TornTail`, `InvalidBlockMagic`, `HeaderChecksumMismatch`, `BlockSeqMismatch`, `InvalidBlockHeader`, `NonMonotonicBlockTimestamp`, `PayloadLengthOutOfBounds`, `InvalidFooterMagic`, `PayloadChecksumMismatch`, `BlockChecksumMismatch`, `ZoneMapMismatch`, `UnexpectedEof`, `NonCanonicalEncoding`, `NonZeroPaddingBits`, `InvalidRingIndex`, `TimestampOverflow` |
| `2` | CLI usage error, I/O error, invalid caller input, or resource cap exceeded | `InvalidArgument`, `EmptyInput`, `TimestampKindMismatch`, `NonMonotonicTimestamp`, `DeltaOutOfRange`, `InvalidQueryRange`, `ResourceLimitExceeded`, `WriterPoisoned`, `Io` |

---

## Testing & Verification

```bash
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo clippy --offline --locked --all-targets --features mutants -- -D warnings
cargo test --offline --locked
cargo test --offline --locked --features mutants
cargo test --offline --locked --release
cargo build --offline --locked --release
```

## License

Licensed under the [MIT License](LICENSE).
