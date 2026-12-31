# chimp-ts-micro

Single-file embedded columnar time-series store and streaming compression container in pure Rust (`std` only, `#![forbid(unsafe_code)]`, zero external crates).

## Overview

`chimp-ts-micro` stores and streams strictly monotonic `(timestamp, f64)` time-series samples with bit-exact IEEE-754 preservation across two self-contained binary container formats:

- **Exact 64-bit Gorilla `Delta-of-Delta` timestamp coding** (`i64` or `u64`, canonical ULEB128 initial delta `d1`, 6-tier `T0`–`T5` canonical two's-complement prefixes).
- **Three canonical, bijective pure-`u64` IEEE-754 float64 codecs:**
  - **`Chimp128`**: 128-slot ring buffer + 14-bit suffix index table mirrored in the decoder.
  - **`Gorilla`**: bespoke canonical XOR variant using 5-bit capped leading zeros (`0..=31`) and 6-bit `meaningful_len - 1` (`0..=63`) with strict window-reuse canonicality.
  - **`Patas`**: bespoke canonical metadata-first byte-aligned packed-XOR variant using a 128-slot ring buffer + mirrored 14-bit suffix table.
  - All three codecs operate strictly on `u64` IEEE-754 bit patterns—preserving `+0.0`, `-0.0`, subnormals, `±Inf`, quiet NaN payloads, and signaling NaN payloads bit-for-bit. The Gorilla and Patas codecs are self-contained canonical wire variants defined by this crate's specification and are not wire-compatible with external Gorilla or Patas libraries.
- **Two portable binary container formats:**
  - **`CHIMPTS1` (v1 append-only store)**: 32-byte file header + fixed 72-byte zone-map `BLK1`/`END1` block frames with fail-closed torn-tail refusal on reopen.
  - **`CHIMPSF2` (v2 streaming & seekable container)**: 32-byte `CHIMPSF2` header + `SFB1`/`END2` block frames + `SFI1` trailing 72-byte-per-block seekable index + fixed 32-byte `SFE1` footer with header-to-footer CRC-32C binding. Supports O(1) three-read random-access open (`StreamReader`), forward-only non-seeking pipe decompression (`StreamDecoder`), O(log B) timestamp range seek, bounded-memory streaming cursors (`query_iter`), and zero-decode zone-map range aggregation (`RangeAggregate`).
- **Safe branchless fast path (zero `unsafe`, zero SIMD intrinsics):**
  - `u128` shift-register word-buffered `BitWriter` and `BitReader`
  - Compile-time Slicing-by-8 Castagnoli (`0x82F63B78`) CRC-32C lookup tables
  - Branchless 65-entry `QLZ_LUT` and O(1)-reset generation-stamped `SuffixIndexWorkspace` (reset-at-start isolation)
  - Independent byte-at-a-time scalar reference module (`chimp_ts_micro::reference`) for byte-for-byte differential verification and speedup measurement.

### Scope & Explicit Non-Goals

- Pure Rust 2021 standard library only (`[dependencies]` and `[dev-dependencies]` empty, `publish = false`, MSRV 1.85, `#![forbid(unsafe_code)]`).
- Completely offline: zero network I/O, zero subprocesses in shipped library/CLI code, zero runtime environment dependencies.
- **Explicit non-goals:** no Apache Arrow or Parquet export, no multi-writer locking or WAL sidecars, no silent torn-tail repair on `open()`, no multi-column schemas or background compaction, no `mmap`, and no `unsafe` or SIMD intrinsics.
- **Measurement policy:** all benchmark tables and SVG plates below come from measured `--release` runs of the shipped `chimp-ts-micro benchmark` subcommand with pinned provenance and exact reproduction commands.
- **Integrity vs. authenticity:** CRC-32C detects accidental corruption and partial/torn writes only. It is **not** a cryptographic MAC and does not defend against an attacker who can modify file bytes and recompute CRCs.

---

## Measured Benchmarks & Plates (`--release`)

Provenance: `AMD Ryzen 7 9700X 8-Core Processor` (`16` logical CPUs), `Linux x86_64`, `rustc 1.100.1 (20ddd0171 2026-11-25)`, `samples=32768`, `block_capacity=256`, `iterations=5`.

Reproduce:

```bash
cargo build --offline --locked --release
target/release/chimp-ts-micro benchmark --datasets all --samples 32768 --block-capacity 256 --iterations 5 --format table
python3 -I -B scripts/gen_plates.py --generate --bin target/release/chimp-ts-micro --samples 32768 --block-capacity 256 --iterations 5
```

![Float64 Compression Ratio Comparison](assets/compression_ratio_plate.svg)

![Measured Release Throughput and Safe Fast-Path Speedup](assets/throughput_plate.svg)

### Comparative Compression & Throughput (5 Synthetic Workloads)

| Dataset | Codec | DoD ts (b/s) | Value (b/s) | Container Total (b/s) | Encode (Ms/s) | Decode (Ms/s) |
|---|---|---:|---:|---:|---:|---:|
| `steady_telemetry` | `gorilla` | 1.31 | 1.81 | 7.89 | 681.20 | 793.15 |
| `steady_telemetry` | `chimp128` | 1.31 | 10.40 | 16.49 | 289.88 | 292.89 |
| `steady_telemetry` | `patas` | 1.31 | 16.97 | 23.05 | 510.94 | 388.09 |
| `random_walk_finance` | `gorilla` | 8.53 | 40.75 | 54.05 | 315.84 | 271.56 |
| `random_walk_finance` | `chimp128` | 8.53 | 14.26 | 27.56 | 236.61 | 216.71 |
| `random_walk_finance` | `patas` | 8.53 | 21.53 | 34.83 | 379.77 | 289.43 |
| `step_quantized_sensor` | `gorilla` | 1.31 | 2.98 | 9.07 | 772.25 | 713.29 |
| `step_quantized_sensor` | `chimp128` | 1.31 | 11.23 | 17.32 | 299.87 | 267.04 |
| `step_quantized_sensor` | `patas` | 1.31 | 17.52 | 23.60 | 562.39 | 345.78 |
| `bursty_iot_jitter` | `gorilla` | 10.90 | 16.34 | 32.01 | 368.70 | 333.35 |
| `bursty_iot_jitter` | `chimp128` | 10.90 | 23.87 | 39.55 | 131.48 | 178.73 |
| `bursty_iot_jitter` | `patas` | 10.90 | 24.88 | 40.55 | 281.01 | 149.36 |
| `adversarial_specials` | `gorilla` | 36.21 | 66.11 | 107.10 | 342.34 | 291.65 |
| `adversarial_specials` | `chimp128` | 36.21 | 53.27 | 94.25 | 184.02 | 203.99 |
| `adversarial_specials` | `patas` | 36.21 | 62.83 | 103.82 | 269.80 | 235.52 |

### Safe Fast Path vs. Byte-Loop Scalar Reference (`steady_telemetry`, 32,768 samples)

| Primitive | Scalar Enc/Hash (ns) | Fast Enc/Hash (ns) | Enc Speedup | Scalar Dec (ns) | Fast Dec (ns) | Dec Speedup |
|---|---:|---:|---:|---:|---:|---:|
| `dod` | 33,096 | 27,504 | 1.20x | 53,709 | 61,119 | 0.88x |
| `gorilla` | 50,110 | 49,225 | 1.02x | 77,540 | 47,031 | 1.65x |
| `chimp128` | 188,164 | 98,967 | 1.90x | 255,215 | 113,350 | 2.25x |
| `patas` | 101,612 | 65,375 | 1.55x | 120,111 | 86,537 | 1.39x |
| `crc32c` | 389,040 | 85,363 | 4.56x | 389,040 | 85,363 | 4.56x |

---

## Binary Wire Formats

All multi-byte header, index, and footer integers are **little-endian**. Bit-packed streams (`DoD`, `Chimp128`, `Gorilla`) are packed **MSB-first** (bit 0 is bit 7 of byte 0), zero-padded in the final partial byte, with zero extra trailing bytes. `Patas` blocks are 100% byte-aligned (`[v0 (8 B BE)] [metadata (2*(n-1) B LE)] [packed_data]`).

### Format 1: `CHIMPTS1` Append-Only Store (Version 1)

```text
[ FileHeader (32 B, "CHIMPTS1") ] [ BlockFrame 0 ] [ BlockFrame 1 ] ... [ BlockFrame K-1 ]
```

- **FileHeader (32 B):** `magic = "CHIMPTS1"` (`0..8`), `format_version = 1` (`8..10`), `ts_kind` (`10`: `0=I64`, `1=U64`), `flags = 0` (`11`), `block_capacity` (`12..16`: `1..=65_536`), `max_block_payload_bytes` (`16..20`: `16..=2_097_152`), `reserved = 0` (`20..28`), `header_crc32c` (`28..32`).
- **BlockFrame:** `[ BlockHeader (72 B, "BLK1") ] [ ts_bytes ] [ val_bytes ] [ BlockFooter (8 B, "END1" + block_crc32c) ]`.
  - `BlockHeader` stores `block_seq`, `count`, `block_flags` (`HAS_NAN`, `HAS_INF`, `HAS_NEG_ZERO`, `HAS_SUBNORMAL`, `ALL_NAN`), `reserved = 0`, `min_ts`, `max_ts`, `min_val_bits`, `max_val_bits` (`f64::total_cmp` over non-NaN values), `sum_bits` (canonicalized to `0x7FF8000000000000` if NaN), `ts_byte_len`, `val_byte_len`, `header_crc32c = crc32c(hdr[0..64])`, `payload_crc32c = crc32c(ts_bytes || val_bytes)`.
  - `ALL_NAN` convention: both `HAS_NAN` and `ALL_NAN` set (`0x0011`), `min_val_bits == max_val_bits == sum_bits == 0x7FF8000000000000`.

### Format 2: `CHIMPSF2` Streaming & Seekable Container (Version 2)

```text
[ StreamHeader (32 B, "CHIMPSF2") ]
[ StreamBlock 0: SFB1 header (72 B) | ts_bytes | val_bytes | END2 footer (8 B) ]
...
[ StreamBlock K-1 ]
[ StreamIndex  (20 + 72*K B, "SFI1" header 16 B + K*72 B entries + 4 B index_crc32c) ]
[ StreamFooter (32 B, "SFE1", fixed offset EOF - 32) ]
```

#### `StreamHeader` (32 Bytes)

| Offset | Size | Type | Field | Invariant |
|---:|---:|---|---|---|
| `0` | `8` | `[u8; 8]` | `magic` | ASCII `CHIMPSF2` |
| `8` | `2` | `u16 LE` | `format_version` | Must equal `1` |
| `10` | `1` | `u8` | `ts_kind` | `0` = `I64`, `1` = `U64` |
| `11` | `1` | `u8` | `codec_id` | `0` = `Chimp128`, `1` = `Gorilla`, `2` = `Patas` |
| `12` | `4` | `u32 LE` | `block_capacity` | `1 <= block_capacity <= 65_536` |
| `16` | `4` | `u32 LE` | `max_block_payload_bytes` | `16 <= max_block_payload_bytes <= 2_097_152` |
| `20` | `4` | `u32 LE` | `flags` | Must equal `0` |
| `24` | `4` | `u32 LE` | `reserved` | Must equal `0` |
| `28` | `4` | `u32 LE` | `header_crc32c` | `crc32c(header[0..28])` |

#### `StreamIndex` (`SFI1`) & `StreamFooter` (`SFE1`)

- **`SFI1` header (16 B):** `magic = "SFI1"`, `block_count: u32 LE` (`<= 466_033`), `entry_size: u32 LE = 72`, `reserved: u32 LE = 0`.
- **`SFI1` entries (`72 B` × `K`, naturally aligned):** `block_seq`, `count`, `block_flags`, `reserved = 0`, `ts_byte_len`, `val_byte_len`, `block_crc32c`, `file_offset: u64`, `min_ts`, `max_ts`, `min_val_bits`, `max_val_bits`, `sum_bits`. Followed by 4-byte `index_crc32c`.
- **`SFE1` footer (32 B at `EOF - 32`):** `magic = "SFE1"`, `block_count`, `index_offset: u64`, `index_byte_len: u32`, `index_crc32c`, `stream_header_crc32c` (binds header to footer against spliced streams), `footer_crc32c = crc32c(footer[0..28])`.
- **Empty sealed stream:** 84 bytes (`32 B` header + `20 B` index + `32 B` footer).
- **Mandatory sealing (`StreamEncoder`):** `StreamEncoder` is marked `#[must_use]`. Calling `StreamEncoder::finish()` is mandatory to flush pending samples and seal `SFI1` + `SFE1`. Every `push`/`push_batch` reserves the analytical worst-case tail block frame and `SFI1` index entry against the configured byte budget (`MAX_STREAM_BYTES` by default, or `StreamEncoder::with_max_stream_bytes`), guaranteeing that `finish()` never fails a byte cap already accepted by `push`/`push_batch`. Dropping a `StreamEncoder` without calling `finish()` discards pending samples and writes neither `SFI1` nor `SFE1`, leaving an unsealed stream that fails closed with exit code `1` on both `StreamReader::open` and `StreamDecoder`.
- **Memory complexity:** `O(block_capacity + 72 * B)` for `StreamEncoder` and `StreamDecoder`, and `O(72 * B + block_capacity)` for `StreamReader`, where at `MAX_STREAM_BLOCKS = 466,033` the `72 * B` entry table is `33,554,376` bytes and total `SFI1` size including its 20-byte header/trailer is `33,554,396` bytes (`<= MAX_STREAM_INDEX_BYTES = 33,554,432` B / 32 MiB).

### Per-Block Timestamp Delta Bound & Batching Semantics

Within any single block, consecutive timestamps must satisfy strict monotonicity (`t_i > t_{i-1}`) and `1 <= (t_i - t_{i-1}) <= i64::MAX`. Across block boundaries, only strict monotonicity (`block[k].min_ts > block[k-1].max_ts`) is required. In `StreamEncoder`, gaps exceeding `i64::MAX` inside an active block return `Error::DeltaOutOfRange`, while cross-block gaps succeed via `block_capacity = 1` or an explicit `StreamEncoder::flush_block()`.

### Zero-Decode `RangeAggregate` Semantics & Trust Model

`StoreReader::aggregate(start, end)` and `StreamReader::aggregate(start, end)` return a `RangeAggregate` (`count: u64`, `block_flags: u16`, `min_val_bits/max_val_bits/sum_bits: Option<u64>`, block/byte counters):

- Empty range (`count == 0`): `block_flags = 0`, `min_val_bits = max_val_bits = sum_bits = None`.
- Interior blocks completely enclosed by `[start, end]` are folded directly from metadata with **0 payload bytes read**; at most two boundary blocks overlapping `start` or `end` are decoded.
- Flag folding: `HAS_NAN | HAS_INF | HAS_NEG_ZERO | HAS_SUBNORMAL` fold via bitwise **OR**; `BLOCK_FLAG_ALL_NAN` folds via bitwise **AND** across all non-empty contributing segments (so mixed `ALL_NAN` + finite ranges keep `HAS_NAN` and clear `ALL_NAN`).
- Sum folding initializes from the **first** non-empty contributing segment (never `+0.0`), preserving `-0.0` (`0x8000000000000000`) on all-`-0.0` ranges and canonicalizing any NaN sum to `0x7FF8000000000000`.
- **Trust model:** interior-block aggregates rely on CRC-32C-protected metadata (`BLK1` headers / `SFI1` index) without reading payloads or running decode-time index-vs-block cross-checks. Full block+index cross-checking is enforced on every decode path (`query_bits`, `query_iter`, `verify_all`, `StreamDecoder`).

---

## Single-Writer Contract & Crash Recovery (`CHIMPTS1`)

- Concurrent writers targeting the same store file are out of scope. `StoreWriter::create` opens with `create_new` (`O_EXCL`), syncs the 32-byte header, and fsyncs the parent directory. `StoreWriter::open_append` validates the existing file fail-closed and opens writes in POSIX append mode (`O_APPEND`).
- `append_bits` validates and encodes every chunk in memory before issuing a single `write_all` + `sync_all`. After any I/O failure, the writer attempts best-effort truncation back to `committed_offset` and poisons itself (`Error::WriterPoisoned`).
- `open()` never modifies or truncates a file. After an abrupt crash mid-append, truncate explicitly to the reported `committed_offset` and verify:

```bash
truncate -s <committed_offset> store.chimpts
chimp-ts-micro verify --file store.chimpts
```

---

## Resource Bounds & CLI Anti-DoS Caps

| Constant / Flag | Default / Value | Hard Range / Enforcement |
|---|---:|---|
| `DEFAULT_BLOCK_SAMPLES` | `256` | `1 ..= 65_536` (`MAX_BLOCK_SAMPLES`) |
| `MAX_BLOCK_PAYLOAD_BYTES` | `2_097_152` (2 MiB) | Exceeds analytical worst-case for DoD + Chimp128/Gorilla/Patas at `65_536` samples |
| `MAX_FILE_BYTES` / `MAX_STREAM_BYTES` | `268_435_456` (256 MiB) | Enforced on open, streaming decode, and write |
| `MAX_STREAM_INDEX_BYTES` | `33_554_432` (32 MiB) | Caps `SFI1` index allocation (`MAX_STREAM_BLOCKS = 466_033`, `33,554,396` B at cap) |
| `--max-input-bytes` | `16_777_216` (`MAX_CLI_INPUT_BYTES`) | `1 ..= 268_435_456` (exit `2` if exceeded or outside range) |
| `--max-lines` | `1_048_576` (`MAX_CLI_LINES`) | `1 ..= 16_777_216` (exit `2` if exceeded or outside range) |
| `MAX_CLI_LINE_BYTES` | `4_096` (fixed) | Hard per-line cap in `compress` (exit `2`) |
| `--max-stream-bytes` | `268_435_456` (`MAX_STREAM_BYTES`) | `84 ..= 268_435_456` (exit `2` if `< 84`, `> MAX_STREAM_BYTES`, or exceeded) |
| `--max-output-samples` | `1_048_576` (`MAX_QUERY_RESULT_SAMPLES`) | `1 ..= 16_777_216` (exit `2` if exceeded or outside range) |

Analytical worst-case payload bounds are enforced before allocating any payload buffer: `worst_ts_bytes(n)`, `worst_val_bytes(n)` (Chimp128), `worst_gorilla_bytes(n)`, and `worst_patas_bytes(n)`.

---

## CLI Usage, Pipes, FIFOs & Deterministic Exit Codes

Binary name: `chimp-ts-micro`. All JSON outputs use fixed key ordering, `0x%016x` hex strings for exact IEEE-754 bit patterns, and quoted display strings (`"-0.0"`, `"+Inf"`, `"-Inf"`, `"NaN"`) so `NaN` and `±Inf` are never emitted as bare JSON numbers. Paths are parsed via `std::env::args_os()`.

```bash
# Append-only v1 store workflow
chimp-ts-micro init --file store.chimpts --ts-kind i64 --block-capacity 256
chimp-ts-micro append --file store.chimpts --input samples.txt
chimp-ts-micro inspect --file store.chimpts
chimp-ts-micro query --file store.chimpts --start 2000 --end 2040 --format json
chimp-ts-micro verify --file store.chimpts

# Streaming v2 CHIMPSF2 workflow (file or stdin/stdout pipes)
chimp-ts-micro compress --input samples.txt --output out.chimpsf --ts-kind i64 --codec chimp128 --block-capacity 256
chimp-ts-micro inspect --file out.chimpsf
chimp-ts-micro verify --file out.chimpsf
chimp-ts-micro query --file out.chimpsf --start 2000 --end 2040 --format json
chimp-ts-micro decompress --input out.chimpsf --output - --format tsv --start 2000 --end 2040

# Pipe stdin -> compress -> decompress -> stdout
cat samples.txt \
  | chimp-ts-micro compress --input - --output - --ts-kind i64 --codec patas \
  | chimp-ts-micro decompress --input - --output - --format jsonl

# Deterministic offline comparative benchmark
chimp-ts-micro benchmark --datasets all --samples 32768 --block-capacity 256 --iterations 5 --format table
```

### Pipe, FIFO, Atomic Publish & Stdout Streaming Contracts

- **Broken pipes (`EPIPE`):** Text/read commands (`query`, `decompress`, `inspect`, `verify`, `benchmark`, `init`, `append`) exit cleanly with code **`0`** on `BrokenPipe` (zero panic). Binary `compress --output -` exits with code **`2`** and a concise stderr diagnostic on `BrokenPipe` so a truncated binary stream is never reported as success.
- **FIFOs & non-regular files:** `inspect`, `verify`, and `query` pre-check metadata (avoiding hangs on unwrited FIFOs) and re-check `file_type().is_file()` on the opened input descriptor, rejecting non-regular files with exit `2` while preserving exit-1 `TruncatedHeader` for regular files shorter than 8 bytes. `compress --input <path>` reads sequentially without seeking (supports FIFOs, rejects directories). `decompress --input <path>` routes regular files to seekable `StreamReader::open` and readable non-regular inputs (e.g. FIFOs) to forward-only `StreamDecoder`. `--output <path>` checks `symlink_metadata` and refuses existing non-regular targets with exit `2`.
- **Atomic no-clobber publish (`--output <path>`):** Output is written to a sibling temp file created with `create_new(true)` under an RAII cleanup guard, fsynced, and published via `std::fs::hard_link` + `remove_file` by default (failing atomically with exit `2` if the destination exists, or with an explicit exit-2 message suggesting `--overwrite` on filesystems that do not support hard links) or `std::fs::rename` when `--overwrite` is passed, followed by fsyncing the parent directory.
- **Stdout streaming contract:** `compress --output -` emits pure binary `CHIMPSF2` bytes. `decompress --output -` with `--format tsv|jsonl` emits each block only after verifying that block's 3-level CRCs, canonical decode, and zone map, before `SFI1`/`SFE1` arrives—pipe consumers must check the exit code (`0` = complete stream, index, footer, and exact EOF verified; `1` = truncated/corrupt). `decompress --format json` to stdout buffers validated samples in memory (bounded by `--max-output-samples`) so zero output is emitted unless the entire stream validates cleanly; `--output <file>` similarly publishes zero file on error.

### Exhaustive Exit Code Table

| Exit Code | Meaning | `Error` Variants |
|---:|---|---|
| `0` | Success (or benign `BrokenPipe` on text/read subcommands) | — |
| `1` | Data integrity, on-disk format corruption, torn tail, truncated stream, checksum mismatch, unsupported codec, or non-canonical bitstream | `TruncatedHeader`, `InvalidFileHeader`, `FileHeaderChecksumMismatch`, `TornTail`, `InvalidBlockMagic`, `HeaderChecksumMismatch`, `BlockSeqMismatch`, `InvalidBlockHeader`, `NonMonotonicBlockTimestamp`, `PayloadLengthOutOfBounds`, `InvalidFooterMagic`, `PayloadChecksumMismatch`, `BlockChecksumMismatch`, `ZoneMapMismatch`, `UnexpectedEof`, `NonCanonicalEncoding`, `NonZeroPaddingBits`, `InvalidRingIndex`, `TimestampOverflow`, `TruncatedStream`, `InvalidStreamHeader`, `StreamHeaderChecksumMismatch`, `InvalidStreamFooter`, `StreamFooterChecksumMismatch`, `InvalidStreamIndex`, `StreamIndexChecksumMismatch`, `UnsupportedCodec` |
| `2` | CLI usage error, I/O error (including `BrokenPipe` on `compress --output -`), invalid caller input, or resource cap exceeded | `InvalidArgument`, `EmptyInput`, `TimestampKindMismatch`, `NonMonotonicTimestamp`, `DeltaOutOfRange`, `InvalidQueryRange`, `ResourceLimitExceeded`, `WriterPoisoned`, `Io` |

---

## Offline Verification & Testing

`scripts/verify.sh` runs completely offline (`RUSTUP_AUTO_INSTALL=0`, `CARGO_NET_OFFLINE=true`) from a git clone or worktree (it uses `git archive` to export pristine trees; in a source tarball without `.git`, run the direct Cargo commands below). It preflights Python >= 3.11 and installed toolchains/components (`default` + MSRV `1.85.0`), verifies zero external dependencies in `Cargo.toml`/`Cargo.lock`, tests clean `git archive` exports under `CHIMP_TS_STRICT_TREE=1`, builds `--release`, and validates byte-exact ratio SVG reproducibility and SVG provenance hygiene:

```bash
./scripts/verify.sh
./scripts/verify.sh --bisect-range <base>..HEAD --expected-count <N>
```

Direct Cargo commands:

```bash
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo clippy --offline --locked --all-targets --features mutants -- -D warnings
cargo test --offline --locked
cargo test --offline --locked --features mutants
cargo test --offline --locked --release
```

## License

Licensed under the [MIT License](LICENSE).
