#![forbid(unsafe_code)]

//! Single-file embedded columnar time-series store (`chimp-ts-micro`).
//!
//! Uses exact 64-bit Gorilla `Delta-of-Delta` timestamp coding, bit-exact `Chimp128`
//! XOR IEEE-754 float64 compression, fixed 72-byte zone-map block headers with
//! three-level CRC-32C integrity, exact `[t0, t1]` zero-decode predicate pruning,
//! and fail-closed torn-tail refusal on reopen.

pub mod benchmark;
mod bits;
mod chimp128;
mod crc32c;
mod dod;
mod error;
mod format;
mod gorilla;
mod patas;
pub mod reference;
mod store;
mod stream;

pub use crate::benchmark::{
    generate_dataset, run_comparative_benchmark, BenchConfig, BenchDatasetKind, BenchmarkReport,
    CodecMetric, DatasetBenchResult, FastPathComparison, MAX_BENCH_ITERATIONS, MAX_BENCH_SAMPLES,
};
pub use crate::chimp128::{decode_chimp128, encode_chimp128};
pub use crate::crc32c::crc32c;
pub use crate::dod::{decode_dod, encode_dod};
pub use crate::error::Error;
pub use crate::format::{
    parse_block_header, parse_file_header, worst_gorilla_bytes, worst_patas_bytes, worst_ts_bytes,
    worst_val_bytes, worst_val_bytes_for_codec, BlockDirectoryEntry, BlockHeader, FileHeader,
    RangeAggregate, SampleBits, Timestamp, TsKind, BLOCK_FLAGS_RESERVED_MASK, BLOCK_FLAG_ALL_NAN,
    BLOCK_FLAG_HAS_INF, BLOCK_FLAG_HAS_NAN, BLOCK_FLAG_HAS_NEG_ZERO, BLOCK_FLAG_HAS_SUBNORMAL,
    BLOCK_FOOTER_BYTES, BLOCK_HEADER_BYTES, BLOCK_MAGIC, CANONICAL_QNAN_BITS, COMMIT_MAGIC,
    DEFAULT_BLOCK_SAMPLES, FILE_HEADER_BYTES, FILE_MAGIC, FORMAT_VERSION, MAX_BLOCKS_PER_FILE,
    MAX_BLOCK_PAYLOAD_BYTES, MAX_BLOCK_SAMPLES, MAX_CLI_INPUT_BYTES, MAX_CLI_LINES, MAX_FILE_BYTES,
    MAX_QUERY_RESULT_SAMPLES, MAX_STREAM_BLOCKS, MAX_STREAM_BYTES, MAX_STREAM_INDEX_BYTES,
    MAX_TS_DELTA, MIN_BLOCK_PAYLOAD_BYTES, STREAM_BLOCK_MAGIC, STREAM_COMMIT_MAGIC,
    STREAM_FOOTER_BYTES, STREAM_FOOTER_MAGIC, STREAM_HEADER_BYTES, STREAM_INDEX_ENTRY_BYTES,
    STREAM_INDEX_HEADER_BYTES, STREAM_INDEX_MAGIC, STREAM_INDEX_OVERHEAD_BYTES, STREAM_MAGIC,
};
pub use crate::gorilla::{decode_gorilla, encode_gorilla};
pub use crate::patas::{decode_patas, encode_patas};
pub use crate::store::{
    QueryStats, StoreQueryIter, StoreReader, StoreWriter, SyncWrite, VerifyReport,
};
pub use crate::stream::{
    parse_stream_footer, parse_stream_header, StreamCodecId, StreamDecoder, StreamEncoder,
    StreamFooter, StreamHeader, StreamIndexEntry, StreamQueryIter, StreamReader, StreamStats,
    StreamVerifyReport, MIN_STREAM_BYTES,
};

#[cfg(feature = "mutants")]
pub mod mutants {
    use std::cell::Cell;

    /// Controlled defect mutants (`D1`–`D10`) used strictly to verify test-suite sensitivity
    /// under `--features mutants`. Completely excluded from default builds.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Mutant {
        /// Normalize `-0.0` to `+0.0` instead of preserving exact `u64` bit patterns.
        D1FloatEqNormalizeNegZero,
        /// Off-by-one zone-map pruning (`max_ts <= start || min_ts >= end`).
        D2ZoneMapOffByOne,
        /// Fake pruning: read and decode all blocks before filtering.
        D3FakePruning,
        /// Silently ignore trailing partial bytes on `open()` instead of failing closed.
        D4IgnoreTrailingBytes,
        /// Ring-buffer window off-by-one (`i - cand < 128`).
        D5aRingWindowLt128,
        /// Ring-buffer window off-by-one (`i - cand <= 129`).
        D5bRingWindowLe129,
        /// Unchecked wrapping timestamp delta and addition.
        D6WrappingTsDelta,
        /// Wrong-signedness / raw-bit zone-map timestamp comparison.
        D7WrongSignednessZoneMap,
        /// Skip CHIMPSF2 SFI1 index CRC and block-entry cross-verification.
        D8StreamIndexSkipVerify,
        /// Normalize `-0.0` to `+0.0` inside Gorilla float64 encoding.
        D9GorillaNormalizeNegZero,
        /// Off-by-one Patas 128-slot ring-buffer window (`i - cand < 128`).
        D10PatasRingWindowOffByOne,
    }

    thread_local! {
        static ACTIVE_MUTANT: Cell<Option<Mutant>> = const { Cell::new(None) };
    }

    struct ResetGuard(Option<Mutant>);

    impl Drop for ResetGuard {
        fn drop(&mut self) {
            ACTIVE_MUTANT.with(|c| c.set(self.0));
        }
    }

    /// Executes `f` with `mutant` enabled on the current thread, restoring the prior
    /// state even if `f` unwinds.
    pub fn with_mutant<T>(mutant: Mutant, f: impl FnOnce() -> T) -> T {
        let prev = ACTIVE_MUTANT.with(|c| c.replace(Some(mutant)));
        let _guard = ResetGuard(prev);
        f()
    }

    pub(crate) fn is_active(m: Mutant) -> bool {
        ACTIVE_MUTANT.with(|c| c.get() == Some(m))
    }
}
