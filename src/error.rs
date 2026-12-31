use std::fmt;

use crate::format::{Timestamp, TsKind};

/// Exhaustive error type for `chimp-ts-micro`.
///
/// Every variant maps deterministically to a CLI exit code via [`Error::exit_code`]:
/// - `1`: Data integrity, format corruption, torn tail, checksum mismatch, or non-canonical bitstream.
/// - `2`: CLI usage error, I/O error, invalid caller input, or resource cap exceeded.
#[derive(Debug)]
pub enum Error {
    // --- Exit code 1: On-disk integrity / format / verification / bitstream errors ---
    TruncatedHeader {
        file_len: u64,
    },
    InvalidFileHeader {
        field: &'static str,
        detail: &'static str,
    },
    FileHeaderChecksumMismatch {
        expected: u32,
        actual: u32,
    },
    TornTail {
        valid_blocks: u32,
        committed_offset: u64,
        file_len: u64,
    },
    InvalidBlockMagic {
        valid_blocks: u32,
        committed_offset: u64,
        found: [u8; 4],
    },
    HeaderChecksumMismatch {
        block_seq: u32,
        expected: u32,
        actual: u32,
        valid_blocks: u32,
        committed_offset: u64,
    },
    BlockSeqMismatch {
        expected: u32,
        actual: u32,
        valid_blocks: u32,
        committed_offset: u64,
    },
    InvalidBlockHeader {
        field: &'static str,
        detail: &'static str,
        valid_blocks: u32,
        committed_offset: u64,
    },
    NonMonotonicBlockTimestamp {
        block_seq: u32,
        prev_max_ts: Timestamp,
        min_ts: Timestamp,
        valid_blocks: u32,
        committed_offset: u64,
    },
    PayloadLengthOutOfBounds {
        block_seq: u32,
        count: u32,
        ts_byte_len: u32,
        val_byte_len: u32,
        valid_blocks: u32,
        committed_offset: u64,
    },
    InvalidFooterMagic {
        block_seq: u32,
        found: [u8; 4],
        valid_blocks: u32,
        committed_offset: u64,
    },
    PayloadChecksumMismatch {
        block_seq: u32,
        expected: u32,
        actual: u32,
        valid_blocks: u32,
        committed_offset: u64,
    },
    BlockChecksumMismatch {
        block_seq: u32,
        expected: u32,
        actual: u32,
        valid_blocks: u32,
        committed_offset: u64,
    },
    ZoneMapMismatch {
        block_seq: u32,
        field: &'static str,
        valid_blocks: u32,
        committed_offset: u64,
    },
    UnexpectedEof,
    NonCanonicalEncoding {
        detail: &'static str,
    },
    NonZeroPaddingBits,
    InvalidRingIndex {
        sample_index: usize,
        ring_index: u8,
    },
    TimestampOverflow,
    TruncatedStream {
        bytes_consumed: u64,
    },
    InvalidStreamHeader {
        field: &'static str,
        detail: &'static str,
    },
    StreamHeaderChecksumMismatch {
        expected: u32,
        actual: u32,
    },
    InvalidStreamFooter {
        field: &'static str,
        detail: &'static str,
    },
    StreamFooterChecksumMismatch {
        expected: u32,
        actual: u32,
    },
    InvalidStreamIndex {
        field: &'static str,
        detail: &'static str,
    },
    StreamIndexChecksumMismatch {
        expected: u32,
        actual: u32,
    },
    UnsupportedCodec {
        codec_id: u8,
    },

    // --- Exit code 2: Usage, I/O, input validation, and resource limits ---
    InvalidArgument {
        detail: String,
    },
    EmptyInput,
    TimestampKindMismatch {
        expected: TsKind,
        actual: TsKind,
    },
    NonMonotonicTimestamp {
        prev: Timestamp,
        current: Timestamp,
    },
    DeltaOutOfRange {
        prev: Timestamp,
        current: Timestamp,
    },
    InvalidQueryRange {
        start: Timestamp,
        end: Timestamp,
    },
    ResourceLimitExceeded {
        limit: &'static str,
        actual: u64,
        max: u64,
    },
    WriterPoisoned,
    Io(std::io::Error),
}

impl Error {
    /// Deterministic CLI exit code for every error variant.
    ///
    /// - `1`: data integrity / verification / format / torn-tail / bitstream corruption.
    /// - `2`: CLI usage, I/O error, invalid caller input, or resource cap exceeded.
    pub fn exit_code(&self) -> u8 {
        match self {
            Error::TruncatedHeader { .. }
            | Error::InvalidFileHeader { .. }
            | Error::FileHeaderChecksumMismatch { .. }
            | Error::TornTail { .. }
            | Error::InvalidBlockMagic { .. }
            | Error::HeaderChecksumMismatch { .. }
            | Error::BlockSeqMismatch { .. }
            | Error::InvalidBlockHeader { .. }
            | Error::NonMonotonicBlockTimestamp { .. }
            | Error::PayloadLengthOutOfBounds { .. }
            | Error::InvalidFooterMagic { .. }
            | Error::PayloadChecksumMismatch { .. }
            | Error::BlockChecksumMismatch { .. }
            | Error::ZoneMapMismatch { .. }
            | Error::UnexpectedEof
            | Error::NonCanonicalEncoding { .. }
            | Error::NonZeroPaddingBits
            | Error::InvalidRingIndex { .. }
            | Error::TimestampOverflow
            | Error::TruncatedStream { .. }
            | Error::InvalidStreamHeader { .. }
            | Error::StreamHeaderChecksumMismatch { .. }
            | Error::InvalidStreamFooter { .. }
            | Error::StreamFooterChecksumMismatch { .. }
            | Error::InvalidStreamIndex { .. }
            | Error::StreamIndexChecksumMismatch { .. }
            | Error::UnsupportedCodec { .. } => 1,

            Error::InvalidArgument { .. }
            | Error::EmptyInput
            | Error::TimestampKindMismatch { .. }
            | Error::NonMonotonicTimestamp { .. }
            | Error::DeltaOutOfRange { .. }
            | Error::InvalidQueryRange { .. }
            | Error::ResourceLimitExceeded { .. }
            | Error::WriterPoisoned
            | Error::Io(_) => 2,
        }
    }

    /// Returns `(valid_blocks, committed_offset)` for errors raised while scanning or
    /// validating blocks after the 32-byte file header.
    pub fn open_context(&self) -> Option<(u32, u64)> {
        match *self {
            Error::TornTail {
                valid_blocks,
                committed_offset,
                ..
            }
            | Error::InvalidBlockMagic {
                valid_blocks,
                committed_offset,
                ..
            }
            | Error::HeaderChecksumMismatch {
                valid_blocks,
                committed_offset,
                ..
            }
            | Error::BlockSeqMismatch {
                valid_blocks,
                committed_offset,
                ..
            }
            | Error::InvalidBlockHeader {
                valid_blocks,
                committed_offset,
                ..
            }
            | Error::NonMonotonicBlockTimestamp {
                valid_blocks,
                committed_offset,
                ..
            }
            | Error::PayloadLengthOutOfBounds {
                valid_blocks,
                committed_offset,
                ..
            }
            | Error::InvalidFooterMagic {
                valid_blocks,
                committed_offset,
                ..
            }
            | Error::PayloadChecksumMismatch {
                valid_blocks,
                committed_offset,
                ..
            }
            | Error::BlockChecksumMismatch {
                valid_blocks,
                committed_offset,
                ..
            }
            | Error::ZoneMapMismatch {
                valid_blocks,
                committed_offset,
                ..
            } => Some((valid_blocks, committed_offset)),
            _ => None,
        }
    }

    pub(crate) fn with_open_context(self, valid_blocks: u32, committed_offset: u64) -> Self {
        match self {
            Error::InvalidBlockMagic { found, .. } => Error::InvalidBlockMagic {
                valid_blocks,
                committed_offset,
                found,
            },
            Error::HeaderChecksumMismatch {
                expected, actual, ..
            } => Error::HeaderChecksumMismatch {
                block_seq: valid_blocks,
                expected,
                actual,
                valid_blocks,
                committed_offset,
            },
            Error::InvalidBlockHeader { field, detail, .. } => Error::InvalidBlockHeader {
                field,
                detail,
                valid_blocks,
                committed_offset,
            },
            Error::PayloadLengthOutOfBounds {
                block_seq,
                count,
                ts_byte_len,
                val_byte_len,
                ..
            } => Error::PayloadLengthOutOfBounds {
                block_seq,
                count,
                ts_byte_len,
                val_byte_len,
                valid_blocks,
                committed_offset,
            },
            other => other,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::TruncatedHeader { file_len } => {
                write!(f, "truncated file header: file length {file_len} < 32")
            }
            Error::InvalidFileHeader { field, detail } => {
                write!(f, "invalid file header field '{field}': {detail}")
            }
            Error::FileHeaderChecksumMismatch { expected, actual } => write!(
                f,
                "file header CRC32C mismatch: expected 0x{expected:08x}, actual 0x{actual:08x}"
            ),
            Error::TornTail {
                valid_blocks,
                committed_offset,
                file_len,
            } => write!(
                f,
                "torn tail detected: valid_blocks={valid_blocks}, committed_offset={committed_offset}, file_len={file_len}"
            ),
            Error::InvalidBlockMagic {
                valid_blocks,
                committed_offset,
                found,
            } => write!(
                f,
                "invalid block magic {found:02x?} at offset {committed_offset} (valid_blocks={valid_blocks})"
            ),
            Error::HeaderChecksumMismatch {
                block_seq,
                expected,
                actual,
                valid_blocks,
                committed_offset,
            } => write!(
                f,
                "block {block_seq} header CRC32C mismatch at offset {committed_offset} (valid_blocks={valid_blocks}): expected 0x{expected:08x}, actual 0x{actual:08x}"
            ),
            Error::BlockSeqMismatch {
                expected,
                actual,
                valid_blocks,
                committed_offset,
            } => write!(
                f,
                "block sequence mismatch at offset {committed_offset} (valid_blocks={valid_blocks}): expected {expected}, actual {actual}"
            ),
            Error::InvalidBlockHeader {
                field,
                detail,
                valid_blocks,
                committed_offset,
            } => write!(
                f,
                "invalid block header field '{field}' at offset {committed_offset} (valid_blocks={valid_blocks}): {detail}"
            ),
            Error::NonMonotonicBlockTimestamp {
                block_seq,
                prev_max_ts,
                min_ts,
                valid_blocks,
                committed_offset,
            } => write!(
                f,
                "non-monotonic cross-block timestamp in block {block_seq} at offset {committed_offset} (valid_blocks={valid_blocks}): min_ts {min_ts} <= prev_max_ts {prev_max_ts}"
            ),
            Error::PayloadLengthOutOfBounds {
                block_seq,
                count,
                ts_byte_len,
                val_byte_len,
                valid_blocks,
                committed_offset,
            } => write!(
                f,
                "block {block_seq} payload lengths out of bounds at offset {committed_offset} (valid_blocks={valid_blocks}): count={count}, ts_byte_len={ts_byte_len}, val_byte_len={val_byte_len}"
            ),
            Error::InvalidFooterMagic {
                block_seq,
                found,
                valid_blocks,
                committed_offset,
            } => write!(
                f,
                "block {block_seq} invalid footer magic {found:02x?} at offset {committed_offset} (valid_blocks={valid_blocks})"
            ),
            Error::PayloadChecksumMismatch {
                block_seq,
                expected,
                actual,
                valid_blocks,
                committed_offset,
            } => write!(
                f,
                "block {block_seq} payload CRC32C mismatch at offset {committed_offset} (valid_blocks={valid_blocks}): expected 0x{expected:08x}, actual 0x{actual:08x}"
            ),
            Error::BlockChecksumMismatch {
                block_seq,
                expected,
                actual,
                valid_blocks,
                committed_offset,
            } => write!(
                f,
                "block {block_seq} footer block CRC32C mismatch at offset {committed_offset} (valid_blocks={valid_blocks}): expected 0x{expected:08x}, actual 0x{actual:08x}"
            ),
            Error::ZoneMapMismatch {
                block_seq,
                field,
                valid_blocks,
                committed_offset,
            } => write!(
                f,
                "block {block_seq} zone-map mismatch on '{field}' at offset {committed_offset} (valid_blocks={valid_blocks})"
            ),
            Error::UnexpectedEof => write!(f, "unexpected end of bitstream"),
            Error::NonCanonicalEncoding { detail } => {
                write!(f, "non-canonical bitstream encoding: {detail}")
            }
            Error::NonZeroPaddingBits => {
                write!(f, "non-zero trailing padding bits in bitstream")
            }
            Error::InvalidRingIndex {
                sample_index,
                ring_index,
            } => write!(
                f,
                "invalid Chimp128 ring index {ring_index} at sample {sample_index}"
            ),
            Error::TimestampOverflow => write!(f, "timestamp arithmetic overflow while decoding"),
            Error::TruncatedStream { bytes_consumed } => {
                write!(f, "truncated stream after {bytes_consumed} bytes")
            }
            Error::InvalidStreamHeader { field, detail } => {
                write!(f, "invalid stream header field '{field}': {detail}")
            }
            Error::StreamHeaderChecksumMismatch { expected, actual } => write!(
                f,
                "stream header CRC32C mismatch: expected 0x{expected:08x}, actual 0x{actual:08x}"
            ),
            Error::InvalidStreamFooter { field, detail } => {
                write!(f, "invalid stream footer field '{field}': {detail}")
            }
            Error::StreamFooterChecksumMismatch { expected, actual } => write!(
                f,
                "stream footer CRC32C mismatch: expected 0x{expected:08x}, actual 0x{actual:08x}"
            ),
            Error::InvalidStreamIndex { field, detail } => {
                write!(f, "invalid stream index field '{field}': {detail}")
            }
            Error::StreamIndexChecksumMismatch { expected, actual } => write!(
                f,
                "stream index CRC32C mismatch: expected 0x{expected:08x}, actual 0x{actual:08x}"
            ),
            Error::UnsupportedCodec { codec_id } => {
                write!(f, "unsupported stream codec id {codec_id}")
            }
            Error::InvalidArgument { detail } => write!(f, "invalid argument: {detail}"),
            Error::EmptyInput => write!(f, "input slice must contain at least one element"),
            Error::TimestampKindMismatch { expected, actual } => write!(
                f,
                "timestamp kind mismatch: expected {expected:?}, got {actual:?}"
            ),
            Error::NonMonotonicTimestamp { prev, current } => write!(
                f,
                "non-monotonic timestamp: current {current} <= previous {prev}"
            ),
            Error::DeltaOutOfRange { prev, current } => write!(
                f,
                "timestamp delta out of range (> i64::MAX): prev {prev}, current {current}"
            ),
            Error::InvalidQueryRange { start, end } => {
                write!(f, "invalid query range: start {start} > end {end}")
            }
            Error::ResourceLimitExceeded { limit, actual, max } => {
                write!(f, "resource limit exceeded for {limit}: {actual} > {max}")
            }
            Error::WriterPoisoned => {
                write!(f, "store writer is poisoned after a prior I/O error")
            }
            Error::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Error::Io(err)
    }
}
