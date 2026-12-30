use std::cmp::Ordering;
use std::fmt;

use crate::crc32c::crc32c;
use crate::error::Error;

pub const FILE_MAGIC: [u8; 8] = *b"CHIMPTS1";
pub const FORMAT_VERSION: u16 = 1;
pub const FILE_HEADER_BYTES: usize = 32;

pub const BLOCK_MAGIC: [u8; 4] = *b"BLK1";
pub const BLOCK_HEADER_BYTES: usize = 72;

pub const COMMIT_MAGIC: [u8; 4] = *b"END1";
pub const BLOCK_FOOTER_BYTES: usize = 8;

pub const CANONICAL_QNAN_BITS: u64 = 0x7FF8_0000_0000_0000;
pub const MAX_TS_DELTA: u64 = i64::MAX as u64;

pub const DEFAULT_BLOCK_SAMPLES: u32 = 256;
pub const MAX_BLOCK_SAMPLES: u32 = 65_536;
pub const MIN_BLOCK_PAYLOAD_BYTES: u32 = 16;
pub const MAX_BLOCK_PAYLOAD_BYTES: u32 = 2_097_152;
pub const MAX_BLOCKS_PER_FILE: u32 = 1_048_576;
pub const MAX_FILE_BYTES: u64 = 268_435_456;
pub const MAX_QUERY_RESULT_SAMPLES: usize = 1_048_576;
pub const MAX_CLI_INPUT_BYTES: u64 = 16_777_216;
pub const MAX_CLI_LINES: usize = 1_048_576;

pub const BLOCK_FLAG_HAS_NAN: u16 = 1 << 0;
pub const BLOCK_FLAG_HAS_INF: u16 = 1 << 1;
pub const BLOCK_FLAG_HAS_NEG_ZERO: u16 = 1 << 2;
pub const BLOCK_FLAG_HAS_SUBNORMAL: u16 = 1 << 3;
pub const BLOCK_FLAG_ALL_NAN: u16 = 1 << 4;
pub const BLOCK_FLAGS_RESERVED_MASK: u16 = !0x001F;

/// File-wide timestamp representation kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TsKind {
    I64,
    U64,
}

impl TsKind {
    pub fn to_wire_u8(self) -> u8 {
        match self {
            TsKind::I64 => 0,
            TsKind::U64 => 1,
        }
    }

    pub fn from_wire_u8(b: u8) -> Result<Self, Error> {
        match b {
            0 => Ok(TsKind::I64),
            1 => Ok(TsKind::U64),
            _ => Err(Error::InvalidFileHeader {
                field: "ts_kind",
                detail: "ts_kind must be 0 (I64) or 1 (U64)",
            }),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            TsKind::I64 => "i64",
            TsKind::U64 => "u64",
        }
    }
}

/// Typed 64-bit timestamp (`i64` or `u64`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Timestamp {
    I64(i64),
    U64(u64),
}

impl Timestamp {
    pub fn kind(self) -> TsKind {
        match self {
            Timestamp::I64(_) => TsKind::I64,
            Timestamp::U64(_) => TsKind::U64,
        }
    }

    pub fn to_raw_bits(self) -> u64 {
        match self {
            Timestamp::I64(v) => v as u64,
            Timestamp::U64(v) => v,
        }
    }

    pub fn from_raw_bits(kind: TsKind, bits: u64) -> Self {
        match kind {
            TsKind::I64 => Timestamp::I64(bits as i64),
            TsKind::U64 => Timestamp::U64(bits),
        }
    }

    /// Compares two timestamps of matching [`TsKind`].
    pub fn cmp_same_kind(self, other: Self) -> Result<Ordering, Error> {
        match (self, other) {
            (Timestamp::I64(a), Timestamp::I64(b)) => Ok(a.cmp(&b)),
            (Timestamp::U64(a), Timestamp::U64(b)) => Ok(a.cmp(&b)),
            (a, b) => Err(Error::TimestampKindMismatch {
                expected: a.kind(),
                actual: b.kind(),
            }),
        }
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Timestamp::I64(v) => write!(f, "{v}"),
            Timestamp::U64(v) => write!(f, "{v}"),
        }
    }
}

/// Bit-exact sample holding a typed timestamp and raw IEEE-754 `f64` bit pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SampleBits {
    pub ts: Timestamp,
    pub value_bits: u64,
}

/// Parsed 32-byte file header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileHeader {
    pub format_version: u16,
    pub ts_kind: TsKind,
    pub flags: u8,
    pub block_capacity: u32,
    pub max_block_payload_bytes: u32,
    pub reserved: u64,
    pub header_crc32c: u32,
}

impl FileHeader {
    pub(crate) fn new(ts_kind: TsKind, block_capacity: u32) -> Result<Self, Error> {
        if block_capacity == 0 {
            return Err(Error::InvalidArgument {
                detail: "block_capacity must be >= 1".to_string(),
            });
        }
        if block_capacity > MAX_BLOCK_SAMPLES {
            return Err(Error::ResourceLimitExceeded {
                limit: "MAX_BLOCK_SAMPLES",
                actual: u64::from(block_capacity),
                max: u64::from(MAX_BLOCK_SAMPLES),
            });
        }
        let mut hdr = Self {
            format_version: FORMAT_VERSION,
            ts_kind,
            flags: 0,
            block_capacity,
            max_block_payload_bytes: MAX_BLOCK_PAYLOAD_BYTES,
            reserved: 0,
            header_crc32c: 0,
        };
        let bytes = hdr.to_bytes();
        hdr.header_crc32c = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        Ok(hdr)
    }

    pub(crate) fn to_bytes(self) -> [u8; FILE_HEADER_BYTES] {
        let mut out = [0u8; FILE_HEADER_BYTES];
        out[0..8].copy_from_slice(&FILE_MAGIC);
        out[8..10].copy_from_slice(&self.format_version.to_le_bytes());
        out[10] = self.ts_kind.to_wire_u8();
        out[11] = self.flags;
        out[12..16].copy_from_slice(&self.block_capacity.to_le_bytes());
        out[16..20].copy_from_slice(&self.max_block_payload_bytes.to_le_bytes());
        out[20..28].copy_from_slice(&self.reserved.to_le_bytes());
        let crc = crc32c(&out[0..28]);
        out[28..32].copy_from_slice(&crc.to_le_bytes());
        out
    }
}

/// Parsed 72-byte block zone-map header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    pub block_seq: u32,
    pub count: u32,
    pub block_flags: u16,
    pub reserved: u16,
    pub min_ts: Timestamp,
    pub max_ts: Timestamp,
    pub min_val_bits: u64,
    pub max_val_bits: u64,
    pub sum_bits: u64,
    pub ts_byte_len: u32,
    pub val_byte_len: u32,
    pub header_crc32c: u32,
    pub payload_crc32c: u32,
}

impl BlockHeader {
    pub(crate) fn to_bytes(self) -> [u8; BLOCK_HEADER_BYTES] {
        let mut out = [0u8; BLOCK_HEADER_BYTES];
        out[0..4].copy_from_slice(&BLOCK_MAGIC);
        out[4..8].copy_from_slice(&self.block_seq.to_le_bytes());
        out[8..12].copy_from_slice(&self.count.to_le_bytes());
        out[12..14].copy_from_slice(&self.block_flags.to_le_bytes());
        out[14..16].copy_from_slice(&self.reserved.to_le_bytes());
        out[16..24].copy_from_slice(&self.min_ts.to_raw_bits().to_le_bytes());
        out[24..32].copy_from_slice(&self.max_ts.to_raw_bits().to_le_bytes());
        out[32..40].copy_from_slice(&self.min_val_bits.to_le_bytes());
        out[40..48].copy_from_slice(&self.max_val_bits.to_le_bytes());
        out[48..56].copy_from_slice(&self.sum_bits.to_le_bytes());
        out[56..60].copy_from_slice(&self.ts_byte_len.to_le_bytes());
        out[60..64].copy_from_slice(&self.val_byte_len.to_le_bytes());
        let hcrc = crc32c(&out[0..64]);
        out[64..68].copy_from_slice(&hcrc.to_le_bytes());
        out[68..72].copy_from_slice(&self.payload_crc32c.to_le_bytes());
        out
    }
}

/// Directory entry for an indexed block in a store file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockDirectoryEntry {
    pub header: BlockHeader,
    pub file_offset: u64,
    pub frame_bytes: u64,
    pub block_crc32c: u32,
}

/// Analytical worst-case Gorilla Delta-of-Delta timestamp payload bytes for `count` samples.
pub fn worst_ts_bytes(count: u32) -> Result<u32, Error> {
    if count == 0 {
        return Err(Error::EmptyInput);
    }
    if count > MAX_BLOCK_SAMPLES {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_BLOCK_SAMPLES",
            actual: u64::from(count),
            max: u64::from(MAX_BLOCK_SAMPLES),
        });
    }
    if count == 1 {
        Ok(8)
    } else {
        let bits = 64u64 + 72u64 + 69u64 * (u64::from(count) - 2);
        Ok(bits.div_ceil(8) as u32)
    }
}

/// Analytical worst-case Chimp128 float64 value payload bytes for `count` samples.
pub fn worst_val_bytes(count: u32) -> Result<u32, Error> {
    if count == 0 {
        return Err(Error::EmptyInput);
    }
    if count > MAX_BLOCK_SAMPLES {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_BLOCK_SAMPLES",
            actual: u64::from(count),
            max: u64::from(MAX_BLOCK_SAMPLES),
        });
    }
    if count == 1 {
        Ok(8)
    } else {
        let bits = 64u64 + 69u64 * (u64::from(count) - 1);
        Ok(bits.div_ceil(8) as u32)
    }
}

/// Parses and validates a 32-byte file header.
pub fn parse_file_header(buf: &[u8; FILE_HEADER_BYTES]) -> Result<FileHeader, Error> {
    if buf[0..8] != FILE_MAGIC {
        return Err(Error::InvalidFileHeader {
            field: "magic",
            detail: "expected ASCII magic CHIMPTS1",
        });
    }
    let stored_crc = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]);
    let computed_crc = crc32c(&buf[0..28]);
    if stored_crc != computed_crc {
        return Err(Error::FileHeaderChecksumMismatch {
            expected: stored_crc,
            actual: computed_crc,
        });
    }
    let format_version = u16::from_le_bytes([buf[8], buf[9]]);
    if format_version != FORMAT_VERSION {
        return Err(Error::InvalidFileHeader {
            field: "format_version",
            detail: "format_version must equal 1",
        });
    }
    let ts_kind = TsKind::from_wire_u8(buf[10])?;
    let flags = buf[11];
    if flags != 0 {
        return Err(Error::InvalidFileHeader {
            field: "flags",
            detail: "file header flags must equal 0",
        });
    }
    let block_capacity = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    if block_capacity == 0 {
        return Err(Error::InvalidFileHeader {
            field: "block_capacity",
            detail: "block_capacity must be >= 1",
        });
    }
    if block_capacity > MAX_BLOCK_SAMPLES {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_BLOCK_SAMPLES",
            actual: u64::from(block_capacity),
            max: u64::from(MAX_BLOCK_SAMPLES),
        });
    }
    let max_block_payload_bytes = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
    if max_block_payload_bytes < MIN_BLOCK_PAYLOAD_BYTES {
        return Err(Error::InvalidFileHeader {
            field: "max_block_payload_bytes",
            detail: "max_block_payload_bytes must be >= 16",
        });
    }
    if max_block_payload_bytes > MAX_BLOCK_PAYLOAD_BYTES {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_BLOCK_PAYLOAD_BYTES",
            actual: u64::from(max_block_payload_bytes),
            max: u64::from(MAX_BLOCK_PAYLOAD_BYTES),
        });
    }
    let reserved = u64::from_le_bytes([
        buf[20], buf[21], buf[22], buf[23], buf[24], buf[25], buf[26], buf[27],
    ]);
    if reserved != 0 {
        return Err(Error::InvalidFileHeader {
            field: "reserved",
            detail: "file header reserved field must equal 0",
        });
    }
    Ok(FileHeader {
        format_version,
        ts_kind,
        flags,
        block_capacity,
        max_block_payload_bytes,
        reserved,
        header_crc32c: stored_crc,
    })
}

/// Parses and validates a 72-byte block zone-map header against `file_header`.
///
/// Validates `BLK1` magic, `header_crc32c`, `block_flags` (reserved bits and `ALL_NAN`
/// invariants), `reserved == 0`, `1 <= count <= block_capacity`, intra-block `min_ts`/`max_ts`
/// ordering, and tight pre-allocation payload length bounds.
pub fn parse_block_header(
    buf: &[u8; BLOCK_HEADER_BYTES],
    file_header: &FileHeader,
) -> Result<BlockHeader, Error> {
    let found_magic = [buf[0], buf[1], buf[2], buf[3]];
    if found_magic != BLOCK_MAGIC {
        return Err(Error::InvalidBlockMagic {
            valid_blocks: 0,
            committed_offset: 0,
            found: found_magic,
        });
    }
    let block_seq = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let stored_hcrc = u32::from_le_bytes([buf[64], buf[65], buf[66], buf[67]]);
    let computed_hcrc = crc32c(&buf[0..64]);
    if stored_hcrc != computed_hcrc {
        return Err(Error::HeaderChecksumMismatch {
            block_seq,
            expected: stored_hcrc,
            actual: computed_hcrc,
            valid_blocks: 0,
            committed_offset: 0,
        });
    }

    let count = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    if count == 0 || count > file_header.block_capacity {
        return Err(Error::InvalidBlockHeader {
            field: "count",
            detail: "count must satisfy 1 <= count <= file_header.block_capacity",
            valid_blocks: 0,
            committed_offset: 0,
        });
    }

    let block_flags = u16::from_le_bytes([buf[12], buf[13]]);
    if (block_flags & BLOCK_FLAGS_RESERVED_MASK) != 0 {
        return Err(Error::InvalidBlockHeader {
            field: "block_flags",
            detail: "reserved block_flags bits 5..15 must equal 0",
            valid_blocks: 0,
            committed_offset: 0,
        });
    }
    let reserved = u16::from_le_bytes([buf[14], buf[15]]);
    if reserved != 0 {
        return Err(Error::InvalidBlockHeader {
            field: "reserved",
            detail: "block header reserved field must equal 0",
            valid_blocks: 0,
            committed_offset: 0,
        });
    }

    let min_ts_bits = u64::from_le_bytes([
        buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
    ]);
    let max_ts_bits = u64::from_le_bytes([
        buf[24], buf[25], buf[26], buf[27], buf[28], buf[29], buf[30], buf[31],
    ]);
    let min_ts = Timestamp::from_raw_bits(file_header.ts_kind, min_ts_bits);
    let max_ts = Timestamp::from_raw_bits(file_header.ts_kind, max_ts_bits);
    let ts_ord = min_ts.cmp_same_kind(max_ts)?;
    if count == 1 {
        if ts_ord != Ordering::Equal {
            return Err(Error::InvalidBlockHeader {
                field: "min_ts/max_ts",
                detail: "min_ts must equal max_ts when count == 1",
                valid_blocks: 0,
                committed_offset: 0,
            });
        }
    } else if ts_ord != Ordering::Less {
        return Err(Error::InvalidBlockHeader {
            field: "min_ts/max_ts",
            detail: "min_ts must be strictly less than max_ts when count > 1",
            valid_blocks: 0,
            committed_offset: 0,
        });
    }

    let min_val_bits = u64::from_le_bytes([
        buf[32], buf[33], buf[34], buf[35], buf[36], buf[37], buf[38], buf[39],
    ]);
    let max_val_bits = u64::from_le_bytes([
        buf[40], buf[41], buf[42], buf[43], buf[44], buf[45], buf[46], buf[47],
    ]);
    let sum_bits = u64::from_le_bytes([
        buf[48], buf[49], buf[50], buf[51], buf[52], buf[53], buf[54], buf[55],
    ]);

    if (block_flags & BLOCK_FLAG_ALL_NAN) != 0 {
        let non_nan_flags = BLOCK_FLAG_HAS_INF | BLOCK_FLAG_HAS_NEG_ZERO | BLOCK_FLAG_HAS_SUBNORMAL;
        if (block_flags & BLOCK_FLAG_HAS_NAN) == 0 || (block_flags & non_nan_flags) != 0 {
            return Err(Error::InvalidBlockHeader {
                field: "block_flags",
                detail: "ALL_NAN requires HAS_NAN and forbids non-NaN flags",
                valid_blocks: 0,
                committed_offset: 0,
            });
        }
        if min_val_bits != CANONICAL_QNAN_BITS
            || max_val_bits != CANONICAL_QNAN_BITS
            || sum_bits != CANONICAL_QNAN_BITS
        {
            return Err(Error::InvalidBlockHeader {
                field: "min_val/max_val/sum",
                detail: "ALL_NAN block must store canonical qNaN in min_val, max_val, and sum",
                valid_blocks: 0,
                committed_offset: 0,
            });
        }
    }

    let ts_byte_len = u32::from_le_bytes([buf[56], buf[57], buf[58], buf[59]]);
    let val_byte_len = u32::from_le_bytes([buf[60], buf[61], buf[62], buf[63]]);
    let max_ts = worst_ts_bytes(count)?;
    let max_val = worst_val_bytes(count)?;
    let total_payload = ts_byte_len.checked_add(val_byte_len);
    if ts_byte_len < 8
        || ts_byte_len > max_ts
        || val_byte_len < 8
        || val_byte_len > max_val
        || total_payload.map_or(true, |sum| sum > file_header.max_block_payload_bytes)
    {
        return Err(Error::PayloadLengthOutOfBounds {
            block_seq,
            count,
            ts_byte_len,
            val_byte_len,
            valid_blocks: 0,
            committed_offset: 0,
        });
    }

    let payload_crc32c = u32::from_le_bytes([buf[68], buf[69], buf[70], buf[71]]);

    Ok(BlockHeader {
        block_seq,
        count,
        block_flags,
        reserved,
        min_ts,
        max_ts: Timestamp::from_raw_bits(file_header.ts_kind, max_ts_bits),
        min_val_bits,
        max_val_bits,
        sum_bits,
        ts_byte_len,
        val_byte_len,
        header_crc32c: stored_hcrc,
        payload_crc32c,
    })
}

/// Bit-exact IEEE 754-2008 §5.10 `totalOrder` comparison operating strictly on `u64` bits.
#[inline]
pub(crate) fn ieee754_total_cmp_bits(a: u64, b: u64) -> Ordering {
    let mut left = a as i64;
    let mut right = b as i64;
    left ^= (((left >> 63) as u64) >> 1) as i64;
    right ^= (((right >> 63) as u64) >> 1) as i64;
    left.cmp(&right)
}

#[inline]
fn is_nan_bits(bits: u64) -> bool {
    let exp = (bits >> 52) & 0x7FF;
    let frac = bits & 0x000F_FFFF_FFFF_FFFF;
    exp == 0x7FF && frac != 0
}

#[inline]
fn is_inf_bits(bits: u64) -> bool {
    let exp = (bits >> 52) & 0x7FF;
    let frac = bits & 0x000F_FFFF_FFFF_FFFF;
    exp == 0x7FF && frac == 0
}

#[inline]
fn is_subnormal_bits(bits: u64) -> bool {
    let exp = (bits >> 52) & 0x7FF;
    let frac = bits & 0x000F_FFFF_FFFF_FFFF;
    exp == 0 && frac != 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ZoneMapSummary {
    pub(crate) block_flags: u16,
    pub(crate) min_val_bits: u64,
    pub(crate) max_val_bits: u64,
    pub(crate) sum_bits: u64,
}

/// Computes deterministic cross-architecture zone-map summary from raw IEEE-754 `u64` bits.
///
/// For an `ALL_NAN` block, both `BLOCK_FLAG_HAS_NAN` and `BLOCK_FLAG_ALL_NAN` are set
/// (`0x0011`), and `min_val_bits`, `max_val_bits`, and `sum_bits` are all canonicalized to
/// `0x7FF8_0000_0000_0000`.
pub(crate) fn compute_zone_map(values: &[u64]) -> ZoneMapSummary {
    debug_assert!(!values.is_empty());

    #[cfg(feature = "mutants")]
    let normalize_neg_zero =
        crate::mutants::is_active(crate::mutants::Mutant::D1FloatEqNormalizeNegZero);
    #[cfg(not(feature = "mutants"))]
    let normalize_neg_zero = false;

    let mut flags: u16 = 0;
    let mut non_nan_count: usize = 0;
    let mut min_val: u64 = 0;
    let mut max_val: u64 = 0;

    for &raw_bits in values {
        let bits = if normalize_neg_zero && raw_bits == 0x8000_0000_0000_0000 {
            0x0000_0000_0000_0000
        } else {
            raw_bits
        };
        if is_nan_bits(bits) {
            flags |= BLOCK_FLAG_HAS_NAN;
            continue;
        }
        if is_inf_bits(bits) {
            flags |= BLOCK_FLAG_HAS_INF;
        }
        if bits == 0x8000_0000_0000_0000 {
            flags |= BLOCK_FLAG_HAS_NEG_ZERO;
        }
        if is_subnormal_bits(bits) {
            flags |= BLOCK_FLAG_HAS_SUBNORMAL;
        }
        if non_nan_count == 0 {
            min_val = bits;
            max_val = bits;
        } else {
            if ieee754_total_cmp_bits(bits, min_val) == Ordering::Less {
                min_val = bits;
            }
            if ieee754_total_cmp_bits(bits, max_val) == Ordering::Greater {
                max_val = bits;
            }
        }
        non_nan_count += 1;
    }

    if non_nan_count == 0 {
        flags |= BLOCK_FLAG_ALL_NAN;
        return ZoneMapSummary {
            block_flags: flags,
            min_val_bits: CANONICAL_QNAN_BITS,
            max_val_bits: CANONICAL_QNAN_BITS,
            sum_bits: CANONICAL_QNAN_BITS,
        };
    }

    let sum_bits = if (flags & BLOCK_FLAG_HAS_NAN) != 0 {
        CANONICAL_QNAN_BITS
    } else {
        let first_bits = if normalize_neg_zero && values[0] == 0x8000_0000_0000_0000 {
            0
        } else {
            values[0]
        };
        let mut acc = f64::from_bits(first_bits);
        for &raw_bits in &values[1..] {
            let bits = if normalize_neg_zero && raw_bits == 0x8000_0000_0000_0000 {
                0
            } else {
                raw_bits
            };
            acc += f64::from_bits(bits);
        }
        if acc.is_nan() {
            CANONICAL_QNAN_BITS
        } else {
            acc.to_bits()
        }
    };

    ZoneMapSummary {
        block_flags: flags,
        min_val_bits: min_val,
        max_val_bits: max_val,
        sum_bits,
    }
}
