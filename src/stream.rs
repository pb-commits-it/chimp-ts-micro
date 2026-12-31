use std::cmp::Ordering;
use std::io::{self, Read, Seek, SeekFrom, Write};

use crate::chimp128::{
    decode_chimp128_with_workspace, encode_chimp128_with_workspace, SuffixIndexWorkspace,
};
use crate::crc32c::{crc32c, Crc32cHasher};
use crate::dod::{decode_dod, encode_dod};
use crate::error::Error;
use crate::format::{
    compute_zone_map, fold_zone_map_aggregate, parse_block_header_with_magic, worst_gorilla_bytes,
    worst_patas_bytes, worst_ts_bytes, worst_val_bytes, BlockHeader, RangeAggregate, SampleBits,
    Timestamp, TimestampIndex, TimestampSpan, TsKind, ZoneMapSegment, BLOCK_FLAGS_RESERVED_MASK,
    BLOCK_FLAG_ALL_NAN, BLOCK_FLAG_HAS_INF, BLOCK_FLAG_HAS_NAN, BLOCK_FLAG_HAS_NEG_ZERO,
    BLOCK_FLAG_HAS_SUBNORMAL, BLOCK_FOOTER_BYTES, BLOCK_HEADER_BYTES, CANONICAL_QNAN_BITS,
    FORMAT_VERSION, MAX_BLOCK_PAYLOAD_BYTES, MAX_BLOCK_SAMPLES, MAX_QUERY_RESULT_SAMPLES,
    MAX_STREAM_BLOCKS, MAX_STREAM_BYTES, MAX_STREAM_INDEX_BYTES, MAX_TS_DELTA,
    MIN_BLOCK_PAYLOAD_BYTES, STREAM_BLOCK_MAGIC, STREAM_COMMIT_MAGIC, STREAM_FOOTER_BYTES,
    STREAM_FOOTER_MAGIC, STREAM_HEADER_BYTES, STREAM_INDEX_ENTRY_BYTES, STREAM_INDEX_HEADER_BYTES,
    STREAM_INDEX_MAGIC, STREAM_INDEX_OVERHEAD_BYTES, STREAM_MAGIC,
};
use crate::gorilla::{decode_gorilla, encode_gorilla};
use crate::patas::{decode_patas_with_workspace, encode_patas_with_workspace};
use crate::store::QueryStats;

/// Minimum byte length of a valid sealed `CHIMPSF2` container (empty 0-block stream):
/// 32-byte `StreamHeader` + 20-byte `SFI1` index + 32-byte `SFE1` footer = 84 bytes.
pub const MIN_STREAM_BYTES: u64 =
    (STREAM_HEADER_BYTES + STREAM_INDEX_OVERHEAD_BYTES + STREAM_FOOTER_BYTES) as u64;

/// Float64 value codec identifier stored in `StreamHeader.codec_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamCodecId {
    Chimp128,
    Gorilla,
    Patas,
}

impl StreamCodecId {
    pub fn to_wire_u8(self) -> u8 {
        match self {
            StreamCodecId::Chimp128 => 0,
            StreamCodecId::Gorilla => 1,
            StreamCodecId::Patas => 2,
        }
    }

    pub fn from_wire_u8(codec_id: u8) -> Result<Self, Error> {
        match codec_id {
            0 => Ok(StreamCodecId::Chimp128),
            1 => Ok(StreamCodecId::Gorilla),
            2 => Ok(StreamCodecId::Patas),
            _ => Err(Error::UnsupportedCodec { codec_id }),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            StreamCodecId::Chimp128 => "chimp128",
            StreamCodecId::Gorilla => "gorilla",
            StreamCodecId::Patas => "patas",
        }
    }

    pub(crate) fn worst_val_bytes_fn(self) -> fn(u32) -> Result<u32, Error> {
        match self {
            StreamCodecId::Chimp128 => worst_val_bytes,
            StreamCodecId::Gorilla => worst_gorilla_bytes,
            StreamCodecId::Patas => worst_patas_bytes,
        }
    }

    pub(crate) fn encode_values_with_workspace(
        self,
        values: &[u64],
        ws: &mut SuffixIndexWorkspace,
    ) -> Result<Vec<u8>, Error> {
        match self {
            StreamCodecId::Chimp128 => encode_chimp128_with_workspace(values, ws),
            StreamCodecId::Gorilla => encode_gorilla(values),
            StreamCodecId::Patas => encode_patas_with_workspace(values, ws),
        }
    }

    pub(crate) fn decode_values_with_workspace(
        self,
        bytes: &[u8],
        count: u32,
        ws: &mut SuffixIndexWorkspace,
    ) -> Result<Vec<u64>, Error> {
        match self {
            StreamCodecId::Chimp128 => decode_chimp128_with_workspace(bytes, count, ws),
            StreamCodecId::Gorilla => decode_gorilla(bytes, count),
            StreamCodecId::Patas => decode_patas_with_workspace(bytes, count, ws),
        }
    }
}

/// Parsed 32-byte `CHIMPSF2` stream header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamHeader {
    pub format_version: u16,
    pub ts_kind: TsKind,
    pub codec: StreamCodecId,
    pub block_capacity: u32,
    pub max_block_payload_bytes: u32,
    pub flags: u32,
    pub reserved: u32,
    pub header_crc32c: u32,
}

impl StreamHeader {
    pub fn new(ts_kind: TsKind, codec: StreamCodecId, block_capacity: u32) -> Result<Self, Error> {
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
            codec,
            block_capacity,
            max_block_payload_bytes: MAX_BLOCK_PAYLOAD_BYTES,
            flags: 0,
            reserved: 0,
            header_crc32c: 0,
        };
        let bytes = hdr.to_bytes();
        hdr.header_crc32c = u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]);
        Ok(hdr)
    }

    pub fn to_bytes(self) -> [u8; STREAM_HEADER_BYTES] {
        let mut out = [0u8; STREAM_HEADER_BYTES];
        out[0..8].copy_from_slice(&STREAM_MAGIC);
        out[8..10].copy_from_slice(&self.format_version.to_le_bytes());
        out[10] = self.ts_kind.to_wire_u8();
        out[11] = self.codec.to_wire_u8();
        out[12..16].copy_from_slice(&self.block_capacity.to_le_bytes());
        out[16..20].copy_from_slice(&self.max_block_payload_bytes.to_le_bytes());
        out[20..24].copy_from_slice(&self.flags.to_le_bytes());
        out[24..28].copy_from_slice(&self.reserved.to_le_bytes());
        let crc = crc32c(&out[0..28]);
        out[28..32].copy_from_slice(&crc.to_le_bytes());
        out
    }
}

/// Parses and validates a 32-byte `CHIMPSF2` stream header in strict order:
/// magic -> CRC-32C -> semantic fields.
pub fn parse_stream_header(buf: &[u8; STREAM_HEADER_BYTES]) -> Result<StreamHeader, Error> {
    if buf[0..8] != STREAM_MAGIC {
        return Err(Error::InvalidStreamHeader {
            field: "magic",
            detail: "expected ASCII magic CHIMPSF2",
        });
    }
    let stored_crc = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]);
    let computed_crc = crc32c(&buf[0..28]);
    if stored_crc != computed_crc {
        return Err(Error::StreamHeaderChecksumMismatch {
            expected: stored_crc,
            actual: computed_crc,
        });
    }
    let format_version = u16::from_le_bytes([buf[8], buf[9]]);
    if format_version != FORMAT_VERSION {
        return Err(Error::InvalidStreamHeader {
            field: "format_version",
            detail: "format_version must equal 1",
        });
    }
    let ts_kind = match buf[10] {
        0 => TsKind::I64,
        1 => TsKind::U64,
        _ => {
            return Err(Error::InvalidStreamHeader {
                field: "ts_kind",
                detail: "ts_kind must be 0 (I64) or 1 (U64)",
            });
        }
    };
    let codec = StreamCodecId::from_wire_u8(buf[11])?;

    let block_capacity = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    if block_capacity == 0 {
        return Err(Error::InvalidStreamHeader {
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
        return Err(Error::InvalidStreamHeader {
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

    let flags = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
    if flags != 0 {
        return Err(Error::InvalidStreamHeader {
            field: "flags",
            detail: "stream header flags must equal 0",
        });
    }
    let reserved = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
    if reserved != 0 {
        return Err(Error::InvalidStreamHeader {
            field: "reserved",
            detail: "stream header reserved field must equal 0",
        });
    }

    Ok(StreamHeader {
        format_version,
        ts_kind,
        codec,
        block_capacity,
        max_block_payload_bytes,
        flags,
        reserved,
        header_crc32c: stored_crc,
    })
}

/// Parsed 32-byte `SFE1` stream footer stored at fixed offset `EOF - 32`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamFooter {
    pub block_count: u32,
    pub index_offset: u64,
    pub index_byte_len: u32,
    pub index_crc32c: u32,
    pub stream_header_crc32c: u32,
    pub footer_crc32c: u32,
}

impl StreamFooter {
    pub fn to_bytes(self) -> [u8; STREAM_FOOTER_BYTES] {
        let mut out = [0u8; STREAM_FOOTER_BYTES];
        out[0..4].copy_from_slice(&STREAM_FOOTER_MAGIC);
        out[4..8].copy_from_slice(&self.block_count.to_le_bytes());
        out[8..16].copy_from_slice(&self.index_offset.to_le_bytes());
        out[16..20].copy_from_slice(&self.index_byte_len.to_le_bytes());
        out[20..24].copy_from_slice(&self.index_crc32c.to_le_bytes());
        out[24..28].copy_from_slice(&self.stream_header_crc32c.to_le_bytes());
        let crc = crc32c(&out[0..28]);
        out[28..32].copy_from_slice(&crc.to_le_bytes());
        out
    }
}

/// Parses and validates a 32-byte `SFE1` stream footer in strict order:
/// magic -> CRC-32C -> fields.
pub fn parse_stream_footer(buf: &[u8; STREAM_FOOTER_BYTES]) -> Result<StreamFooter, Error> {
    if buf[0..4] != STREAM_FOOTER_MAGIC {
        return Err(Error::InvalidStreamFooter {
            field: "magic",
            detail: "expected ASCII magic SFE1",
        });
    }
    let stored_crc = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]);
    let computed_crc = crc32c(&buf[0..28]);
    if stored_crc != computed_crc {
        return Err(Error::StreamFooterChecksumMismatch {
            expected: stored_crc,
            actual: computed_crc,
        });
    }
    let block_count = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let index_offset = u64::from_le_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    let index_byte_len = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
    let index_crc32c = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]);
    let stream_header_crc32c = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);

    Ok(StreamFooter {
        block_count,
        index_offset,
        index_byte_len,
        index_crc32c,
        stream_header_crc32c,
        footer_crc32c: stored_crc,
    })
}

/// Naturally aligned 72-byte block entry inside `SFI1` (`StreamIndex`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamIndexEntry {
    pub block_seq: u32,
    pub count: u32,
    pub block_flags: u16,
    pub reserved: u16,
    pub ts_byte_len: u32,
    pub val_byte_len: u32,
    pub block_crc32c: u32,
    pub file_offset: u64,
    pub min_ts: Timestamp,
    pub max_ts: Timestamp,
    pub min_val_bits: u64,
    pub max_val_bits: u64,
    pub sum_bits: u64,
}

impl StreamIndexEntry {
    pub(crate) fn to_bytes(self) -> [u8; STREAM_INDEX_ENTRY_BYTES] {
        let mut out = [0u8; STREAM_INDEX_ENTRY_BYTES];
        out[0..4].copy_from_slice(&self.block_seq.to_le_bytes());
        out[4..8].copy_from_slice(&self.count.to_le_bytes());
        out[8..10].copy_from_slice(&self.block_flags.to_le_bytes());
        out[10..12].copy_from_slice(&self.reserved.to_le_bytes());
        out[12..16].copy_from_slice(&self.ts_byte_len.to_le_bytes());
        out[16..20].copy_from_slice(&self.val_byte_len.to_le_bytes());
        out[20..24].copy_from_slice(&self.block_crc32c.to_le_bytes());
        out[24..32].copy_from_slice(&self.file_offset.to_le_bytes());
        out[32..40].copy_from_slice(&self.min_ts.to_raw_bits().to_le_bytes());
        out[40..48].copy_from_slice(&self.max_ts.to_raw_bits().to_le_bytes());
        out[48..56].copy_from_slice(&self.min_val_bits.to_le_bytes());
        out[56..64].copy_from_slice(&self.max_val_bits.to_le_bytes());
        out[64..72].copy_from_slice(&self.sum_bits.to_le_bytes());
        out
    }

    pub(crate) fn frame_bytes(&self) -> u64 {
        (BLOCK_HEADER_BYTES as u64)
            + u64::from(self.ts_byte_len)
            + u64::from(self.val_byte_len)
            + (BLOCK_FOOTER_BYTES as u64)
    }

    fn from_header(hdr: BlockHeader, file_offset: u64, block_crc32c: u32) -> Self {
        Self {
            block_seq: hdr.block_seq,
            count: hdr.count,
            block_flags: hdr.block_flags,
            reserved: hdr.reserved,
            ts_byte_len: hdr.ts_byte_len,
            val_byte_len: hdr.val_byte_len,
            block_crc32c,
            file_offset,
            min_ts: hdr.min_ts,
            max_ts: hdr.max_ts,
            min_val_bits: hdr.min_val_bits,
            max_val_bits: hdr.max_val_bits,
            sum_bits: hdr.sum_bits,
        }
    }

    fn matches_block_frame(&self, hdr: &BlockHeader, block_crc32c: u32) -> bool {
        self.block_seq == hdr.block_seq
            && self.count == hdr.count
            && self.block_flags == hdr.block_flags
            && self.reserved == hdr.reserved
            && self.ts_byte_len == hdr.ts_byte_len
            && self.val_byte_len == hdr.val_byte_len
            && self.block_crc32c == block_crc32c
            && self.min_ts == hdr.min_ts
            && self.max_ts == hdr.max_ts
            && self.min_val_bits == hdr.min_val_bits
            && self.max_val_bits == hdr.max_val_bits
            && self.sum_bits == hdr.sum_bits
    }
}

/// Summary returned by [`StreamEncoder::finish`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamStats {
    pub file_bytes: u64,
    pub blocks_written: u32,
    pub samples_written: u64,
    pub payload_bytes_written: u64,
    pub codec: StreamCodecId,
    pub ts_kind: TsKind,
}

/// Verification summary returned by [`StreamReader::verify_all`] and [`StreamDecoder::verify_all`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamVerifyReport {
    pub file_bytes: u64,
    pub blocks_verified: u32,
    pub samples_verified: u64,
    pub payload_bytes_verified: u64,
    pub codec: StreamCodecId,
    pub ts_kind: TsKind,
}

fn checked_intra_block_delta(prev: Timestamp, cur: Timestamp) -> Result<(), Error> {
    match (prev, cur) {
        (Timestamp::I64(p), Timestamp::I64(c)) => {
            if c <= p {
                return Err(Error::NonMonotonicTimestamp { prev, current: cur });
            }
            if c.abs_diff(p) > MAX_TS_DELTA {
                return Err(Error::DeltaOutOfRange { prev, current: cur });
            }
            Ok(())
        }
        (Timestamp::U64(p), Timestamp::U64(c)) => {
            if c <= p {
                return Err(Error::NonMonotonicTimestamp { prev, current: cur });
            }
            if (c - p) > MAX_TS_DELTA {
                return Err(Error::DeltaOutOfRange { prev, current: cur });
            }
            Ok(())
        }
        _ => Err(Error::TimestampKindMismatch {
            expected: prev.kind(),
            actual: cur.kind(),
        }),
    }
}

fn index_byte_len_for_blocks(block_count: u32) -> Result<u64, Error> {
    if block_count > MAX_STREAM_BLOCKS {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_STREAM_BLOCKS",
            actual: u64::from(block_count),
            max: u64::from(MAX_STREAM_BLOCKS),
        });
    }
    let entries_bytes = u64::from(block_count)
        .checked_mul(STREAM_INDEX_ENTRY_BYTES as u64)
        .ok_or(Error::ResourceLimitExceeded {
            limit: "MAX_STREAM_INDEX_BYTES",
            actual: u64::MAX,
            max: u64::from(MAX_STREAM_INDEX_BYTES),
        })?;
    let total = (STREAM_INDEX_OVERHEAD_BYTES as u64)
        .checked_add(entries_bytes)
        .ok_or(Error::ResourceLimitExceeded {
            limit: "MAX_STREAM_INDEX_BYTES",
            actual: u64::MAX,
            max: u64::from(MAX_STREAM_INDEX_BYTES),
        })?;
    if total > u64::from(MAX_STREAM_INDEX_BYTES) {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_STREAM_INDEX_BYTES",
            actual: total,
            max: u64::from(MAX_STREAM_INDEX_BYTES),
        });
    }
    Ok(total)
}

fn worst_block_frame_bytes(codec: StreamCodecId, count: u32) -> Result<u64, Error> {
    let max_ts = u64::from(worst_ts_bytes(count)?);
    let max_val = u64::from((codec.worst_val_bytes_fn())(count)?);
    Ok((BLOCK_HEADER_BYTES as u64) + max_ts + max_val + (BLOCK_FOOTER_BYTES as u64))
}

fn encode_stream_block_frame(
    header: &StreamHeader,
    block_seq: u32,
    file_offset: u64,
    samples: &[SampleBits],
    ws: &mut SuffixIndexWorkspace,
) -> Result<(Vec<u8>, StreamIndexEntry, BlockHeader), Error> {
    debug_assert!(!samples.is_empty());
    let ts_slice: Vec<Timestamp> = samples.iter().map(|s| s.ts).collect();
    let val_slice: Vec<u64> = samples.iter().map(|s| s.value_bits).collect();

    let ts_bytes = encode_dod(header.ts_kind, &ts_slice)?;
    let val_bytes = header.codec.encode_values_with_workspace(&val_slice, ws)?;

    let ts_byte_len = u32::try_from(ts_bytes.len()).map_err(|_| Error::ResourceLimitExceeded {
        limit: "MAX_BLOCK_PAYLOAD_BYTES",
        actual: ts_bytes.len() as u64,
        max: u64::from(header.max_block_payload_bytes),
    })?;
    let val_byte_len =
        u32::try_from(val_bytes.len()).map_err(|_| Error::ResourceLimitExceeded {
            limit: "MAX_BLOCK_PAYLOAD_BYTES",
            actual: val_bytes.len() as u64,
            max: u64::from(header.max_block_payload_bytes),
        })?;
    let payload_len =
        ts_byte_len
            .checked_add(val_byte_len)
            .ok_or(Error::ResourceLimitExceeded {
                limit: "MAX_BLOCK_PAYLOAD_BYTES",
                actual: (ts_bytes.len() as u64).saturating_add(val_bytes.len() as u64),
                max: u64::from(header.max_block_payload_bytes),
            })?;
    if payload_len > header.max_block_payload_bytes {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_BLOCK_PAYLOAD_BYTES",
            actual: u64::from(payload_len),
            max: u64::from(header.max_block_payload_bytes),
        });
    }

    let mut payload_hasher = Crc32cHasher::new();
    payload_hasher.update(&ts_bytes);
    payload_hasher.update(&val_bytes);
    let payload_crc32c = payload_hasher.finalize();

    let summary = compute_zone_map(&val_slice);
    let min_ts = ts_slice[0];
    let max_ts = ts_slice[ts_slice.len() - 1];

    let mut hdr = BlockHeader {
        block_seq,
        count: samples.len() as u32,
        block_flags: summary.block_flags,
        reserved: 0,
        min_ts,
        max_ts,
        min_val_bits: summary.min_val_bits,
        max_val_bits: summary.max_val_bits,
        sum_bits: summary.sum_bits,
        ts_byte_len,
        val_byte_len,
        header_crc32c: 0,
        payload_crc32c,
    };
    let hdr_bytes = hdr.to_bytes_with_magic(STREAM_BLOCK_MAGIC);
    hdr.header_crc32c =
        u32::from_le_bytes([hdr_bytes[64], hdr_bytes[65], hdr_bytes[66], hdr_bytes[67]]);

    let mut block_hasher = Crc32cHasher::new();
    block_hasher.update(&hdr_bytes);
    block_hasher.update(&ts_bytes);
    block_hasher.update(&val_bytes);
    let block_crc32c = block_hasher.finalize();

    let mut frame = Vec::with_capacity(
        BLOCK_HEADER_BYTES + ts_bytes.len() + val_bytes.len() + BLOCK_FOOTER_BYTES,
    );
    frame.extend_from_slice(&hdr_bytes);
    frame.extend_from_slice(&ts_bytes);
    frame.extend_from_slice(&val_bytes);
    frame.extend_from_slice(&STREAM_COMMIT_MAGIC);
    frame.extend_from_slice(&block_crc32c.to_le_bytes());

    let entry = StreamIndexEntry::from_header(hdr, file_offset, block_crc32c);
    Ok((frame, entry, hdr))
}

fn serialize_stream_index(entries: &[StreamIndexEntry]) -> Result<(Vec<u8>, u32), Error> {
    let block_count = u32::try_from(entries.len()).map_err(|_| Error::ResourceLimitExceeded {
        limit: "MAX_STREAM_BLOCKS",
        actual: entries.len() as u64,
        max: u64::from(MAX_STREAM_BLOCKS),
    })?;
    let total_len_u64 = index_byte_len_for_blocks(block_count)?;
    let total_len = usize::try_from(total_len_u64).map_err(|_| Error::ResourceLimitExceeded {
        limit: "MAX_STREAM_INDEX_BYTES",
        actual: total_len_u64,
        max: u64::from(MAX_STREAM_INDEX_BYTES),
    })?;

    let mut buf = Vec::with_capacity(total_len);
    buf.extend_from_slice(&STREAM_INDEX_MAGIC);
    buf.extend_from_slice(&block_count.to_le_bytes());
    buf.extend_from_slice(&(STREAM_INDEX_ENTRY_BYTES as u32).to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    for entry in entries {
        buf.extend_from_slice(&entry.to_bytes());
    }
    let crc = crc32c(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());
    Ok((buf, crc))
}

/// Streaming encoder producing a sealed `CHIMPSF2` container over any `W: Write`.
///
/// Memory usage is bounded by `O(block_capacity + 72 * B)` (index bytes capped at
/// `33,554,396` B at `MAX_STREAM_BLOCKS`).
///
/// **Calling [`StreamEncoder::finish`] is mandatory.** Dropping `StreamEncoder` without
/// calling `finish()` discards pending samples and writes neither `SFI1` nor `SFE1`,
/// leaving an unsealed stream that fails closed (exit code `1`) on every reader.
#[must_use = "StreamEncoder must be sealed with finish() to write the SFI1 index and SFE1 footer"]
pub struct StreamEncoder<W: Write> {
    sink: W,
    header: StreamHeader,
    max_stream_bytes: u64,
    pending: Vec<SampleBits>,
    entries: Vec<StreamIndexEntry>,
    last_block_max_ts: Option<Timestamp>,
    current_offset: u64,
    samples_written: u64,
    payload_bytes_written: u64,
    poisoned: bool,
    workspace: SuffixIndexWorkspace,
}

impl<W: Write> StreamEncoder<W> {
    /// Creates a new `StreamEncoder` with the default `MAX_STREAM_BYTES` cap and writes
    /// the 32-byte `CHIMPSF2` header immediately.
    pub fn new(
        sink: W,
        ts_kind: TsKind,
        codec: StreamCodecId,
        block_capacity: u32,
    ) -> Result<Self, Error> {
        Self::with_max_stream_bytes(sink, ts_kind, codec, block_capacity, MAX_STREAM_BYTES)
    }

    /// Creates a new `StreamEncoder` enforcing a caller-specified `max_stream_bytes` cap
    /// (`MIN_STREAM_BYTES <= max_stream_bytes <= MAX_STREAM_BYTES`) and writes the 32-byte
    /// `CHIMPSF2` header immediately.
    pub fn with_max_stream_bytes(
        mut sink: W,
        ts_kind: TsKind,
        codec: StreamCodecId,
        block_capacity: u32,
        max_stream_bytes: u64,
    ) -> Result<Self, Error> {
        if max_stream_bytes < MIN_STREAM_BYTES {
            return Err(Error::InvalidArgument {
                detail: format!("max_stream_bytes must be >= {MIN_STREAM_BYTES}"),
            });
        }
        if max_stream_bytes > MAX_STREAM_BYTES {
            return Err(Error::ResourceLimitExceeded {
                limit: "MAX_STREAM_BYTES",
                actual: max_stream_bytes,
                max: MAX_STREAM_BYTES,
            });
        }
        let header = StreamHeader::new(ts_kind, codec, block_capacity)?;
        let hdr_bytes = header.to_bytes();
        sink.write_all(&hdr_bytes)?;
        Ok(Self {
            sink,
            header,
            max_stream_bytes,
            pending: Vec::with_capacity(block_capacity as usize),
            entries: Vec::new(),
            last_block_max_ts: None,
            current_offset: STREAM_HEADER_BYTES as u64,
            samples_written: 0,
            payload_bytes_written: 0,
            poisoned: false,
            workspace: SuffixIndexWorkspace::new(),
        })
    }

    pub fn header(&self) -> &StreamHeader {
        &self.header
    }

    pub fn max_stream_bytes(&self) -> u64 {
        self.max_stream_bytes
    }

    pub fn blocks_written(&self) -> u32 {
        self.entries.len() as u32
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn bytes_written(&self) -> u64 {
        self.current_offset
    }

    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Pushes a single sample, flushing a full block when `pending.len() == block_capacity`.
    pub fn push(&mut self, sample: SampleBits) -> Result<(), Error> {
        self.push_batch(std::slice::from_ref(&sample))
    }

    /// Validates all samples in `samples` atomically before mutating `pending` or writing
    /// any bytes to the sink.
    ///
    /// Enforces `TsKind` match, strict monotonicity within and across blocks, intra-block
    /// `MAX_TS_DELTA` (`i64::MAX`), and `MAX_STREAM_BLOCKS` / `MAX_STREAM_BYTES` bounds.
    /// On a validation error the encoder remains unpoisoned and the sink byte-identical.
    /// On any I/O error the encoder poisons itself (`Error::WriterPoisoned` on subsequent calls).
    pub fn push_batch(&mut self, samples: &[SampleBits]) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::WriterPoisoned);
        }
        if samples.is_empty() {
            return Ok(());
        }

        let ts_kind = self.header.ts_kind;
        for s in samples {
            if s.ts.kind() != ts_kind {
                return Err(Error::TimestampKindMismatch {
                    expected: ts_kind,
                    actual: s.ts.kind(),
                });
            }
        }

        let cap = self.header.block_capacity as usize;

        // Pass 1: validate ordering & intra-block delta bounds across pending + samples
        // without mutating self.pending or writing to self.sink.
        let mut prev_block_max = self.last_block_max_ts;
        let mut in_block_pos = self.pending.len();
        let mut in_block_prev = self.pending.last().map(|s| s.ts);

        for &s in samples {
            if in_block_pos == 0 {
                if let Some(pm) = prev_block_max {
                    if s.ts.cmp_same_kind(pm)? != Ordering::Greater {
                        return Err(Error::NonMonotonicTimestamp {
                            prev: pm,
                            current: s.ts,
                        });
                    }
                }
                in_block_prev = Some(s.ts);
                in_block_pos = 1;
            } else {
                let prev = in_block_prev.expect("non-empty block has previous timestamp");
                checked_intra_block_delta(prev, s.ts)?;
                in_block_prev = Some(s.ts);
                in_block_pos += 1;
            }

            if in_block_pos == cap {
                prev_block_max = in_block_prev;
                in_block_pos = 0;
                in_block_prev = None;
            }
        }

        // Pass 2: pre-encode every complete block that will be flushed by this call, plus check
        // projected stream block and byte limits before touching state or sink.
        let total_samples = self.pending.len() + samples.len();
        let full_blocks_to_emit = total_samples / cap;
        let rem_len = total_samples % cap;

        let blocks_after_flushes_u64 = (self.entries.len() as u64) + (full_blocks_to_emit as u64);
        let blocks_needed_at_finish = blocks_after_flushes_u64 + u64::from(rem_len > 0);
        if blocks_needed_at_finish > u64::from(MAX_STREAM_BLOCKS) {
            return Err(Error::ResourceLimitExceeded {
                limit: "MAX_STREAM_BLOCKS",
                actual: blocks_needed_at_finish,
                max: u64::from(MAX_STREAM_BLOCKS),
            });
        }

        let mut staged_frames: Vec<(Vec<u8>, StreamIndexEntry)> =
            Vec::with_capacity(full_blocks_to_emit);
        let mut running_offset = self.current_offset;
        let mut running_seq = self.entries.len() as u32;
        let mut sample_cursor: usize = 0;

        if full_blocks_to_emit > 0 {
            // First full block may combine self.pending with prefix of samples.
            let mut first_block = Vec::with_capacity(cap);
            first_block.extend_from_slice(&self.pending);
            let need_from_samples = cap - self.pending.len();
            first_block.extend_from_slice(&samples[..need_from_samples]);
            sample_cursor = need_from_samples;

            let (frame, entry, _hdr) = encode_stream_block_frame(
                &self.header,
                running_seq,
                running_offset,
                &first_block,
                &mut self.workspace,
            )?;
            running_offset = running_offset.checked_add(frame.len() as u64).ok_or(
                Error::ResourceLimitExceeded {
                    limit: "MAX_STREAM_BYTES",
                    actual: u64::MAX,
                    max: self.max_stream_bytes,
                },
            )?;
            running_seq += 1;
            staged_frames.push((frame, entry));

            while samples.len() - sample_cursor >= cap {
                let chunk = &samples[sample_cursor..sample_cursor + cap];
                sample_cursor += cap;
                let (frame, entry, _hdr) = encode_stream_block_frame(
                    &self.header,
                    running_seq,
                    running_offset,
                    chunk,
                    &mut self.workspace,
                )?;
                running_offset = running_offset.checked_add(frame.len() as u64).ok_or(
                    Error::ResourceLimitExceeded {
                        limit: "MAX_STREAM_BYTES",
                        actual: u64::MAX,
                        max: self.max_stream_bytes,
                    },
                )?;
                running_seq += 1;
                staged_frames.push((frame, entry));
            }
        }

        // Verify projected total sealed size stays within self.max_stream_bytes before writing.
        // When samples remain buffered in `pending` (`rem_len > 0`), reserve the analytical
        // worst-case tail block frame and its SFI1 index entry so `finish()` can never fail a
        // byte cap already accepted by `push`/`push_batch`.
        let index_bytes_at_finish = index_byte_len_for_blocks(blocks_needed_at_finish as u32)?;
        let worst_tail_frame_bytes = if rem_len > 0 {
            worst_block_frame_bytes(self.header.codec, rem_len as u32)?
        } else {
            0
        };
        let projected_total = running_offset
            .checked_add(worst_tail_frame_bytes)
            .and_then(|v| v.checked_add(index_bytes_at_finish))
            .and_then(|v| v.checked_add(STREAM_FOOTER_BYTES as u64))
            .ok_or(Error::ResourceLimitExceeded {
                limit: "MAX_STREAM_BYTES",
                actual: u64::MAX,
                max: self.max_stream_bytes,
            })?;
        if projected_total > self.max_stream_bytes {
            return Err(Error::ResourceLimitExceeded {
                limit: "MAX_STREAM_BYTES",
                actual: projected_total,
                max: self.max_stream_bytes,
            });
        }

        // Pass 3: write all staged frames to sink; poison immediately on any I/O error.
        for (frame, _) in &staged_frames {
            if let Err(io_err) = self.sink.write_all(frame) {
                self.poisoned = true;
                return Err(Error::Io(io_err));
            }
        }

        // Pass 4: commit in-memory state after sink writes succeeded.
        if full_blocks_to_emit > 0 {
            self.pending.clear();
            self.pending.extend_from_slice(&samples[sample_cursor..]);
            for (_, entry) in staged_frames {
                self.last_block_max_ts = Some(entry.max_ts);
                self.samples_written += u64::from(entry.count);
                self.payload_bytes_written +=
                    u64::from(entry.ts_byte_len) + u64::from(entry.val_byte_len);
                self.entries.push(entry);
            }
            self.current_offset = running_offset;
        } else {
            self.pending.extend_from_slice(samples);
        }

        Ok(())
    }

    /// Explicitly flushes any buffered pending samples as a complete `SFB1`/`END2` block.
    ///
    /// Returns `Ok(None)` when no samples are buffered. After `flush_block()`, the next
    /// pushed sample begins a fresh block so cross-block gaps exceeding `i64::MAX` are accepted.
    pub fn flush_block(&mut self) -> Result<Option<BlockHeader>, Error> {
        if self.poisoned {
            return Err(Error::WriterPoisoned);
        }
        if self.pending.is_empty() {
            return Ok(None);
        }

        let next_blocks = (self.entries.len() as u64) + 1;
        if next_blocks > u64::from(MAX_STREAM_BLOCKS) {
            return Err(Error::ResourceLimitExceeded {
                limit: "MAX_STREAM_BLOCKS",
                actual: next_blocks,
                max: u64::from(MAX_STREAM_BLOCKS),
            });
        }

        let block_seq = self.entries.len() as u32;
        let (frame, entry, hdr) = encode_stream_block_frame(
            &self.header,
            block_seq,
            self.current_offset,
            &self.pending,
            &mut self.workspace,
        )?;
        let next_offset = self.current_offset.checked_add(frame.len() as u64).ok_or(
            Error::ResourceLimitExceeded {
                limit: "MAX_STREAM_BYTES",
                actual: u64::MAX,
                max: self.max_stream_bytes,
            },
        )?;
        let index_bytes = index_byte_len_for_blocks(block_seq + 1)?;
        let projected_total = next_offset
            .checked_add(index_bytes)
            .and_then(|v| v.checked_add(STREAM_FOOTER_BYTES as u64))
            .ok_or(Error::ResourceLimitExceeded {
                limit: "MAX_STREAM_BYTES",
                actual: u64::MAX,
                max: self.max_stream_bytes,
            })?;
        if projected_total > self.max_stream_bytes {
            return Err(Error::ResourceLimitExceeded {
                limit: "MAX_STREAM_BYTES",
                actual: projected_total,
                max: self.max_stream_bytes,
            });
        }

        if let Err(io_err) = self.sink.write_all(&frame) {
            self.poisoned = true;
            return Err(Error::Io(io_err));
        }

        self.current_offset = next_offset;
        self.last_block_max_ts = Some(entry.max_ts);
        self.samples_written += u64::from(entry.count);
        self.payload_bytes_written += u64::from(entry.ts_byte_len) + u64::from(entry.val_byte_len);
        self.entries.push(entry);
        self.pending.clear();
        Ok(Some(hdr))
    }

    /// Flushes any remaining pending samples, writes the `SFI1` index and `SFE1` footer,
    /// flushes the underlying sink, and returns `(sink, StreamStats)`.
    pub fn finish(mut self) -> Result<(W, StreamStats), Error> {
        if self.poisoned {
            return Err(Error::WriterPoisoned);
        }
        let _ = self.flush_block()?;

        let index_offset = self.current_offset;
        let (index_bytes, index_crc32c) = serialize_stream_index(&self.entries)?;
        let index_byte_len =
            u32::try_from(index_bytes.len()).map_err(|_| Error::ResourceLimitExceeded {
                limit: "MAX_STREAM_INDEX_BYTES",
                actual: index_bytes.len() as u64,
                max: u64::from(MAX_STREAM_INDEX_BYTES),
            })?;

        let final_len = index_offset
            .checked_add(index_bytes.len() as u64)
            .and_then(|v| v.checked_add(STREAM_FOOTER_BYTES as u64))
            .ok_or(Error::ResourceLimitExceeded {
                limit: "MAX_STREAM_BYTES",
                actual: u64::MAX,
                max: self.max_stream_bytes,
            })?;
        if final_len > self.max_stream_bytes {
            return Err(Error::ResourceLimitExceeded {
                limit: "MAX_STREAM_BYTES",
                actual: final_len,
                max: self.max_stream_bytes,
            });
        }

        let footer = StreamFooter {
            block_count: self.entries.len() as u32,
            index_offset,
            index_byte_len,
            index_crc32c,
            stream_header_crc32c: self.header.header_crc32c,
            footer_crc32c: 0,
        };
        let footer_bytes = footer.to_bytes();

        if let Err(io_err) = self
            .sink
            .write_all(&index_bytes)
            .and_then(|()| self.sink.write_all(&footer_bytes))
            .and_then(|()| self.sink.flush())
        {
            self.poisoned = true;
            return Err(Error::Io(io_err));
        }

        let stats = StreamStats {
            file_bytes: final_len,
            blocks_written: self.entries.len() as u32,
            samples_written: self.samples_written,
            payload_bytes_written: self.payload_bytes_written,
            codec: self.header.codec,
            ts_kind: self.header.ts_kind,
        };
        Ok((self.sink, stats))
    }
}

const READ_CHUNK_LIMIT: usize = 65_536;

fn read_exact_or_truncated<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    base_offset: u64,
) -> Result<(), Error> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let end = filled.saturating_add(READ_CHUNK_LIMIT).min(buf.len());
        match reader.read(&mut buf[filled..end]) {
            Ok(0) => {
                return Err(Error::TruncatedStream {
                    bytes_consumed: base_offset.saturating_add(filled as u64),
                });
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(Error::TruncatedStream {
                    bytes_consumed: base_offset.saturating_add(filled as u64),
                });
            }
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(())
}

fn parse_and_validate_index_entries(
    sfi_buf: &[u8],
    header: &StreamHeader,
    footer: &StreamFooter,
) -> Result<Vec<StreamIndexEntry>, Error> {
    if sfi_buf.len() < STREAM_INDEX_OVERHEAD_BYTES {
        return Err(Error::InvalidStreamIndex {
            field: "length",
            detail: "stream index buffer shorter than 20 bytes",
        });
    }
    if sfi_buf[0..4] != STREAM_INDEX_MAGIC {
        return Err(Error::InvalidStreamIndex {
            field: "magic",
            detail: "expected ASCII magic SFI1",
        });
    }

    #[cfg(feature = "mutants")]
    let skip_index_verify =
        crate::mutants::is_active(crate::mutants::Mutant::D8StreamIndexSkipVerify);
    #[cfg(not(feature = "mutants"))]
    let skip_index_verify = false;

    // Validate CRC-32C immediately after magic check before reading semantic fields.
    let body_len = sfi_buf.len() - 4;
    let stored_crc = u32::from_le_bytes([
        sfi_buf[body_len],
        sfi_buf[body_len + 1],
        sfi_buf[body_len + 2],
        sfi_buf[body_len + 3],
    ]);
    let computed_crc = crc32c(&sfi_buf[..body_len]);
    if !skip_index_verify {
        if stored_crc != computed_crc {
            return Err(Error::StreamIndexChecksumMismatch {
                expected: stored_crc,
                actual: computed_crc,
            });
        }
        if stored_crc != footer.index_crc32c {
            return Err(Error::StreamIndexChecksumMismatch {
                expected: footer.index_crc32c,
                actual: stored_crc,
            });
        }
    }

    let sfi_block_count = u32::from_le_bytes([sfi_buf[4], sfi_buf[5], sfi_buf[6], sfi_buf[7]]);
    if sfi_block_count != footer.block_count {
        return Err(Error::InvalidStreamIndex {
            field: "block_count",
            detail: "SFI1 block_count disagrees with SFE1 footer",
        });
    }
    let entry_size = u32::from_le_bytes([sfi_buf[8], sfi_buf[9], sfi_buf[10], sfi_buf[11]]);
    if entry_size != STREAM_INDEX_ENTRY_BYTES as u32 {
        return Err(Error::InvalidStreamIndex {
            field: "entry_size",
            detail: "SFI1 entry_size must equal 72",
        });
    }
    let reserved = u32::from_le_bytes([sfi_buf[12], sfi_buf[13], sfi_buf[14], sfi_buf[15]]);
    if reserved != 0 {
        return Err(Error::InvalidStreamIndex {
            field: "reserved",
            detail: "SFI1 reserved field must equal 0",
        });
    }

    let mut entries = Vec::with_capacity(sfi_block_count as usize);
    let mut expected_offset: u64 = STREAM_HEADER_BYTES as u64;
    let mut prev_max_ts: Option<Timestamp> = None;
    let worst_val_fn = header.codec.worst_val_bytes_fn();

    for seq in 0..sfi_block_count {
        let base = STREAM_INDEX_HEADER_BYTES + (seq as usize) * STREAM_INDEX_ENTRY_BYTES;
        let e = &sfi_buf[base..base + STREAM_INDEX_ENTRY_BYTES];

        let block_seq = u32::from_le_bytes([e[0], e[1], e[2], e[3]]);
        if block_seq != seq {
            return Err(Error::InvalidStreamIndex {
                field: "block_seq",
                detail: "SFI1 entry block_seq out of sequence",
            });
        }
        let count = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
        if count == 0 || count > header.block_capacity {
            return Err(Error::InvalidStreamIndex {
                field: "count",
                detail: "SFI1 entry count must satisfy 1 <= count <= block_capacity",
            });
        }
        let block_flags = u16::from_le_bytes([e[8], e[9]]);
        if (block_flags & BLOCK_FLAGS_RESERVED_MASK) != 0 {
            return Err(Error::InvalidStreamIndex {
                field: "block_flags",
                detail: "SFI1 entry reserved block_flags bits must equal 0",
            });
        }
        let entry_reserved = u16::from_le_bytes([e[10], e[11]]);
        if entry_reserved != 0 {
            return Err(Error::InvalidStreamIndex {
                field: "reserved",
                detail: "SFI1 entry reserved field must equal 0",
            });
        }
        let ts_byte_len = u32::from_le_bytes([e[12], e[13], e[14], e[15]]);
        let val_byte_len = u32::from_le_bytes([e[16], e[17], e[18], e[19]]);
        let block_crc32c = u32::from_le_bytes([e[20], e[21], e[22], e[23]]);
        let file_offset =
            u64::from_le_bytes([e[24], e[25], e[26], e[27], e[28], e[29], e[30], e[31]]);
        if file_offset != expected_offset {
            return Err(Error::InvalidStreamIndex {
                field: "file_offset",
                detail: "SFI1 entry file_offset does not match contiguous frame offset",
            });
        }

        let min_ts_bits =
            u64::from_le_bytes([e[32], e[33], e[34], e[35], e[36], e[37], e[38], e[39]]);
        let max_ts_bits =
            u64::from_le_bytes([e[40], e[41], e[42], e[43], e[44], e[45], e[46], e[47]]);
        let min_ts = Timestamp::from_raw_bits(header.ts_kind, min_ts_bits);
        let max_ts = Timestamp::from_raw_bits(header.ts_kind, max_ts_bits);
        let ts_ord = min_ts.cmp_same_kind(max_ts)?;
        if count == 1 {
            if ts_ord != Ordering::Equal {
                return Err(Error::InvalidStreamIndex {
                    field: "min_ts/max_ts",
                    detail: "SFI1 entry min_ts must equal max_ts when count == 1",
                });
            }
        } else if ts_ord != Ordering::Less {
            return Err(Error::InvalidStreamIndex {
                field: "min_ts/max_ts",
                detail: "SFI1 entry min_ts must be strictly less than max_ts when count > 1",
            });
        }

        if let Some(prev_max) = prev_max_ts {
            if min_ts.cmp_same_kind(prev_max)? != Ordering::Greater {
                return Err(Error::NonMonotonicBlockTimestamp {
                    block_seq,
                    prev_max_ts: prev_max,
                    min_ts,
                    valid_blocks: seq,
                    committed_offset: file_offset,
                });
            }
        }

        let min_val_bits =
            u64::from_le_bytes([e[48], e[49], e[50], e[51], e[52], e[53], e[54], e[55]]);
        let max_val_bits =
            u64::from_le_bytes([e[56], e[57], e[58], e[59], e[60], e[61], e[62], e[63]]);
        let sum_bits = u64::from_le_bytes([e[64], e[65], e[66], e[67], e[68], e[69], e[70], e[71]]);

        if (block_flags & BLOCK_FLAG_ALL_NAN) != 0 {
            let non_nan_flags =
                BLOCK_FLAG_HAS_INF | BLOCK_FLAG_HAS_NEG_ZERO | BLOCK_FLAG_HAS_SUBNORMAL;
            if (block_flags & BLOCK_FLAG_HAS_NAN) == 0 || (block_flags & non_nan_flags) != 0 {
                return Err(Error::InvalidStreamIndex {
                    field: "block_flags",
                    detail: "SFI1 ALL_NAN entry requires HAS_NAN and forbids non-NaN flags",
                });
            }
            if min_val_bits != CANONICAL_QNAN_BITS
                || max_val_bits != CANONICAL_QNAN_BITS
                || sum_bits != CANONICAL_QNAN_BITS
            {
                return Err(Error::InvalidStreamIndex {
                    field: "min_val/max_val/sum",
                    detail: "SFI1 ALL_NAN entry must store canonical qNaN in min_val, max_val, sum",
                });
            }
        }

        let max_ts_bytes = worst_ts_bytes(count)?;
        let max_val_bytes = worst_val_fn(count)?;
        let total_payload = ts_byte_len.checked_add(val_byte_len);
        if ts_byte_len < 8
            || ts_byte_len > max_ts_bytes
            || val_byte_len < 8
            || val_byte_len > max_val_bytes
            || total_payload.is_none_or(|sum| sum > header.max_block_payload_bytes)
        {
            return Err(Error::PayloadLengthOutOfBounds {
                block_seq,
                count,
                ts_byte_len,
                val_byte_len,
                valid_blocks: seq,
                committed_offset: file_offset,
            });
        }

        expected_offset = expected_offset
            .checked_add(BLOCK_HEADER_BYTES as u64)
            .and_then(|v| v.checked_add(u64::from(ts_byte_len)))
            .and_then(|v| v.checked_add(u64::from(val_byte_len)))
            .and_then(|v| v.checked_add(BLOCK_FOOTER_BYTES as u64))
            .ok_or(Error::InvalidStreamIndex {
                field: "file_offset",
                detail: "SFI1 cumulative frame offset overflow",
            })?;

        prev_max_ts = Some(max_ts);
        entries.push(StreamIndexEntry {
            block_seq,
            count,
            block_flags,
            reserved: entry_reserved,
            ts_byte_len,
            val_byte_len,
            block_crc32c,
            file_offset,
            min_ts,
            max_ts,
            min_val_bits,
            max_val_bits,
            sum_bits,
        });
    }

    if expected_offset != footer.index_offset {
        return Err(Error::InvalidStreamIndex {
            field: "index_offset",
            detail: "SFI1 cumulative frame end does not match footer index_offset",
        });
    }

    Ok(entries)
}

fn verify_and_decode_block_frame(
    frame_buf: &[u8],
    header: &StreamHeader,
    expected_seq: u32,
    file_offset: u64,
    indexed_entry: Option<&StreamIndexEntry>,
    ws: &mut SuffixIndexWorkspace,
) -> Result<(BlockHeader, u32, Vec<SampleBits>), Error> {
    if frame_buf.len() < BLOCK_HEADER_BYTES + BLOCK_FOOTER_BYTES {
        return Err(Error::TruncatedStream {
            bytes_consumed: file_offset.saturating_add(frame_buf.len() as u64),
        });
    }
    let mut hdr_raw = [0u8; BLOCK_HEADER_BYTES];
    hdr_raw.copy_from_slice(&frame_buf[0..BLOCK_HEADER_BYTES]);

    let hdr = parse_block_header_with_magic(
        &hdr_raw,
        STREAM_BLOCK_MAGIC,
        header.ts_kind,
        header.block_capacity,
        header.max_block_payload_bytes,
        header.codec.worst_val_bytes_fn(),
    )
    .map_err(|e| e.with_open_context(expected_seq, file_offset))?;

    if hdr.block_seq != expected_seq {
        return Err(Error::BlockSeqMismatch {
            expected: expected_seq,
            actual: hdr.block_seq,
            valid_blocks: expected_seq,
            committed_offset: file_offset,
        });
    }

    let ts_len = hdr.ts_byte_len as usize;
    let val_len = hdr.val_byte_len as usize;
    let payload_len = ts_len
        .checked_add(val_len)
        .ok_or(Error::PayloadLengthOutOfBounds {
            block_seq: hdr.block_seq,
            count: hdr.count,
            ts_byte_len: hdr.ts_byte_len,
            val_byte_len: hdr.val_byte_len,
            valid_blocks: expected_seq,
            committed_offset: file_offset,
        })?;
    let expected_frame_len = BLOCK_HEADER_BYTES + payload_len + BLOCK_FOOTER_BYTES;
    if frame_buf.len() != expected_frame_len {
        return Err(Error::InvalidStreamIndex {
            field: "payload_len",
            detail: "SFB1 payload lengths disagree with indexed frame size",
        });
    }

    let payload = &frame_buf[BLOCK_HEADER_BYTES..BLOCK_HEADER_BYTES + payload_len];
    let footer = &frame_buf[BLOCK_HEADER_BYTES + payload_len..expected_frame_len];

    let actual_payload_crc = crc32c(payload);
    if actual_payload_crc != hdr.payload_crc32c {
        return Err(Error::PayloadChecksumMismatch {
            block_seq: hdr.block_seq,
            expected: hdr.payload_crc32c,
            actual: actual_payload_crc,
            valid_blocks: expected_seq,
            committed_offset: file_offset,
        });
    }

    let found_footer_magic = [footer[0], footer[1], footer[2], footer[3]];
    if found_footer_magic != STREAM_COMMIT_MAGIC {
        return Err(Error::InvalidFooterMagic {
            block_seq: hdr.block_seq,
            found: found_footer_magic,
            valid_blocks: expected_seq,
            committed_offset: file_offset,
        });
    }
    let stored_block_crc = u32::from_le_bytes([footer[4], footer[5], footer[6], footer[7]]);
    let mut block_hasher = Crc32cHasher::new();
    block_hasher.update(&hdr_raw);
    block_hasher.update(payload);
    let actual_block_crc = block_hasher.finalize();
    if actual_block_crc != stored_block_crc {
        return Err(Error::BlockChecksumMismatch {
            block_seq: hdr.block_seq,
            expected: stored_block_crc,
            actual: actual_block_crc,
            valid_blocks: expected_seq,
            committed_offset: file_offset,
        });
    }

    #[cfg(feature = "mutants")]
    let skip_index_verify =
        crate::mutants::is_active(crate::mutants::Mutant::D8StreamIndexSkipVerify);
    #[cfg(not(feature = "mutants"))]
    let skip_index_verify = false;

    if !skip_index_verify {
        if let Some(entry) = indexed_entry {
            if !entry.matches_block_frame(&hdr, stored_block_crc) {
                return Err(Error::InvalidStreamIndex {
                    field: "entry",
                    detail: "SFI1 index entry disagrees with decoded SFB1/END2 block frame",
                });
            }
        }
    }

    let ts_slice = &payload[0..ts_len];
    let val_slice = &payload[ts_len..payload_len];

    let timestamps = decode_dod(header.ts_kind, ts_slice, hdr.count)?;
    let values = header
        .codec
        .decode_values_with_workspace(val_slice, hdr.count, ws)?;

    if timestamps[0] != hdr.min_ts {
        return Err(Error::ZoneMapMismatch {
            block_seq: hdr.block_seq,
            field: "min_ts",
            valid_blocks: expected_seq,
            committed_offset: file_offset,
        });
    }
    if timestamps[timestamps.len() - 1] != hdr.max_ts {
        return Err(Error::ZoneMapMismatch {
            block_seq: hdr.block_seq,
            field: "max_ts",
            valid_blocks: expected_seq,
            committed_offset: file_offset,
        });
    }

    let summary = compute_zone_map(&values);
    if summary.block_flags != hdr.block_flags {
        return Err(Error::ZoneMapMismatch {
            block_seq: hdr.block_seq,
            field: "block_flags",
            valid_blocks: expected_seq,
            committed_offset: file_offset,
        });
    }
    if summary.min_val_bits != hdr.min_val_bits {
        return Err(Error::ZoneMapMismatch {
            block_seq: hdr.block_seq,
            field: "min_val_bits",
            valid_blocks: expected_seq,
            committed_offset: file_offset,
        });
    }
    if summary.max_val_bits != hdr.max_val_bits {
        return Err(Error::ZoneMapMismatch {
            block_seq: hdr.block_seq,
            field: "max_val_bits",
            valid_blocks: expected_seq,
            committed_offset: file_offset,
        });
    }
    if summary.sum_bits != hdr.sum_bits {
        return Err(Error::ZoneMapMismatch {
            block_seq: hdr.block_seq,
            field: "sum_bits",
            valid_blocks: expected_seq,
            committed_offset: file_offset,
        });
    }

    let mut samples = Vec::with_capacity(hdr.count as usize);
    for (ts, value_bits) in timestamps.into_iter().zip(values) {
        samples.push(SampleBits { ts, value_bits });
    }
    Ok((hdr, stored_block_crc, samples))
}

/// Seekable `CHIMPSF2` reader with O(1) three-read open, O(log B) timestamp range seek,
/// streaming cursor iteration, and zero-decode zone-map aggregation.
pub struct StreamReader<R: Read + Seek> {
    reader: R,
    header: StreamHeader,
    footer: StreamFooter,
    file_len: u64,
    entries: Vec<StreamIndexEntry>,
    ts_index: TimestampIndex,
    workspace: SuffixIndexWorkspace,
}

impl<R: Read + Seek> StreamReader<R> {
    /// Opens a seekable `CHIMPSF2` stream using exactly 3 reads (`StreamHeader`, `StreamFooter`,
    /// and `SFI1` index) without reading any block payload bytes.
    pub fn open(mut reader: R) -> Result<Self, Error> {
        let file_len = reader.seek(SeekFrom::End(0))?;
        if file_len > MAX_STREAM_BYTES {
            return Err(Error::ResourceLimitExceeded {
                limit: "MAX_STREAM_BYTES",
                actual: file_len,
                max: MAX_STREAM_BYTES,
            });
        }
        if file_len < STREAM_HEADER_BYTES as u64 {
            return Err(Error::TruncatedHeader { file_len });
        }
        if file_len < MIN_STREAM_BYTES {
            return Err(Error::TruncatedStream {
                bytes_consumed: file_len,
            });
        }

        // Read 1: 32-byte StreamHeader at offset 0.
        reader.seek(SeekFrom::Start(0))?;
        let mut hdr_buf = [0u8; STREAM_HEADER_BYTES];
        read_exact_or_truncated(&mut reader, &mut hdr_buf, 0)?;
        let header = parse_stream_header(&hdr_buf)?;

        // Read 2: 32-byte StreamFooter at EOF - 32.
        let footer_start = file_len - (STREAM_FOOTER_BYTES as u64);
        reader.seek(SeekFrom::Start(footer_start))?;
        let mut footer_buf = [0u8; STREAM_FOOTER_BYTES];
        read_exact_or_truncated(&mut reader, &mut footer_buf, footer_start)?;
        let footer = parse_stream_footer(&footer_buf)?;

        if footer.stream_header_crc32c != header.header_crc32c {
            return Err(Error::InvalidStreamFooter {
                field: "stream_header_crc32c",
                detail: "footer stream_header_crc32c disagrees with header CRC32C",
            });
        }

        // Cap block_count first and validate checked u64 offsets before any allocation.
        if footer.block_count > MAX_STREAM_BLOCKS {
            return Err(Error::ResourceLimitExceeded {
                limit: "MAX_STREAM_BLOCKS",
                actual: u64::from(footer.block_count),
                max: u64::from(MAX_STREAM_BLOCKS),
            });
        }
        let expected_index_bytes = index_byte_len_for_blocks(footer.block_count)?;
        if u64::from(footer.index_byte_len) != expected_index_bytes {
            return Err(Error::InvalidStreamFooter {
                field: "index_byte_len",
                detail: "footer index_byte_len does not match 20 + 72 * block_count",
            });
        }
        if footer.index_offset < (STREAM_HEADER_BYTES as u64)
            || footer.index_offset.checked_add(expected_index_bytes) != Some(footer_start)
        {
            return Err(Error::InvalidStreamFooter {
                field: "index_offset",
                detail: "footer index_offset + index_byte_len does not align with footer start",
            });
        }

        let alloc_len =
            usize::try_from(expected_index_bytes).map_err(|_| Error::ResourceLimitExceeded {
                limit: "MAX_STREAM_INDEX_BYTES",
                actual: expected_index_bytes,
                max: u64::from(MAX_STREAM_INDEX_BYTES),
            })?;

        // Read 3: SFI1 index buffer at footer.index_offset.
        reader.seek(SeekFrom::Start(footer.index_offset))?;
        let mut sfi_buf = vec![0u8; alloc_len];
        read_exact_or_truncated(&mut reader, &mut sfi_buf, footer.index_offset)?;
        let entries = parse_and_validate_index_entries(&sfi_buf, &header, &footer)?;

        let spans: Vec<TimestampSpan> = entries
            .iter()
            .map(|e| TimestampSpan {
                min_ts: e.min_ts,
                max_ts: e.max_ts,
                payload_bytes: u64::from(e.ts_byte_len) + u64::from(e.val_byte_len),
            })
            .collect();
        let ts_index = TimestampIndex::new(header.ts_kind, spans);

        Ok(Self {
            reader,
            header,
            footer,
            file_len,
            entries,
            ts_index,
            workspace: SuffixIndexWorkspace::new(),
        })
    }

    pub fn header(&self) -> &StreamHeader {
        &self.header
    }

    pub fn footer(&self) -> &StreamFooter {
        &self.footer
    }

    pub fn file_len(&self) -> u64 {
        self.file_len
    }

    pub fn entries(&self) -> &[StreamIndexEntry] {
        &self.entries
    }

    pub fn reader(&self) -> &R {
        &self.reader
    }

    pub fn reader_mut(&mut self) -> &mut R {
        &mut self.reader
    }

    pub fn into_inner(self) -> R {
        self.reader
    }

    /// Executes an inclusive `[start, end]` range query via O(log B) timestamp index seek.
    pub fn query_bits(
        &mut self,
        start: Timestamp,
        end: Timestamp,
    ) -> Result<(Vec<SampleBits>, QueryStats), Error> {
        let plan = self.ts_index.plan_range(start, end)?;
        let mut stats = QueryStats {
            blocks_total: self.entries.len() as u32,
            blocks_scanned: 0,
            blocks_pruned: plan.blocks_pruned,
            payload_bytes_read: 0,
            payload_bytes_skipped: plan.payload_bytes_skipped,
            samples_decoded: 0,
            samples_returned: 0,
        };
        let mut results = Vec::new();

        for idx in plan.lo..plan.hi {
            let entry = self.entries[idx];
            let payload_len = u64::from(entry.ts_byte_len) + u64::from(entry.val_byte_len);
            let decoded = self.read_and_decode_block(idx)?;
            stats.blocks_scanned += 1;
            stats.payload_bytes_read += payload_len;
            stats.samples_decoded += decoded.len() as u64;

            for sample in decoded {
                if sample.ts.cmp_same_kind(start)? != Ordering::Less
                    && sample.ts.cmp_same_kind(end)? != Ordering::Greater
                {
                    if results.len() >= MAX_QUERY_RESULT_SAMPLES {
                        return Err(Error::ResourceLimitExceeded {
                            limit: "MAX_QUERY_RESULT_SAMPLES",
                            actual: (results.len() as u64) + 1,
                            max: MAX_QUERY_RESULT_SAMPLES as u64,
                        });
                    }
                    results.push(sample);
                }
            }
        }

        stats.samples_returned = results.len() as u64;
        Ok((results, stats))
    }

    /// Returns a bounded-memory streaming cursor over all samples in `[start, end]`,
    /// decoding at most one block (`O(block_capacity)`) at a time.
    pub fn query_iter(
        &mut self,
        start: Timestamp,
        end: Timestamp,
    ) -> Result<StreamQueryIter<'_, R>, Error> {
        let plan = self.ts_index.plan_range(start, end)?;
        let stats = QueryStats {
            blocks_total: self.entries.len() as u32,
            blocks_scanned: 0,
            blocks_pruned: plan.blocks_pruned,
            payload_bytes_read: 0,
            payload_bytes_skipped: plan.payload_bytes_skipped,
            samples_decoded: 0,
            samples_returned: 0,
        };
        Ok(StreamQueryIter {
            reader: self,
            start,
            end,
            next_block_idx: plan.lo,
            end_block_idx: plan.hi,
            current_samples: Vec::new(),
            current_pos: 0,
            stats,
            failed: false,
        })
    }

    /// Computes exact min, max, sum, count, and flags over `[start, end]`.
    ///
    /// Interior blocks completely enclosed by `[start, end]` are folded directly from the
    /// CRC-verified `SFI1` zone map with zero payload reads; at most two boundary blocks
    /// are decoded.
    pub fn aggregate(&mut self, start: Timestamp, end: Timestamp) -> Result<RangeAggregate, Error> {
        let plan = self.ts_index.plan_range(start, end)?;
        let mut blocks_scanned: u32 = 0;
        let mut blocks_metadata_only: u32 = 0;
        let mut payload_bytes_read: u64 = 0;
        let mut payload_bytes_skipped: u64 = plan.payload_bytes_skipped;
        let mut segments: Vec<ZoneMapSegment> = Vec::with_capacity(plan.hi - plan.lo);

        for idx in plan.lo..plan.hi {
            let entry = self.entries[idx];
            let payload_len = u64::from(entry.ts_byte_len) + u64::from(entry.val_byte_len);

            let fully_enclosed = entry.min_ts.cmp_same_kind(start)? != Ordering::Less
                && entry.max_ts.cmp_same_kind(end)? != Ordering::Greater;
            if fully_enclosed {
                blocks_metadata_only += 1;
                payload_bytes_skipped += payload_len;
                segments.push(ZoneMapSegment {
                    count: u64::from(entry.count),
                    block_flags: entry.block_flags,
                    min_val_bits: entry.min_val_bits,
                    max_val_bits: entry.max_val_bits,
                    sum_bits: entry.sum_bits,
                });
            } else {
                let decoded = self.read_and_decode_block(idx)?;
                blocks_scanned += 1;
                payload_bytes_read += payload_len;

                let mut filtered_vals = Vec::new();
                for sample in decoded {
                    if sample.ts.cmp_same_kind(start)? != Ordering::Less
                        && sample.ts.cmp_same_kind(end)? != Ordering::Greater
                    {
                        filtered_vals.push(sample.value_bits);
                    }
                }
                if !filtered_vals.is_empty() {
                    let summary = compute_zone_map(&filtered_vals);
                    segments.push(ZoneMapSegment {
                        count: filtered_vals.len() as u64,
                        block_flags: summary.block_flags,
                        min_val_bits: summary.min_val_bits,
                        max_val_bits: summary.max_val_bits,
                        sum_bits: summary.sum_bits,
                    });
                }
            }
        }

        Ok(fold_zone_map_aggregate(
            &segments,
            self.entries.len() as u32,
            blocks_scanned,
            plan.blocks_pruned,
            blocks_metadata_only,
            payload_bytes_read,
            payload_bytes_skipped,
        ))
    }

    /// Audits every block in the stream: reads each `SFB1`/`END2` frame, validates all
    /// three CRCs, cross-checks every field against `SFI1`, decodes canonically, and
    /// confirms recomputed zone-map summaries match byte-for-byte.
    pub fn verify_all(&mut self) -> Result<StreamVerifyReport, Error> {
        let mut samples_verified: u64 = 0;
        let mut payload_bytes_verified: u64 = 0;

        for idx in 0..self.entries.len() {
            let entry = self.entries[idx];
            let decoded = self.read_and_decode_block(idx)?;
            samples_verified += decoded.len() as u64;
            payload_bytes_verified += u64::from(entry.ts_byte_len) + u64::from(entry.val_byte_len);
        }

        Ok(StreamVerifyReport {
            file_bytes: self.file_len,
            blocks_verified: self.entries.len() as u32,
            samples_verified,
            payload_bytes_verified,
            codec: self.header.codec,
            ts_kind: self.header.ts_kind,
        })
    }

    fn read_and_decode_block(&mut self, idx: usize) -> Result<Vec<SampleBits>, Error> {
        let entry = self.entries[idx];
        let frame_len_u64 = entry.frame_bytes();
        let frame_len =
            usize::try_from(frame_len_u64).map_err(|_| Error::ResourceLimitExceeded {
                limit: "MAX_BLOCK_PAYLOAD_BYTES",
                actual: frame_len_u64,
                max: u64::from(self.header.max_block_payload_bytes),
            })?;

        self.reader.seek(SeekFrom::Start(entry.file_offset))?;
        let mut frame_buf = vec![0u8; frame_len];
        read_exact_or_truncated(&mut self.reader, &mut frame_buf, entry.file_offset)?;

        let (_hdr, _crc, samples) = verify_and_decode_block_frame(
            &frame_buf,
            &self.header,
            entry.block_seq,
            entry.file_offset,
            Some(&entry),
            &mut self.workspace,
        )?;
        Ok(samples)
    }
}

/// Bounded-memory streaming iterator returned by [`StreamReader::query_iter`].
pub struct StreamQueryIter<'a, R: Read + Seek> {
    reader: &'a mut StreamReader<R>,
    start: Timestamp,
    end: Timestamp,
    next_block_idx: usize,
    end_block_idx: usize,
    current_samples: Vec<SampleBits>,
    current_pos: usize,
    stats: QueryStats,
    failed: bool,
}

impl<R: Read + Seek> StreamQueryIter<'_, R> {
    pub fn stats(&self) -> QueryStats {
        self.stats
    }
}

impl<R: Read + Seek> Iterator for StreamQueryIter<'_, R> {
    type Item = Result<SampleBits, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        loop {
            while self.current_pos < self.current_samples.len() {
                let sample = self.current_samples[self.current_pos];
                self.current_pos += 1;
                let ge_start = match sample.ts.cmp_same_kind(self.start) {
                    Ok(ord) => ord != Ordering::Less,
                    Err(e) => {
                        self.failed = true;
                        return Some(Err(e));
                    }
                };
                let le_end = match sample.ts.cmp_same_kind(self.end) {
                    Ok(ord) => ord != Ordering::Greater,
                    Err(e) => {
                        self.failed = true;
                        return Some(Err(e));
                    }
                };
                if ge_start && le_end {
                    self.stats.samples_returned += 1;
                    return Some(Ok(sample));
                }
            }

            if self.next_block_idx >= self.end_block_idx {
                return None;
            }
            let idx = self.next_block_idx;
            self.next_block_idx += 1;
            let entry = self.reader.entries[idx];
            let payload_len = u64::from(entry.ts_byte_len) + u64::from(entry.val_byte_len);

            match self.reader.read_and_decode_block(idx) {
                Ok(decoded) => {
                    self.stats.blocks_scanned += 1;
                    self.stats.payload_bytes_read += payload_len;
                    self.stats.samples_decoded += decoded.len() as u64;
                    self.current_samples = decoded;
                    self.current_pos = 0;
                }
                Err(e) => {
                    self.failed = true;
                    return Some(Err(e));
                }
            }
        }
    }
}

/// Forward-only (`Read` without `Seek`) pipe-compatible `CHIMPSF2` stream decoder.
///
/// Memory usage is bounded by `O(block_capacity + 72 * B)` (capped at `33,554,396` B
/// for observed index entries at `MAX_STREAM_BLOCKS`). Validates every block's CRCs,
/// canonical decoding, and zone map as it arrives, then verifies `SFI1`, `SFE1`, and
/// exact EOF before returning `Ok(None)`.
pub struct StreamDecoder<R: Read> {
    reader: R,
    header: StreamHeader,
    max_stream_bytes: u64,
    bytes_consumed: u64,
    observed: Vec<StreamIndexEntry>,
    prev_max_ts: Option<Timestamp>,
    samples_verified: u64,
    payload_bytes_verified: u64,
    finished: bool,
    report: Option<StreamVerifyReport>,
    workspace: SuffixIndexWorkspace,
}

impl<R: Read> StreamDecoder<R> {
    pub fn new(reader: R) -> Result<Self, Error> {
        Self::with_max_stream_bytes(reader, MAX_STREAM_BYTES)
    }

    pub fn with_max_stream_bytes(mut reader: R, max_stream_bytes: u64) -> Result<Self, Error> {
        if max_stream_bytes < MIN_STREAM_BYTES {
            return Err(Error::InvalidArgument {
                detail: format!("max_stream_bytes must be >= {MIN_STREAM_BYTES}"),
            });
        }
        if max_stream_bytes > MAX_STREAM_BYTES {
            return Err(Error::ResourceLimitExceeded {
                limit: "MAX_STREAM_BYTES",
                actual: max_stream_bytes,
                max: MAX_STREAM_BYTES,
            });
        }

        let mut hdr_buf = [0u8; STREAM_HEADER_BYTES];
        let mut bytes_consumed = 0u64;
        read_exact_bounded(
            &mut reader,
            &mut hdr_buf,
            &mut bytes_consumed,
            max_stream_bytes,
        )?;
        let header = parse_stream_header(&hdr_buf)?;

        Ok(Self {
            reader,
            header,
            max_stream_bytes,
            bytes_consumed,
            observed: Vec::new(),
            prev_max_ts: None,
            samples_verified: 0,
            payload_bytes_verified: 0,
            finished: false,
            report: None,
            workspace: SuffixIndexWorkspace::new(),
        })
    }

    pub fn header(&self) -> &StreamHeader {
        &self.header
    }

    pub fn bytes_consumed(&self) -> u64 {
        self.bytes_consumed
    }

    pub fn report(&self) -> Option<StreamVerifyReport> {
        self.report
    }

    pub fn into_inner(self) -> R {
        self.reader
    }

    /// Reads, verifies, and decodes the next `SFB1` block frame, or validates the trailing
    /// `SFI1` index, `SFE1` footer, and exact EOF and returns `Ok(None)`.
    pub fn next_block(&mut self) -> Result<Option<(BlockHeader, Vec<SampleBits>)>, Error> {
        if self.finished {
            return Ok(None);
        }

        let tag_offset = self.bytes_consumed;
        let mut tag = [0u8; 4];
        read_exact_bounded(
            &mut self.reader,
            &mut tag,
            &mut self.bytes_consumed,
            self.max_stream_bytes,
        )?;

        if tag == STREAM_BLOCK_MAGIC {
            if self.observed.len() >= (MAX_STREAM_BLOCKS as usize) {
                return Err(Error::ResourceLimitExceeded {
                    limit: "MAX_STREAM_BLOCKS",
                    actual: (self.observed.len() as u64) + 1,
                    max: u64::from(MAX_STREAM_BLOCKS),
                });
            }

            let mut hdr_buf = [0u8; BLOCK_HEADER_BYTES];
            hdr_buf[0..4].copy_from_slice(&tag);
            read_exact_bounded(
                &mut self.reader,
                &mut hdr_buf[4..],
                &mut self.bytes_consumed,
                self.max_stream_bytes,
            )?;

            let expected_seq = self.observed.len() as u32;
            let parsed_hdr = parse_block_header_with_magic(
                &hdr_buf,
                STREAM_BLOCK_MAGIC,
                self.header.ts_kind,
                self.header.block_capacity,
                self.header.max_block_payload_bytes,
                self.header.codec.worst_val_bytes_fn(),
            )
            .map_err(|e| e.with_open_context(expected_seq, tag_offset))?;

            if parsed_hdr.block_seq != expected_seq {
                return Err(Error::BlockSeqMismatch {
                    expected: expected_seq,
                    actual: parsed_hdr.block_seq,
                    valid_blocks: expected_seq,
                    committed_offset: tag_offset,
                });
            }
            if let Some(prev_max) = self.prev_max_ts {
                if parsed_hdr.min_ts.cmp_same_kind(prev_max)? != Ordering::Greater {
                    return Err(Error::NonMonotonicBlockTimestamp {
                        block_seq: parsed_hdr.block_seq,
                        prev_max_ts: prev_max,
                        min_ts: parsed_hdr.min_ts,
                        valid_blocks: expected_seq,
                        committed_offset: tag_offset,
                    });
                }
            }

            let payload_len_u64 =
                u64::from(parsed_hdr.ts_byte_len) + u64::from(parsed_hdr.val_byte_len);
            let rest_len_u64 = payload_len_u64 + (BLOCK_FOOTER_BYTES as u64);
            let projected = self.bytes_consumed.checked_add(rest_len_u64).ok_or(
                Error::ResourceLimitExceeded {
                    limit: "MAX_STREAM_BYTES",
                    actual: u64::MAX,
                    max: self.max_stream_bytes,
                },
            )?;
            if projected > self.max_stream_bytes {
                return Err(Error::ResourceLimitExceeded {
                    limit: "MAX_STREAM_BYTES",
                    actual: projected,
                    max: self.max_stream_bytes,
                });
            }

            let rest_len =
                usize::try_from(rest_len_u64).map_err(|_| Error::ResourceLimitExceeded {
                    limit: "MAX_BLOCK_PAYLOAD_BYTES",
                    actual: rest_len_u64,
                    max: u64::from(self.header.max_block_payload_bytes),
                })?;
            let mut frame_buf =
                Vec::with_capacity(BLOCK_HEADER_BYTES + rest_len.min(READ_CHUNK_LIMIT));
            frame_buf.extend_from_slice(&hdr_buf);
            append_exact_bounded(
                &mut self.reader,
                &mut frame_buf,
                rest_len,
                &mut self.bytes_consumed,
                self.max_stream_bytes,
            )?;

            let (hdr, block_crc32c, samples) = verify_and_decode_block_frame(
                &frame_buf,
                &self.header,
                expected_seq,
                tag_offset,
                None,
                &mut self.workspace,
            )?;

            let entry = StreamIndexEntry::from_header(hdr, tag_offset, block_crc32c);
            self.prev_max_ts = Some(hdr.max_ts);
            self.samples_verified += u64::from(hdr.count);
            self.payload_bytes_verified += payload_len_u64;
            self.observed.push(entry);
            return Ok(Some((hdr, samples)));
        }

        if tag == STREAM_INDEX_MAGIC {
            let index_offset = tag_offset;
            let observed_count = self.observed.len() as u32;
            let expected_index_bytes = index_byte_len_for_blocks(observed_count)?;
            let alloc_len = usize::try_from(expected_index_bytes).map_err(|_| {
                Error::ResourceLimitExceeded {
                    limit: "MAX_STREAM_INDEX_BYTES",
                    actual: expected_index_bytes,
                    max: u64::from(MAX_STREAM_INDEX_BYTES),
                }
            })?;

            // Read remaining 12 bytes of SFI1 header first to inspect block_count safely.
            let mut sfi_hdr_rest = [0u8; STREAM_INDEX_HEADER_BYTES - 4];
            read_exact_bounded(
                &mut self.reader,
                &mut sfi_hdr_rest,
                &mut self.bytes_consumed,
                self.max_stream_bytes,
            )?;

            let sfi_block_count = u32::from_le_bytes([
                sfi_hdr_rest[0],
                sfi_hdr_rest[1],
                sfi_hdr_rest[2],
                sfi_hdr_rest[3],
            ]);
            if sfi_block_count != observed_count {
                return Err(Error::InvalidStreamIndex {
                    field: "block_count",
                    detail: "SFI1 block_count disagrees with observed stream blocks",
                });
            }

            let remaining_index_len = alloc_len - STREAM_INDEX_HEADER_BYTES;
            let projected = self
                .bytes_consumed
                .checked_add(remaining_index_len as u64)
                .ok_or(Error::ResourceLimitExceeded {
                    limit: "MAX_STREAM_BYTES",
                    actual: u64::MAX,
                    max: self.max_stream_bytes,
                })?;
            if projected > self.max_stream_bytes {
                return Err(Error::ResourceLimitExceeded {
                    limit: "MAX_STREAM_BYTES",
                    actual: projected,
                    max: self.max_stream_bytes,
                });
            }

            let mut sfi_buf = Vec::with_capacity(
                STREAM_INDEX_HEADER_BYTES + remaining_index_len.min(READ_CHUNK_LIMIT),
            );
            sfi_buf.extend_from_slice(&tag);
            sfi_buf.extend_from_slice(&sfi_hdr_rest);
            append_exact_bounded(
                &mut self.reader,
                &mut sfi_buf,
                remaining_index_len,
                &mut self.bytes_consumed,
                self.max_stream_bytes,
            )?;

            #[cfg(feature = "mutants")]
            let skip_index_verify =
                crate::mutants::is_active(crate::mutants::Mutant::D8StreamIndexSkipVerify);
            #[cfg(not(feature = "mutants"))]
            let skip_index_verify = false;

            // Check index CRC immediately after magic (before semantic fields).
            let body_len = alloc_len - 4;
            let stored_index_crc = u32::from_le_bytes([
                sfi_buf[body_len],
                sfi_buf[body_len + 1],
                sfi_buf[body_len + 2],
                sfi_buf[body_len + 3],
            ]);
            let computed_index_crc = crc32c(&sfi_buf[..body_len]);
            if !skip_index_verify {
                if stored_index_crc != computed_index_crc {
                    return Err(Error::StreamIndexChecksumMismatch {
                        expected: stored_index_crc,
                        actual: computed_index_crc,
                    });
                }

                let (expected_sfi_buf, expected_sfi_crc) = serialize_stream_index(&self.observed)?;
                if sfi_buf != expected_sfi_buf || stored_index_crc != expected_sfi_crc {
                    return Err(Error::InvalidStreamIndex {
                        field: "entries",
                        detail: "SFI1 index bytes disagree with observed stream blocks",
                    });
                }
            }

            // Read and validate SFE1 footer.
            let mut footer_buf = [0u8; STREAM_FOOTER_BYTES];
            read_exact_bounded(
                &mut self.reader,
                &mut footer_buf,
                &mut self.bytes_consumed,
                self.max_stream_bytes,
            )?;
            let footer = parse_stream_footer(&footer_buf)?;
            if footer.stream_header_crc32c != self.header.header_crc32c {
                return Err(Error::InvalidStreamFooter {
                    field: "stream_header_crc32c",
                    detail: "footer stream_header_crc32c disagrees with header CRC32C",
                });
            }
            if footer.block_count != observed_count {
                return Err(Error::InvalidStreamFooter {
                    field: "block_count",
                    detail: "footer block_count disagrees with observed blocks",
                });
            }
            if footer.index_offset != index_offset {
                return Err(Error::InvalidStreamFooter {
                    field: "index_offset",
                    detail: "footer index_offset disagrees with observed SFI1 offset",
                });
            }
            if u64::from(footer.index_byte_len) != expected_index_bytes {
                return Err(Error::InvalidStreamFooter {
                    field: "index_byte_len",
                    detail: "footer index_byte_len disagrees with observed SFI1 length",
                });
            }
            if !skip_index_verify && footer.index_crc32c != stored_index_crc {
                return Err(Error::StreamIndexChecksumMismatch {
                    expected: footer.index_crc32c,
                    actual: stored_index_crc,
                });
            }

            // Probe 1 extra byte to enforce exact EOF (trailing garbage fails closed exit 1).
            let mut probe = [0u8; 1];
            loop {
                match self.reader.read(&mut probe) {
                    Ok(0) => break,
                    Ok(_) => {
                        return Err(Error::InvalidStreamFooter {
                            field: "eof",
                            detail: "trailing bytes after SFE1 stream footer",
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(Error::Io(e)),
                }
            }

            self.finished = true;
            self.report = Some(StreamVerifyReport {
                file_bytes: self.bytes_consumed,
                blocks_verified: observed_count,
                samples_verified: self.samples_verified,
                payload_bytes_verified: self.payload_bytes_verified,
                codec: self.header.codec,
                ts_kind: self.header.ts_kind,
            });
            return Ok(None);
        }

        Err(Error::InvalidBlockMagic {
            valid_blocks: self.observed.len() as u32,
            committed_offset: tag_offset,
            found: tag,
        })
    }

    /// Consumes and verifies all remaining blocks, index, footer, and exact EOF, collecting
    /// all decoded samples up to `MAX_QUERY_RESULT_SAMPLES`.
    pub fn decode_all(mut self) -> Result<(Vec<SampleBits>, StreamVerifyReport), Error> {
        let mut out = Vec::new();
        while let Some((_hdr, block_samples)) = self.next_block()? {
            if out.len().saturating_add(block_samples.len()) > MAX_QUERY_RESULT_SAMPLES {
                return Err(Error::ResourceLimitExceeded {
                    limit: "MAX_QUERY_RESULT_SAMPLES",
                    actual: (out.len() as u64).saturating_add(block_samples.len() as u64),
                    max: MAX_QUERY_RESULT_SAMPLES as u64,
                });
            }
            out.extend(block_samples);
        }
        let report = self.report.expect("finished decoder populates report");
        Ok((out, report))
    }

    /// Consumes and verifies the entire stream without retaining decoded samples in memory.
    pub fn verify_all(mut self) -> Result<StreamVerifyReport, Error> {
        while self.next_block()?.is_some() {}
        Ok(self.report.expect("finished decoder populates report"))
    }
}

fn read_exact_bounded<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    bytes_consumed: &mut u64,
    max_stream_bytes: u64,
) -> Result<(), Error> {
    let projected =
        bytes_consumed
            .checked_add(buf.len() as u64)
            .ok_or(Error::ResourceLimitExceeded {
                limit: "MAX_STREAM_BYTES",
                actual: u64::MAX,
                max: max_stream_bytes,
            })?;
    if projected > max_stream_bytes {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_STREAM_BYTES",
            actual: projected,
            max: max_stream_bytes,
        });
    }

    let mut filled = 0usize;
    while filled < buf.len() {
        let end = filled.saturating_add(READ_CHUNK_LIMIT).min(buf.len());
        match reader.read(&mut buf[filled..end]) {
            Ok(0) => {
                return Err(Error::TruncatedStream {
                    bytes_consumed: *bytes_consumed,
                });
            }
            Ok(n) => {
                filled += n;
                *bytes_consumed += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(Error::TruncatedStream {
                    bytes_consumed: *bytes_consumed,
                });
            }
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(())
}

fn append_exact_bounded<R: Read>(
    reader: &mut R,
    out: &mut Vec<u8>,
    len: usize,
    bytes_consumed: &mut u64,
    max_stream_bytes: u64,
) -> Result<(), Error> {
    let projected = bytes_consumed
        .checked_add(len as u64)
        .ok_or(Error::ResourceLimitExceeded {
            limit: "MAX_STREAM_BYTES",
            actual: u64::MAX,
            max: max_stream_bytes,
        })?;
    if projected > max_stream_bytes {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_STREAM_BYTES",
            actual: projected,
            max: max_stream_bytes,
        });
    }

    let mut remaining = len;
    let mut chunk = vec![0u8; remaining.min(READ_CHUNK_LIMIT)];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        match reader.read(&mut chunk[..want]) {
            Ok(0) => {
                return Err(Error::TruncatedStream {
                    bytes_consumed: *bytes_consumed,
                });
            }
            Ok(n) => {
                out.extend_from_slice(&chunk[..n]);
                *bytes_consumed += n as u64;
                remaining -= n;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(Error::TruncatedStream {
                    bytes_consumed: *bytes_consumed,
                });
            }
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TailCapturingSink {
        bytes_written: u64,
        tail: [u8; STREAM_FOOTER_BYTES],
    }

    impl TailCapturingSink {
        fn new() -> Self {
            Self {
                bytes_written: 0,
                tail: [0u8; STREAM_FOOTER_BYTES],
            }
        }
    }

    impl Write for TailCapturingSink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let n = buf.len();
            if n >= STREAM_FOOTER_BYTES {
                self.tail.copy_from_slice(&buf[n - STREAM_FOOTER_BYTES..n]);
            } else if n > 0 {
                self.tail.copy_within(n..STREAM_FOOTER_BYTES, 0);
                self.tail[STREAM_FOOTER_BYTES - n..].copy_from_slice(buf);
            }
            self.bytes_written += n as u64;
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn stream_encoder_default_max_stream_bytes_boundary_chimp128_and_gorilla() {
        // Directly exercises `StreamEncoder::new` at the literal `MAX_STREAM_BYTES` (256 MiB)
        // boundary for both Chimp128 (capacity 65,536) and Gorilla (capacity 4,096) by advancing
        // `current_offset` near 256 MiB, pushing 1-by-1 across a full block into a pending tail
        // until `ResourceLimitExceeded`, and proving `finish()` seals cleanly with a valid footer.
        let cases = [
            (StreamCodecId::Chimp128, MAX_BLOCK_SAMPLES, 1_500_000u64),
            (StreamCodecId::Gorilla, 4_096u32, 120_000u64),
        ];

        for (codec, block_cap, headroom) in cases {
            let mut enc =
                StreamEncoder::new(TailCapturingSink::new(), TsKind::I64, codec, block_cap)
                    .expect("create default encoder");
            assert_eq!(enc.max_stream_bytes(), MAX_STREAM_BYTES);
            let header_crc = enc.header().header_crc32c;

            // Simulate prior committed blocks bringing the stream close to MAX_STREAM_BYTES.
            let simulated_prior = MAX_STREAM_BYTES - headroom - (STREAM_HEADER_BYTES as u64);
            enc.current_offset += simulated_prior;
            enc.sink.bytes_written += simulated_prior;

            let mut state = 0x5151_A2A2_0000_0001u64 ^ u64::from(block_cap);
            let mut ts = 1_000i64;
            let mut accepted: u64 = 0;

            loop {
                state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                let val = z ^ (z >> 31);
                ts += 10;

                match enc.push(SampleBits {
                    ts: Timestamp::I64(ts),
                    value_bits: val,
                }) {
                    Ok(()) => accepted += 1,
                    Err(err) => {
                        assert!(matches!(
                            err,
                            Error::ResourceLimitExceeded {
                                limit: "MAX_STREAM_BYTES",
                                actual,
                                max,
                            } if actual > max && max == MAX_STREAM_BYTES
                        ));
                        assert_eq!(err.exit_code(), 2);
                        assert!(!enc.is_poisoned());
                        break;
                    }
                }
            }

            assert!(enc.blocks_written() >= 1 && enc.pending_len() > 0);
            let expected_blocks = enc.blocks_written() + 1;
            let (sink, stats) = enc
                .finish()
                .expect("finish must seal pending tail at MAX_STREAM_BYTES");
            assert_eq!(stats.file_bytes, sink.bytes_written);
            assert!(stats.file_bytes <= MAX_STREAM_BYTES);
            assert_eq!(stats.blocks_written, expected_blocks);
            assert_eq!(stats.samples_written, accepted);

            let footer = parse_stream_footer(&sink.tail).expect("valid SFE1 footer");
            assert_eq!(footer.block_count, expected_blocks);
            assert_eq!(footer.stream_header_crc32c, header_crc);
            assert_eq!(
                footer.index_offset + u64::from(footer.index_byte_len),
                stats.file_bytes - (STREAM_FOOTER_BYTES as u64)
            );
        }
    }
}
