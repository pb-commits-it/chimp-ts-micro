//! Independent byte-at-a-time scalar reference implementations for differential equivalence
//! testing and scalar-vs-fast-path throughput benchmarking.
//!
//! Uses zero shared bit-packer, CRC-32C, lookup-table, or reusable-workspace code from the
//! production fast path.

use crate::error::Error;
use crate::format::{Timestamp, TsKind, MAX_BLOCK_SAMPLES, MAX_TS_DELTA};

const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

const SCALAR_CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Independent byte-at-a-time scalar CRC-32C (Castagnoli) reference.
pub fn crc32c_scalar(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ SCALAR_CRC32C_TABLE[idx];
    }
    !crc
}

/// Independent byte-loop MSB-first bit writer used strictly by scalar reference codecs and unit tests.
pub(crate) struct BitWriterScalar {
    buf: Vec<u8>,
    current_byte: u8,
    bit_pos: u8,
}

impl BitWriterScalar {
    pub(crate) fn with_capacity(bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(bytes),
            current_byte: 0,
            bit_pos: 0,
        }
    }

    pub(crate) fn write_bit(&mut self, bit: bool) {
        if bit {
            self.current_byte |= 1u8 << (7 - self.bit_pos);
        }
        self.bit_pos += 1;
        if self.bit_pos == 8 {
            self.buf.push(self.current_byte);
            self.current_byte = 0;
            self.bit_pos = 0;
        }
    }

    pub(crate) fn write_bits(&mut self, value: u64, mut nbits: u8) {
        debug_assert!(nbits <= 64);
        while nbits > 0 {
            let free = 8 - self.bit_pos;
            let take = nbits.min(free);
            let shift = nbits - take;
            let mask = if take == 8 {
                0xFFu64
            } else {
                (1u64 << take) - 1
            };
            let chunk = ((value >> shift) & mask) as u8;
            self.current_byte |= chunk << (free - take);
            self.bit_pos += take;
            nbits -= take;
            if self.bit_pos == 8 {
                self.buf.push(self.current_byte);
                self.current_byte = 0;
                self.bit_pos = 0;
            }
        }
    }

    pub(crate) fn write_aligned_byte(&mut self, byte: u8) {
        debug_assert_eq!(self.bit_pos, 0);
        self.buf.push(byte);
    }

    pub(crate) fn finish(mut self) -> Vec<u8> {
        if self.bit_pos > 0 {
            self.buf.push(self.current_byte);
        }
        self.buf
    }
}

/// Independent byte-loop MSB-first bit reader used strictly by scalar reference codecs and unit tests.
pub(crate) struct BitReaderScalar<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_pos: u8,
}

impl<'a> BitReaderScalar<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_pos: 0,
        }
    }

    #[inline]
    fn remaining_bits(&self) -> usize {
        (self.data.len() - self.byte_pos)
            .saturating_mul(8)
            .saturating_sub(self.bit_pos as usize)
    }

    pub(crate) fn read_bit(&mut self) -> Result<bool, Error> {
        if self.byte_pos >= self.data.len() {
            return Err(Error::UnexpectedEof);
        }
        let bit = ((self.data[self.byte_pos] >> (7 - self.bit_pos)) & 1) != 0;
        self.bit_pos += 1;
        if self.bit_pos == 8 {
            self.byte_pos += 1;
            self.bit_pos = 0;
        }
        Ok(bit)
    }

    pub(crate) fn read_bits(&mut self, mut nbits: u8) -> Result<u64, Error> {
        debug_assert!(nbits <= 64);
        if (nbits as usize) > self.remaining_bits() {
            return Err(Error::UnexpectedEof);
        }
        let mut out = 0u64;
        while nbits > 0 {
            let avail = 8 - self.bit_pos;
            let take = nbits.min(avail);
            let shift = avail - take;
            let mask = if take == 8 { 0xFFu8 } else { (1u8 << take) - 1 };
            let chunk = (self.data[self.byte_pos] >> shift) & mask;
            out = (out << take) | (chunk as u64);
            self.bit_pos += take;
            if self.bit_pos == 8 {
                self.byte_pos += 1;
                self.bit_pos = 0;
            }
            nbits -= take;
        }
        Ok(out)
    }

    pub(crate) fn read_aligned_byte(&mut self) -> Result<u8, Error> {
        debug_assert_eq!(self.bit_pos, 0);
        if self.byte_pos >= self.data.len() {
            return Err(Error::UnexpectedEof);
        }
        let b = self.data[self.byte_pos];
        self.byte_pos += 1;
        Ok(b)
    }

    pub(crate) fn finish_canonical(&mut self) -> Result<(), Error> {
        if self.bit_pos > 0 {
            let rem = 8 - self.bit_pos;
            let pad_mask = (1u8 << rem) - 1;
            if (self.data[self.byte_pos] & pad_mask) != 0 {
                return Err(Error::NonZeroPaddingBits);
            }
            self.byte_pos += 1;
            self.bit_pos = 0;
        }
        if self.byte_pos != self.data.len() {
            return Err(Error::NonCanonicalEncoding {
                detail: "trailing bytes after canonical bitstream",
            });
        }
        Ok(())
    }
}

#[inline]
fn sign_extend(raw: u64, bits: u8) -> i64 {
    let shift = 64 - bits;
    ((raw << shift) as i64) >> shift
}

fn step_delta_scalar(kind: TsKind, prev: Timestamp, cur: Timestamp) -> Result<u64, Error> {
    if prev.kind() != kind {
        return Err(Error::TimestampKindMismatch {
            expected: kind,
            actual: prev.kind(),
        });
    }
    if cur.kind() != kind {
        return Err(Error::TimestampKindMismatch {
            expected: kind,
            actual: cur.kind(),
        });
    }
    match (prev, cur) {
        (Timestamp::I64(p), Timestamp::I64(c)) => {
            if c <= p {
                return Err(Error::NonMonotonicTimestamp { prev, current: cur });
            }
            let diff = c.abs_diff(p);
            if diff > MAX_TS_DELTA {
                return Err(Error::DeltaOutOfRange { prev, current: cur });
            }
            Ok(diff)
        }
        (Timestamp::U64(p), Timestamp::U64(c)) => {
            if c <= p {
                return Err(Error::NonMonotonicTimestamp { prev, current: cur });
            }
            let diff = c - p;
            if diff > MAX_TS_DELTA {
                return Err(Error::DeltaOutOfRange { prev, current: cur });
            }
            Ok(diff)
        }
        _ => Err(Error::TimestampKindMismatch {
            expected: kind,
            actual: cur.kind(),
        }),
    }
}

/// Independent scalar Gorilla Delta-of-Delta encoder reference.
pub fn encode_dod_scalar(ts_kind: TsKind, timestamps: &[Timestamp]) -> Result<Vec<u8>, Error> {
    if timestamps.is_empty() {
        return Err(Error::EmptyInput);
    }
    if timestamps.len() > MAX_BLOCK_SAMPLES as usize {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_BLOCK_SAMPLES",
            actual: timestamps.len() as u64,
            max: u64::from(MAX_BLOCK_SAMPLES),
        });
    }
    let first = timestamps[0];
    if first.kind() != ts_kind {
        return Err(Error::TimestampKindMismatch {
            expected: ts_kind,
            actual: first.kind(),
        });
    }

    let mut bw = BitWriterScalar::with_capacity(8 + timestamps.len());
    bw.write_bits(first.to_raw_bits(), 64);
    if timestamps.len() == 1 {
        return Ok(bw.finish());
    }

    let d1 = step_delta_scalar(ts_kind, timestamps[0], timestamps[1])?;
    let mut v = d1;
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
            bw.write_aligned_byte(byte);
        } else {
            bw.write_aligned_byte(byte);
            break;
        }
    }

    let mut prev_d = d1 as i64;
    for i in 2..timestamps.len() {
        let cur_d = step_delta_scalar(ts_kind, timestamps[i - 1], timestamps[i])? as i64;
        let dod = cur_d - prev_d;
        if dod == 0 {
            bw.write_bit(false);
        } else if (-64..=63).contains(&dod) {
            bw.write_bits(0b10, 2);
            bw.write_bits(dod as u64, 7);
        } else if (-256..=255).contains(&dod) {
            bw.write_bits(0b110, 3);
            bw.write_bits(dod as u64, 9);
        } else if (-2048..=2047).contains(&dod) {
            bw.write_bits(0b1110, 4);
            bw.write_bits(dod as u64, 12);
        } else if (i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&dod) {
            bw.write_bits(0b11110, 5);
            bw.write_bits(dod as u64, 32);
        } else {
            bw.write_bits(0b11111, 5);
            bw.write_bits(dod as u64, 64);
        }
        prev_d = cur_d;
    }

    Ok(bw.finish())
}

/// Independent scalar Gorilla Delta-of-Delta decoder reference.
pub fn decode_dod_scalar(
    ts_kind: TsKind,
    bytes: &[u8],
    count: u32,
) -> Result<Vec<Timestamp>, Error> {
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

    let mut br = BitReaderScalar::new(bytes);
    let t0 = Timestamp::from_raw_bits(ts_kind, br.read_bits(64)?);
    let mut out = Vec::with_capacity(count as usize);
    out.push(t0);
    if count == 1 {
        br.finish_canonical()?;
        return Ok(out);
    }

    let mut d1 = 0u64;
    let mut shift = 0u32;
    for byte_idx in 0..9usize {
        let b = br.read_aligned_byte()?;
        let payload = u64::from(b & 0x7F);
        let cont = (b & 0x80) != 0;
        if !cont {
            if byte_idx > 0 && b == 0 {
                return Err(Error::NonCanonicalEncoding {
                    detail: "overlong ULEB128 encoding for d1",
                });
            }
            d1 |= payload << shift;
            break;
        }
        if byte_idx == 8 {
            return Err(Error::NonCanonicalEncoding {
                detail: "ULEB128 d1 exceeds 9 bytes / i64::MAX",
            });
        }
        d1 |= payload << shift;
        shift += 7;
    }
    if d1 == 0 {
        return Err(Error::NonCanonicalEncoding {
            detail: "decoded d1 must be >= 1",
        });
    }

    let advance = |prev: Timestamp, delta: u64| -> Result<Timestamp, Error> {
        match (ts_kind, prev) {
            (TsKind::I64, Timestamp::I64(p)) => p
                .checked_add(delta as i64)
                .map(Timestamp::I64)
                .ok_or(Error::TimestampOverflow),
            (TsKind::U64, Timestamp::U64(p)) => p
                .checked_add(delta)
                .map(Timestamp::U64)
                .ok_or(Error::TimestampOverflow),
            _ => Err(Error::TimestampKindMismatch {
                expected: ts_kind,
                actual: prev.kind(),
            }),
        }
    };

    let mut prev_ts = advance(t0, d1)?;
    out.push(prev_ts);
    let mut prev_d = d1;

    for _ in 2..count {
        let dod: i64 = if !br.read_bit()? {
            0
        } else if !br.read_bit()? {
            let v = sign_extend(br.read_bits(7)?, 7);
            if v == 0 {
                return Err(Error::NonCanonicalEncoding {
                    detail: "DoD tier T1 encodes zero (must use T0)",
                });
            }
            v
        } else if !br.read_bit()? {
            let v = sign_extend(br.read_bits(9)?, 9);
            if (-64..=63).contains(&v) {
                return Err(Error::NonCanonicalEncoding {
                    detail: "DoD tier T2 encodes value fitting in T0/T1",
                });
            }
            v
        } else if !br.read_bit()? {
            let v = sign_extend(br.read_bits(12)?, 12);
            if (-256..=255).contains(&v) {
                return Err(Error::NonCanonicalEncoding {
                    detail: "DoD tier T3 encodes value fitting in T0..T2",
                });
            }
            v
        } else if !br.read_bit()? {
            let v = sign_extend(br.read_bits(32)?, 32);
            if (-2048..=2047).contains(&v) {
                return Err(Error::NonCanonicalEncoding {
                    detail: "DoD tier T4 encodes value fitting in T0..T3",
                });
            }
            v
        } else {
            let v = br.read_bits(64)? as i64;
            if (i64::from(i32::MIN)..=i64::from(i32::MAX)).contains(&v) {
                return Err(Error::NonCanonicalEncoding {
                    detail: "DoD tier T5 encodes 32-bit value (must use T0..T4)",
                });
            }
            v
        };

        let next_d_i128 = i128::from(prev_d) + i128::from(dod);
        if !(1..=i128::from(MAX_TS_DELTA)).contains(&next_d_i128) {
            return Err(Error::NonCanonicalEncoding {
                detail: "decoded timestamp delta outside [1, i64::MAX]",
            });
        }
        let next_d = next_d_i128 as u64;
        prev_ts = advance(prev_ts, next_d)?;
        out.push(prev_ts);
        prev_d = next_d;
    }

    br.finish_canonical()?;
    Ok(out)
}

const RING_SIZE: usize = 128;
const RING_MASK: usize = RING_SIZE - 1;
const KEY_TABLE_SIZE: usize = 16_384;
const KEY_MASK: u64 = 0x3FFF;
const TZ_THRESHOLD: u32 = 13;
const L_REP: [u8; 8] = [0, 8, 12, 16, 18, 20, 22, 24];

#[inline]
fn quantize_lz_scalar(raw_lz: u32) -> (u8, u8) {
    match raw_lz {
        0..=7 => (0, 0),
        8..=11 => (1, 8),
        12..=15 => (2, 12),
        16..=17 => (3, 16),
        18..=19 => (4, 18),
        20..=21 => (5, 20),
        22..=23 => (6, 22),
        _ => (7, 24),
    }
}

/// Independent scalar Chimp128 encoder reference.
pub fn encode_chimp128_scalar(values: &[u64]) -> Result<Vec<u8>, Error> {
    if values.is_empty() {
        return Err(Error::EmptyInput);
    }
    if values.len() > MAX_BLOCK_SAMPLES as usize {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_BLOCK_SAMPLES",
            actual: values.len() as u64,
            max: u64::from(MAX_BLOCK_SAMPLES),
        });
    }

    let mut bw = BitWriterScalar::with_capacity(8 + values.len() * 4);
    let mut ring = [0u64; RING_SIZE];
    let mut indices = vec![u32::MAX; KEY_TABLE_SIZE];

    let v0 = values[0];
    bw.write_bits(v0, 64);
    ring[0] = v0;
    indices[(v0 & KEY_MASK) as usize] = 0;
    let mut stored_qlz: Option<u8> = None;

    for (i, &vi) in values.iter().enumerate().skip(1) {
        let key = (vi & KEY_MASK) as usize;
        let cand = indices[key];
        let in_window = cand != u32::MAX && (i - (cand as usize)) <= RING_SIZE;

        if in_window {
            let cand_idx = (cand as usize) & RING_MASK;
            let xor = vi ^ ring[cand_idx];
            if xor == 0 {
                bw.write_bits(0b00, 2);
                bw.write_bits(cand_idx as u64, 7);
            } else {
                let (code, qlz) = quantize_lz_scalar(xor.leading_zeros());
                let tz = xor.trailing_zeros() as u8;
                let center_len = 64 - qlz - tz;
                let center_bits = (xor >> tz) & ((1u64 << center_len) - 1);
                bw.write_bits(0b01, 2);
                bw.write_bits(cand_idx as u64, 7);
                bw.write_bits(u64::from(code), 3);
                bw.write_bits(u64::from(center_len), 6);
                bw.write_bits(center_bits, center_len);
            }
            stored_qlz = None;
        } else {
            let xor = vi ^ ring[(i - 1) & RING_MASK];
            let (code, qlz) = quantize_lz_scalar(xor.leading_zeros());
            let nbits = 64 - qlz;
            if stored_qlz == Some(qlz) {
                bw.write_bits(0b10, 2);
                bw.write_bits(xor, nbits);
            } else {
                bw.write_bits(0b11, 2);
                bw.write_bits(u64::from(code), 3);
                bw.write_bits(xor, nbits);
                stored_qlz = Some(qlz);
            }
        }

        ring[i & RING_MASK] = vi;
        indices[key] = i as u32;
    }

    Ok(bw.finish())
}

/// Independent scalar Chimp128 decoder reference.
pub fn decode_chimp128_scalar(bytes: &[u8], count: u32) -> Result<Vec<u64>, Error> {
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

    let mut br = BitReaderScalar::new(bytes);
    let mut ring = [0u64; RING_SIZE];
    let mut indices = vec![u32::MAX; KEY_TABLE_SIZE];
    let mut out = Vec::with_capacity(count as usize);

    let v0 = br.read_bits(64)?;
    ring[0] = v0;
    indices[(v0 & KEY_MASK) as usize] = 0;
    out.push(v0);
    let mut stored_qlz: Option<u8> = None;

    for i in 1..(count as usize) {
        let flag = br.read_bits(2)?;
        let val = match flag {
            0b00 => {
                let idx = br.read_bits(7)? as u8;
                if i < RING_SIZE && (idx as usize) >= i {
                    return Err(Error::InvalidRingIndex {
                        sample_index: i,
                        ring_index: idx,
                    });
                }
                let val = ring[idx as usize];
                let expected_cand = indices[(val & KEY_MASK) as usize];
                if expected_cand == u32::MAX
                    || (i - (expected_cand as usize)) > RING_SIZE
                    || ((expected_cand as usize) & RING_MASK) != (idx as usize)
                {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "chimp128 case 00 did not reference most recent in-window slot",
                    });
                }
                stored_qlz = None;
                val
            }
            0b01 => {
                let idx = br.read_bits(7)? as u8;
                if i < RING_SIZE && (idx as usize) >= i {
                    return Err(Error::InvalidRingIndex {
                        sample_index: i,
                        ring_index: idx,
                    });
                }
                let code = br.read_bits(3)? as usize;
                let qlz = L_REP[code];
                let center_len = br.read_bits(6)? as u8;
                if center_len == 0 || qlz.saturating_add(center_len) > 50 {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "chimp128 case 01 invalid center_len or qlz + center_len > 50",
                    });
                }
                let center_bits = br.read_bits(center_len)?;
                if (center_bits & 1) == 0 {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "chimp128 case 01 center_bits must be odd",
                    });
                }
                let tz = 64 - qlz - center_len;
                let xor = center_bits << tz;
                if quantize_lz_scalar(xor.leading_zeros()).1 != qlz {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "chimp128 case 01 quantized leading-zero mismatch",
                    });
                }
                let val = ring[idx as usize] ^ xor;
                let expected_cand = indices[(val & KEY_MASK) as usize];
                if expected_cand == u32::MAX
                    || (i - (expected_cand as usize)) > RING_SIZE
                    || ((expected_cand as usize) & RING_MASK) != (idx as usize)
                {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "chimp128 case 01 did not reference most recent in-window slot",
                    });
                }
                stored_qlz = None;
                val
            }
            0b10 => {
                let prev_qlz = stored_qlz.ok_or(Error::NonCanonicalEncoding {
                    detail: "chimp128 case 10 without stored_qlz",
                })?;
                let xor = br.read_bits(64 - prev_qlz)?;
                if xor == 0 {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "chimp128 case 10 zero xor",
                    });
                }
                if xor.trailing_zeros() > TZ_THRESHOLD {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "chimp128 case 10 trailing zeros >= 14",
                    });
                }
                if quantize_lz_scalar(xor.leading_zeros()).1 != prev_qlz {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "chimp128 case 10 quantized leading-zero mismatch",
                    });
                }
                let val = ring[(i - 1) & RING_MASK] ^ xor;
                let expected_cand = indices[(val & KEY_MASK) as usize];
                if expected_cand != u32::MAX && (i - (expected_cand as usize)) <= RING_SIZE {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "chimp128 case 10 used despite in-window key match",
                    });
                }
                val
            }
            _ => {
                let code = br.read_bits(3)? as usize;
                let qlz = L_REP[code];
                if stored_qlz == Some(qlz) {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "chimp128 case 11 repeats active stored_qlz",
                    });
                }
                let xor = br.read_bits(64 - qlz)?;
                if xor == 0 {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "chimp128 case 11 zero xor",
                    });
                }
                if xor.trailing_zeros() > TZ_THRESHOLD {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "chimp128 case 11 trailing zeros >= 14",
                    });
                }
                if quantize_lz_scalar(xor.leading_zeros()).1 != qlz {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "chimp128 case 11 quantized leading-zero mismatch",
                    });
                }
                let val = ring[(i - 1) & RING_MASK] ^ xor;
                let expected_cand = indices[(val & KEY_MASK) as usize];
                if expected_cand != u32::MAX && (i - (expected_cand as usize)) <= RING_SIZE {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "chimp128 case 11 used despite in-window key match",
                    });
                }
                stored_qlz = Some(qlz);
                val
            }
        };

        ring[i & RING_MASK] = val;
        indices[(val & KEY_MASK) as usize] = i as u32;
        out.push(val);
    }

    br.finish_canonical()?;
    Ok(out)
}

/// Independent scalar Gorilla float64 encoder reference.
pub fn encode_gorilla_scalar(values: &[u64]) -> Result<Vec<u8>, Error> {
    if values.is_empty() {
        return Err(Error::EmptyInput);
    }
    if values.len() > MAX_BLOCK_SAMPLES as usize {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_BLOCK_SAMPLES",
            actual: values.len() as u64,
            max: u64::from(MAX_BLOCK_SAMPLES),
        });
    }

    let mut bw = BitWriterScalar::with_capacity(8 + values.len() * 4);
    let v0 = values[0];
    bw.write_bits(v0, 64);

    let mut prev_val = v0;
    let mut prev_window: Option<(u8, u8)> = None;

    for &vi in &values[1..] {
        let xor = vi ^ prev_val;
        if xor == 0 {
            bw.write_bit(false);
        } else {
            let lz = (xor.leading_zeros() as u8).min(31);
            let tz = xor.trailing_zeros() as u8;
            if let Some((plz, ptz)) = prev_window {
                if lz >= plz && tz >= ptz {
                    bw.write_bits(0b10, 2);
                    bw.write_bits(xor >> ptz, 64 - plz - ptz);
                    prev_val = vi;
                    continue;
                }
            }
            let mlen = 64 - lz - tz;
            bw.write_bits(0b11, 2);
            bw.write_bits(u64::from(lz), 5);
            bw.write_bits(u64::from(mlen - 1), 6);
            bw.write_bits(xor >> tz, mlen);
            prev_window = Some((lz, tz));
        }
        prev_val = vi;
    }

    Ok(bw.finish())
}

/// Independent scalar Gorilla float64 decoder reference.
pub fn decode_gorilla_scalar(bytes: &[u8], count: u32) -> Result<Vec<u64>, Error> {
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

    let mut br = BitReaderScalar::new(bytes);
    let mut out = Vec::with_capacity(count as usize);
    let v0 = br.read_bits(64)?;
    out.push(v0);

    let mut prev_val = v0;
    let mut prev_window: Option<(u8, u8)> = None;

    for _ in 1..(count as usize) {
        let val = if !br.read_bit()? {
            prev_val
        } else if !br.read_bit()? {
            let (plz, ptz) = prev_window.ok_or(Error::NonCanonicalEncoding {
                detail: "gorilla case 10 without previous window",
            })?;
            let raw = br.read_bits(64 - plz - ptz)?;
            if raw == 0 {
                return Err(Error::NonCanonicalEncoding {
                    detail: "gorilla case 10 zero xor",
                });
            }
            prev_val ^ (raw << ptz)
        } else {
            let lz = br.read_bits(5)? as u8;
            let mlen = (br.read_bits(6)? as u8) + 1;
            if u16::from(lz) + u16::from(mlen) > 64 {
                return Err(Error::NonCanonicalEncoding {
                    detail: "gorilla case 11 lz + mlen exceeds 64",
                });
            }
            let raw = br.read_bits(mlen)?;
            if (raw & 1) == 0 {
                return Err(Error::NonCanonicalEncoding {
                    detail: "gorilla case 11 meaningful bits must be odd",
                });
            }
            let tz = 64 - lz - mlen;
            let xor = raw << tz;
            if (xor.leading_zeros() as u8).min(31) != lz {
                return Err(Error::NonCanonicalEncoding {
                    detail: "gorilla case 11 leading-zero mismatch",
                });
            }
            if let Some((plz, ptz)) = prev_window {
                if lz >= plz && tz >= ptz {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "gorilla case 11 used despite reusable window",
                    });
                }
            }
            prev_window = Some((lz, tz));
            prev_val ^ xor
        };
        prev_val = val;
        out.push(val);
    }

    br.finish_canonical()?;
    Ok(out)
}

/// Independent scalar Patas float64 encoder reference (fresh per-block table, no workspace reuse).
pub fn encode_patas_scalar(values: &[u64]) -> Result<Vec<u8>, Error> {
    if values.is_empty() {
        return Err(Error::EmptyInput);
    }
    if values.len() > MAX_BLOCK_SAMPLES as usize {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_BLOCK_SAMPLES",
            actual: values.len() as u64,
            max: u64::from(MAX_BLOCK_SAMPLES),
        });
    }

    let n = values.len();
    let v0 = values[0];
    if n == 1 {
        return Ok(v0.to_be_bytes().to_vec());
    }

    let mut ring = [0u64; RING_SIZE];
    let mut indices = vec![u32::MAX; KEY_TABLE_SIZE];
    ring[0] = v0;
    indices[(v0 & KEY_MASK) as usize] = 0;

    let meta_len = 2 * (n - 1);
    let mut out = Vec::with_capacity(8 + meta_len + (n - 1) * 4);
    out.extend_from_slice(&v0.to_be_bytes());
    out.resize(8 + meta_len, 0u8);

    for (i, &vi) in values.iter().enumerate().skip(1) {
        let key = (vi & KEY_MASK) as usize;
        let cand = indices[key];
        let in_window = cand != u32::MAX && (i - (cand as usize)) <= RING_SIZE;
        let ref_slot = if in_window {
            (cand as usize) & RING_MASK
        } else {
            (i - 1) & RING_MASK
        };

        let xor = vi ^ ring[ref_slot];
        let (code, tz): (u16, u16) = if xor == 0 {
            (0, 63)
        } else {
            let tz_u8 = xor.trailing_zeros() as u8;
            let sig_bits = 64 - xor.leading_zeros() - xor.trailing_zeros();
            let byte_count = sig_bits.div_ceil(8) as usize;
            let shifted = xor >> tz_u8;
            let le = shifted.to_le_bytes();
            out.extend_from_slice(&le[..byte_count]);
            if byte_count == 8 {
                (0, u16::from(tz_u8))
            } else {
                (byte_count as u16, u16::from(tz_u8))
            }
        };

        let meta: u16 = ((ref_slot as u16) << 9) | (code << 6) | tz;
        let moff = 8 + 2 * (i - 1);
        out[moff..moff + 2].copy_from_slice(&meta.to_le_bytes());

        ring[i & RING_MASK] = vi;
        indices[key] = i as u32;
    }

    Ok(out)
}

/// Independent scalar Patas float64 decoder reference (fresh per-block table, no workspace reuse).
pub fn decode_patas_scalar(bytes: &[u8], count: u32) -> Result<Vec<u64>, Error> {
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

    let n = count as usize;
    let meta_len = 2 * (n - 1);
    let data_start = 8 + meta_len;
    if bytes.len() < data_start {
        return Err(Error::UnexpectedEof);
    }

    let v0 = u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let mut ring = [0u64; RING_SIZE];
    let mut indices = vec![u32::MAX; KEY_TABLE_SIZE];
    let mut out = Vec::with_capacity(n);

    ring[0] = v0;
    indices[(v0 & KEY_MASK) as usize] = 0;
    out.push(v0);

    let mut data_pos = data_start;
    for i in 1..n {
        let moff = 8 + 2 * (i - 1);
        let meta = u16::from_le_bytes([bytes[moff], bytes[moff + 1]]);
        let ref_slot = ((meta >> 9) & 0x7F) as u8;
        let code = ((meta >> 6) & 0x07) as u8;
        let tz = (meta & 0x3F) as u8;

        if i < RING_SIZE && (ref_slot as usize) >= i {
            return Err(Error::InvalidRingIndex {
                sample_index: i,
                ring_index: ref_slot,
            });
        }

        let byte_count: usize = match (code, tz) {
            (0, 63) => 0,
            (0, 0..=7) => 8,
            (0, _) => {
                return Err(Error::NonCanonicalEncoding {
                    detail: "patas reserved metadata (code=0, tz=8..=62)",
                });
            }
            (c, _) => c as usize,
        };

        let xor = if byte_count == 0 {
            0u64
        } else {
            let end_pos = data_pos
                .checked_add(byte_count)
                .ok_or(Error::UnexpectedEof)?;
            if end_pos > bytes.len() {
                return Err(Error::UnexpectedEof);
            }
            let mut le = [0u8; 8];
            le[..byte_count].copy_from_slice(&bytes[data_pos..end_pos]);
            data_pos = end_pos;

            if le[byte_count - 1] == 0 {
                return Err(Error::NonCanonicalEncoding {
                    detail: "patas top payload byte is zero (non-minimal byte_count)",
                });
            }
            let shifted_xor = u64::from_le_bytes(le);
            if (shifted_xor & 1) == 0 {
                return Err(Error::NonCanonicalEncoding {
                    detail: "patas shifted_xor must be odd",
                });
            }
            if shifted_xor.leading_zeros() < u32::from(tz) {
                return Err(Error::NonCanonicalEncoding {
                    detail: "patas shifted_xor << tz overflows u64",
                });
            }
            shifted_xor << tz
        };

        let val = ring[ref_slot as usize] ^ xor;
        let key = (val & KEY_MASK) as usize;
        let expected_cand = indices[key];
        let expected_slot =
            if expected_cand != u32::MAX && (i - (expected_cand as usize)) <= RING_SIZE {
                (expected_cand as usize) & RING_MASK
            } else {
                (i - 1) & RING_MASK
            };
        if (ref_slot as usize) != expected_slot {
            return Err(Error::NonCanonicalEncoding {
                detail: "patas ref_slot disagrees with canonical 14-bit suffix table",
            });
        }

        ring[i & RING_MASK] = val;
        indices[key] = i as u32;
        out.push(val);
    }

    if data_pos != bytes.len() {
        return Err(Error::NonCanonicalEncoding {
            detail: "trailing bytes after canonical patas payload",
        });
    }

    Ok(out)
}
