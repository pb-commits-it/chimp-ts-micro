use crate::bits::{BitReader, BitWriter};
use crate::error::Error;
use crate::format::{Timestamp, TsKind, MAX_BLOCK_SAMPLES, MAX_TS_DELTA};

#[inline]
fn sign_extend(raw: u64, bits: u8) -> i64 {
    debug_assert!(bits > 0 && bits <= 64);
    let shift = 64 - bits;
    ((raw << shift) as i64) >> shift
}

fn checked_step_delta(kind: TsKind, prev: Timestamp, cur: Timestamp) -> Result<u64, Error> {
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

    #[cfg(feature = "mutants")]
    let wrap_mutant = crate::mutants::is_active(crate::mutants::Mutant::D6WrappingTsDelta);
    #[cfg(not(feature = "mutants"))]
    let wrap_mutant = false;

    match (prev, cur) {
        (Timestamp::I64(p), Timestamp::I64(c)) => {
            if c <= p {
                return Err(Error::NonMonotonicTimestamp { prev, current: cur });
            }
            let diff = c.abs_diff(p);
            if diff > MAX_TS_DELTA {
                if wrap_mutant {
                    return Ok((diff & MAX_TS_DELTA).max(1));
                }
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
                if wrap_mutant {
                    return Ok((diff & MAX_TS_DELTA).max(1));
                }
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

/// Encodes a strictly monotonic sequence of `1..=MAX_BLOCK_SAMPLES` 64-bit timestamps
/// using exact Gorilla `Delta-of-Delta` with canonical ULEB128 `d1` and 6-tier `T0..T5`
/// two's-complement prefixes.
pub fn encode_dod(ts_kind: TsKind, timestamps: &[Timestamp]) -> Result<Vec<u8>, Error> {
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

    let mut bw = BitWriter::with_capacity(8 + timestamps.len());
    bw.write_bits(first.to_raw_bits(), 64);

    if timestamps.len() == 1 {
        return Ok(bw.finish());
    }

    let d1 = checked_step_delta(ts_kind, timestamps[0], timestamps[1])?;
    // Canonical unsigned LEB128 for 1 <= d1 <= i64::MAX (1..=9 bytes, byte-aligned).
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
        let d_u64 = checked_step_delta(ts_kind, timestamps[i - 1], timestamps[i])?;
        let cur_d = d_u64 as i64;
        // Guaranteed overflow-free: 1 <= cur_d, prev_d <= i64::MAX => |dod| <= 2^63 - 2.
        let dod = cur_d - prev_d;
        if dod == 0 {
            bw.write_bit(false); // T0: 0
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

/// Decodes a canonical Gorilla `Delta-of-Delta` bitstream of exactly `count` timestamps.
///
/// Rejects overlong ULEB128, `d1 == 0`, suboptimal DoD tiers, out-of-range deltas,
/// timestamp arithmetic overflow, non-zero trailing padding bits, and extra trailing bytes.
pub fn decode_dod(ts_kind: TsKind, bytes: &[u8], count: u32) -> Result<Vec<Timestamp>, Error> {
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

    #[cfg(feature = "mutants")]
    let wrap_mutant = crate::mutants::is_active(crate::mutants::Mutant::D6WrappingTsDelta);
    #[cfg(not(feature = "mutants"))]
    let wrap_mutant = false;

    let mut br = BitReader::new(bytes);
    let t0_raw = br.read_bits(64)?;
    let t0 = Timestamp::from_raw_bits(ts_kind, t0_raw);

    let mut out = Vec::with_capacity(count as usize);
    out.push(t0);

    if count == 1 {
        br.finish_canonical()?;
        return Ok(out);
    }

    // Read canonical ULEB128 d1 (1..=9 bytes, 1 <= d1 <= i64::MAX).
    let mut d1: u64 = 0;
    let mut shift: u32 = 0;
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

    let mut prev_ts = advance_ts(ts_kind, t0, d1, wrap_mutant)?;
    out.push(prev_ts);
    let mut prev_d: u64 = d1;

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
        prev_ts = advance_ts(ts_kind, prev_ts, next_d, wrap_mutant)?;
        out.push(prev_ts);
        prev_d = next_d;
    }

    br.finish_canonical()?;
    Ok(out)
}

#[inline]
fn advance_ts(
    ts_kind: TsKind,
    prev: Timestamp,
    delta: u64,
    wrap_mutant: bool,
) -> Result<Timestamp, Error> {
    match (ts_kind, prev) {
        (TsKind::I64, Timestamp::I64(p)) => {
            let d_i64 = delta as i64;
            let next = if wrap_mutant {
                p.wrapping_add(d_i64)
            } else {
                p.checked_add(d_i64).ok_or(Error::TimestampOverflow)?
            };
            Ok(Timestamp::I64(next))
        }
        (TsKind::U64, Timestamp::U64(p)) => {
            let next = if wrap_mutant {
                p.wrapping_add(delta)
            } else {
                p.checked_add(delta).ok_or(Error::TimestampOverflow)?
            };
            Ok(Timestamp::U64(next))
        }
        _ => Err(Error::TimestampKindMismatch {
            expected: ts_kind,
            actual: prev.kind(),
        }),
    }
}
