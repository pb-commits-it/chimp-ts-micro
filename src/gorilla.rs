use crate::bits::{BitReader, BitWriter};
use crate::error::Error;
use crate::format::MAX_BLOCK_SAMPLES;

/// Encodes `1..=MAX_BLOCK_SAMPLES` IEEE-754 float64 values (as raw `u64` bit patterns)
/// using a canonical, bijective Gorilla XOR variant with 5-bit capped leading zeros (`0..=31`)
/// and 6-bit `meaningful_len - 1` (`0..=63`).
///
/// Operates exclusively on `u64` bit patterns, preserving `+0.0`, `-0.0`, subnormals, `±Inf`,
/// quiet NaN payloads, and signaling NaN payloads bit-for-bit.
pub fn encode_gorilla(values: &[u64]) -> Result<Vec<u8>, Error> {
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

    #[cfg(feature = "mutants")]
    let normalize_neg_zero =
        crate::mutants::is_active(crate::mutants::Mutant::D9GorillaNormalizeNegZero);
    #[cfg(not(feature = "mutants"))]
    let normalize_neg_zero = false;

    let norm = |v: u64| -> u64 {
        if normalize_neg_zero && v == 0x8000_0000_0000_0000 {
            0x0000_0000_0000_0000
        } else {
            v
        }
    };

    let mut bw = BitWriter::with_capacity(8 + values.len() * 4);
    let v0 = norm(values[0]);
    bw.write_bits(v0, 64);

    let mut prev_val = v0;
    let mut prev_window: Option<(u8, u8)> = None;

    for &raw_vi in &values[1..] {
        let vi = norm(raw_vi);
        let xor = vi ^ prev_val;
        if xor == 0 {
            bw.write_bit(false);
        } else {
            let lz = (xor.leading_zeros() as u8).min(31);
            let tz = xor.trailing_zeros() as u8;
            if let Some((plz, ptz)) = prev_window {
                if lz >= plz && tz >= ptz {
                    let mlen = 64 - plz - ptz;
                    bw.write_bits(0b10, 2);
                    bw.write_bits(xor >> ptz, mlen);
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

/// Decodes a canonical Gorilla XOR bitstream of exactly `count` IEEE-754 `u64` bit patterns.
///
/// Enforces full canonical bijectivity, rejecting:
/// - Case `10` without an active previous window or with zero payload bits
/// - Case `11` with `lz + mlen > 64`, even payload bits, leading-zero mismatch, or reusable window
/// - Non-zero trailing padding bits or extra trailing bytes
pub fn decode_gorilla(bytes: &[u8], count: u32) -> Result<Vec<u64>, Error> {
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

    let mut br = BitReader::new(bytes);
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
            let mlen = 64 - plz - ptz;
            let raw = br.read_bits(mlen)?;
            if raw == 0 {
                return Err(Error::NonCanonicalEncoding {
                    detail: "gorilla case 10 zero xor",
                });
            }
            let xor = raw << ptz;
            prev_val ^ xor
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
            let actual_lz = (xor.leading_zeros() as u8).min(31);
            if actual_lz != lz {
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
