use crate::chimp128::SuffixIndexWorkspace;
use crate::error::Error;
use crate::format::MAX_BLOCK_SAMPLES;

const RING_SIZE: usize = 128;
const RING_MASK: usize = RING_SIZE - 1;
const KEY_MASK: u64 = 0x3FFF;

/// Encodes `1..=MAX_BLOCK_SAMPLES` IEEE-754 float64 values (as raw `u64` bit patterns)
/// using a canonical, bijective metadata-first byte-aligned Patas XOR variant.
///
/// Block wire layout (100% byte-aligned):
/// `[ v0 (8 B BE) ] [ metadata (2 * (count - 1) B LE) ] [ packed_data ]`
///
/// Each 16-bit metadata entry packs:
/// - `bits[15..9]`: `ref_slot` (`0..=127`)
/// - `bits[8..6]`: `code` (`0..=7`: `0` with `tz == 63` => exact match 0 B; `0` with `tz in 0..=7` => 8 B; `1..=7` => `code` B)
/// - `bits[5..0]`: `tz` (`0..=63`)
pub fn encode_patas(values: &[u64]) -> Result<Vec<u8>, Error> {
    let mut ws = SuffixIndexWorkspace::new();
    encode_patas_with_workspace(values, &mut ws)
}

pub(crate) fn encode_patas_with_workspace(
    values: &[u64],
    ws: &mut SuffixIndexWorkspace,
) -> Result<Vec<u8>, Error> {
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

    ws.begin_block();

    let mut ring = [0u64; RING_SIZE];
    ring[0] = v0;
    ws.insert((v0 & KEY_MASK) as usize, 0);

    let meta_len = 2 * (n - 1);
    let mut out = Vec::with_capacity(8 + meta_len + (n - 1) * 4);
    out.extend_from_slice(&v0.to_be_bytes());
    out.resize(8 + meta_len, 0u8);

    #[cfg(feature = "mutants")]
    let window_lt_128 =
        crate::mutants::is_active(crate::mutants::Mutant::D10PatasRingWindowOffByOne);
    #[cfg(not(feature = "mutants"))]
    let window_lt_128 = false;

    for (i, &vi) in values.iter().enumerate().skip(1) {
        let key = (vi & KEY_MASK) as usize;
        let ref_slot = match ws.get(key) {
            Some(cand) => {
                let dist = i - (cand as usize);
                let ok = if window_lt_128 {
                    dist < RING_SIZE
                } else {
                    dist <= RING_SIZE
                };
                if ok {
                    (cand as usize) & RING_MASK
                } else {
                    (i - 1) & RING_MASK
                }
            }
            None => (i - 1) & RING_MASK,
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
        ws.insert(key, i as u32);
    }

    Ok(out)
}

/// Decodes a canonical byte-aligned Patas XOR block of exactly `count` IEEE-754 `u64` bit patterns.
pub fn decode_patas(bytes: &[u8], count: u32) -> Result<Vec<u64>, Error> {
    let mut ws = SuffixIndexWorkspace::new();
    decode_patas_with_workspace(bytes, count, &mut ws)
}

pub(crate) fn decode_patas_with_workspace(
    bytes: &[u8],
    count: u32,
    ws: &mut SuffixIndexWorkspace,
) -> Result<Vec<u64>, Error> {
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

    ws.begin_block();

    let v0 = u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let mut ring = [0u64; RING_SIZE];
    let mut out = Vec::with_capacity(n);

    ring[0] = v0;
    ws.insert((v0 & KEY_MASK) as usize, 0);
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
        let expected_slot = match ws.get(key) {
            Some(cand) if (i - (cand as usize)) <= RING_SIZE => (cand as usize) & RING_MASK,
            _ => (i - 1) & RING_MASK,
        };
        if (ref_slot as usize) != expected_slot {
            return Err(Error::NonCanonicalEncoding {
                detail: "patas ref_slot disagrees with canonical 14-bit suffix table",
            });
        }

        ring[i & RING_MASK] = val;
        ws.insert(key, i as u32);
        out.push(val);
    }

    if data_pos != bytes.len() {
        return Err(Error::NonCanonicalEncoding {
            detail: "trailing bytes after canonical patas payload",
        });
    }

    Ok(out)
}
