use crate::bits::{BitReader, BitWriter};
use crate::error::Error;
use crate::format::MAX_BLOCK_SAMPLES;

const RING_SIZE: usize = 128;
const RING_MASK: usize = RING_SIZE - 1;
pub(crate) const KEY_TABLE_SIZE: usize = 16_384;
const KEY_MASK: u64 = 0x3FFF;
const TZ_THRESHOLD: u32 = 13;
const L_REP: [u8; 8] = [0, 8, 12, 16, 18, 20, 22, 24];

/// Branchless lookup table mapping `xor.leading_zeros()` (`0..=64`) to `(code, quantized_lz)`.
const QLZ_LUT: [(u8, u8); 65] = {
    let mut lut = [(0u8, 0u8); 65];
    let mut lz = 0usize;
    while lz <= 64 {
        lut[lz] = match lz {
            0..=7 => (0, 0),
            8..=11 => (1, 8),
            12..=15 => (2, 12),
            16..=17 => (3, 16),
            18..=19 => (4, 18),
            20..=21 => (5, 20),
            22..=23 => (6, 22),
            _ => (7, 24),
        };
        lz += 1;
    }
    lut
};

#[inline]
fn quantize_lz(raw_lz: u32) -> (u8, u8) {
    QLZ_LUT[(raw_lz as usize).min(64)]
}

/// Reusable O(1)-reset generation-stamped 14-bit suffix index workspace shared by
/// multi-block `Chimp128` and `Patas` encoders and decoders.
///
/// Reset-at-start invariant: [`SuffixIndexWorkspace::begin_block`] MUST be called at the
/// start of every block encode or decode before any lookup or insertion so an aborted or
/// hostile decode can never leak stale entries into a subsequent block.
pub(crate) struct SuffixIndexWorkspace {
    epochs: Box<[u32]>,
    positions: Box<[u32]>,
    current_epoch: u32,
}

impl SuffixIndexWorkspace {
    pub(crate) fn new() -> Self {
        Self {
            epochs: vec![0u32; KEY_TABLE_SIZE].into_boxed_slice(),
            positions: vec![0u32; KEY_TABLE_SIZE].into_boxed_slice(),
            current_epoch: 0,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_epoch(start: u32) -> Self {
        Self {
            epochs: vec![0u32; KEY_TABLE_SIZE].into_boxed_slice(),
            positions: vec![0u32; KEY_TABLE_SIZE].into_boxed_slice(),
            current_epoch: start,
        }
    }

    /// Advances the block generation epoch in O(1), clearing `epochs` only on `u32::MAX -> 0` wrap.
    #[inline]
    pub(crate) fn begin_block(&mut self) {
        self.current_epoch = self.current_epoch.wrapping_add(1);
        if self.current_epoch == 0 {
            self.epochs.fill(0);
            self.current_epoch = 1;
        }
    }

    #[inline]
    pub(crate) fn get(&self, key: usize) -> Option<u32> {
        if self.epochs[key] == self.current_epoch {
            Some(self.positions[key])
        } else {
            None
        }
    }

    #[inline]
    pub(crate) fn insert(&mut self, key: usize, pos: u32) {
        self.epochs[key] = self.current_epoch;
        self.positions[key] = pos;
    }
}

/// Encodes `1..=MAX_BLOCK_SAMPLES` IEEE-754 float64 values (as raw `u64` bit patterns)
/// using canonical bit-exact `Chimp128` XOR compression.
///
/// Operates exclusively on `u64` bit patterns — never floating-point ALU instructions —
/// preserving `-0.0`, subnormals, `±Inf`, quiet NaNs, and signaling NaN payloads verbatim.
pub fn encode_chimp128(values: &[u64]) -> Result<Vec<u8>, Error> {
    let mut ws = SuffixIndexWorkspace::new();
    encode_chimp128_with_workspace(values, &mut ws)
}

pub(crate) fn encode_chimp128_with_workspace(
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

    ws.begin_block();

    #[cfg(feature = "mutants")]
    let normalize_neg_zero =
        crate::mutants::is_active(crate::mutants::Mutant::D1FloatEqNormalizeNegZero);
    #[cfg(not(feature = "mutants"))]
    let normalize_neg_zero = false;

    #[cfg(feature = "mutants")]
    let window_lt_128 = crate::mutants::is_active(crate::mutants::Mutant::D5aRingWindowLt128);
    #[cfg(not(feature = "mutants"))]
    let window_lt_128 = false;

    #[cfg(feature = "mutants")]
    let window_le_129 = crate::mutants::is_active(crate::mutants::Mutant::D5bRingWindowLe129);
    #[cfg(not(feature = "mutants"))]
    let window_le_129 = false;

    let norm = |v: u64| -> u64 {
        if normalize_neg_zero && v == 0x8000_0000_0000_0000 {
            0x0000_0000_0000_0000
        } else {
            v
        }
    };

    let mut bw = BitWriter::with_capacity(8 + values.len() * 4);
    let mut ring = [0u64; RING_SIZE];

    let v0 = norm(values[0]);
    bw.write_bits(v0, 64);
    ring[0] = v0;
    ws.insert((v0 & KEY_MASK) as usize, 0);
    let mut stored_qlz: Option<u8> = None;

    for (i, &raw_vi) in values.iter().enumerate().skip(1) {
        let vi = norm(raw_vi);
        let key = (vi & KEY_MASK) as usize;
        let cand_opt = ws.get(key);
        let in_window_cand = match cand_opt {
            None => None,
            Some(cand) => {
                let dist = i - (cand as usize);
                let ok = if window_lt_128 {
                    dist < RING_SIZE
                } else if window_le_129 {
                    dist <= RING_SIZE + 1
                } else {
                    dist <= RING_SIZE
                };
                if ok {
                    Some(cand)
                } else {
                    None
                }
            }
        };

        if let Some(cand) = in_window_cand {
            let cand_idx = (cand as usize) & RING_MASK;
            let xor = vi ^ ring[cand_idx];
            if xor == 0 {
                // Case 00: exact match in ring[cand_idx].
                bw.write_bits(0b00, 2);
                bw.write_bits(cand_idx as u64, 7);
            } else {
                // Case 01: 14-bit suffix match (tz >= 14 in canonical encoder).
                let (code, qlz) = quantize_lz(xor.leading_zeros());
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
            let (code, qlz) = quantize_lz(xor.leading_zeros());
            let nbits = 64 - qlz;
            if stored_qlz == Some(qlz) {
                // Case 10: reuse stored_qlz.
                bw.write_bits(0b10, 2);
                bw.write_bits(xor, nbits);
            } else {
                // Case 11: new stored_qlz.
                bw.write_bits(0b11, 2);
                bw.write_bits(u64::from(code), 3);
                bw.write_bits(xor, nbits);
                stored_qlz = Some(qlz);
            }
        }

        ring[i & RING_MASK] = vi;
        ws.insert(key, i as u32);
    }

    Ok(bw.finish())
}

/// Decodes a canonical `Chimp128` bitstream of exactly `count` IEEE-754 `u64` bit patterns.
pub fn decode_chimp128(bytes: &[u8], count: u32) -> Result<Vec<u64>, Error> {
    let mut ws = SuffixIndexWorkspace::new();
    decode_chimp128_with_workspace(bytes, count, &mut ws)
}

pub(crate) fn decode_chimp128_with_workspace(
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

    ws.begin_block();

    let mut br = BitReader::new(bytes);
    let mut ring = [0u64; RING_SIZE];
    let mut out = Vec::with_capacity(count as usize);

    let v0 = br.read_bits(64)?;
    ring[0] = v0;
    ws.insert((v0 & KEY_MASK) as usize, 0);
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
                let expected_cand = ws.get((val & KEY_MASK) as usize);
                match expected_cand {
                    Some(c)
                        if (i - (c as usize)) <= RING_SIZE
                            && ((c as usize) & RING_MASK) == (idx as usize) => {}
                    _ => {
                        return Err(Error::NonCanonicalEncoding {
                            detail: "chimp128 case 00 did not reference most recent in-window slot",
                        });
                    }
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
                if quantize_lz(xor.leading_zeros()).1 != qlz {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "chimp128 case 01 quantized leading-zero mismatch",
                    });
                }
                let val = ring[idx as usize] ^ xor;
                let expected_cand = ws.get((val & KEY_MASK) as usize);
                match expected_cand {
                    Some(c)
                        if (i - (c as usize)) <= RING_SIZE
                            && ((c as usize) & RING_MASK) == (idx as usize) => {}
                    _ => {
                        return Err(Error::NonCanonicalEncoding {
                            detail: "chimp128 case 01 did not reference most recent in-window slot",
                        });
                    }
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
                if quantize_lz(xor.leading_zeros()).1 != prev_qlz {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "chimp128 case 10 quantized leading-zero mismatch",
                    });
                }
                let val = ring[(i - 1) & RING_MASK] ^ xor;
                if let Some(c) = ws.get((val & KEY_MASK) as usize) {
                    if (i - (c as usize)) <= RING_SIZE {
                        return Err(Error::NonCanonicalEncoding {
                            detail: "chimp128 case 10 used despite in-window key match",
                        });
                    }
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
                if quantize_lz(xor.leading_zeros()).1 != qlz {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "chimp128 case 11 quantized leading-zero mismatch",
                    });
                }
                let val = ring[(i - 1) & RING_MASK] ^ xor;
                if let Some(c) = ws.get((val & KEY_MASK) as usize) {
                    if (i - (c as usize)) <= RING_SIZE {
                        return Err(Error::NonCanonicalEncoding {
                            detail: "chimp128 case 11 used despite in-window key match",
                        });
                    }
                }
                stored_qlz = Some(qlz);
                val
            }
        };

        ring[i & RING_MASK] = val;
        ws.insert((val & KEY_MASK) as usize, i as u32);
        out.push(val);
    }

    br.finish_canonical()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{
        decode_chimp128_with_workspace, encode_chimp128_with_workspace, SuffixIndexWorkspace,
        QLZ_LUT,
    };
    use crate::patas::{decode_patas_with_workspace, encode_patas_with_workspace};

    #[test]
    fn qlz_lut_matches_branching_spec_for_all_0_to_64() {
        for raw_lz in 0u32..=64 {
            let expected = match raw_lz {
                0..=7 => (0, 0),
                8..=11 => (1, 8),
                12..=15 => (2, 12),
                16..=17 => (3, 16),
                18..=19 => (4, 18),
                20..=21 => (5, 20),
                22..=23 => (6, 22),
                _ => (7, 24),
            };
            assert_eq!(QLZ_LUT[raw_lz as usize], expected, "raw_lz={raw_lz}");
        }
    }

    #[test]
    fn suffix_workspace_epoch_wrap_and_abort_isolation() {
        // 1. Seed near u32::MAX so begin_block wraps through u32::MAX -> 0 -> 1 cleanly.
        let mut ws = SuffixIndexWorkspace::with_epoch(u32::MAX - 2);
        let blk_a = [
            0x4024_0000_0000_0001u64,
            0x4024_0000_0000_0002,
            0x4024_0000_0000_0001,
        ];
        let blk_b = [
            0x4025_0000_0000_0001u64,
            0x4025_0000_0000_0003,
            0x4025_0000_0000_0001,
        ];

        for _ in 0..8 {
            let c_enc = encode_chimp128_with_workspace(&blk_a, &mut ws).unwrap();
            assert_eq!(
                decode_chimp128_with_workspace(&c_enc, 3, &mut ws).unwrap(),
                blk_a
            );

            let p_enc = encode_patas_with_workspace(&blk_b, &mut ws).unwrap();
            assert_eq!(
                decode_patas_with_workspace(&p_enc, 3, &mut ws).unwrap(),
                blk_b
            );
        }

        // 2. Abort isolation: hostile truncated/corrupt Chimp128 & Patas decodes MUST NOT
        //    leak stale suffix entries into subsequent valid decodes on the same workspace.
        let valid_c = encode_chimp128_with_workspace(&blk_a, &mut ws).unwrap();
        let valid_p = encode_patas_with_workspace(&blk_b, &mut ws).unwrap();

        assert!(decode_chimp128_with_workspace(&valid_c[..valid_c.len() - 1], 3, &mut ws).is_err());
        assert_eq!(
            decode_chimp128_with_workspace(&valid_c, 3, &mut ws).unwrap(),
            blk_a
        );

        assert!(decode_patas_with_workspace(&valid_p[..valid_p.len() - 1], 3, &mut ws).is_err());
        assert_eq!(
            decode_patas_with_workspace(&valid_p, 3, &mut ws).unwrap(),
            blk_b
        );
    }
}
