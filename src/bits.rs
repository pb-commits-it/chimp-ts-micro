use crate::error::Error;

/// Safe, branchless word-buffered MSB-first bit writer using a 128-bit shift register.
///
/// Invariant: `0 <= bits_in_acc <= 63`; valid bits are MSB-justified in the top
/// `bits_in_acc` bits of `acc`, and the lower `128 - bits_in_acc` bits are always zero.
pub(crate) struct BitWriter {
    buf: Vec<u8>,
    acc: u128,
    bits_in_acc: u32,
}

impl BitWriter {
    pub(crate) fn with_capacity(bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(bytes),
            acc: 0,
            bits_in_acc: 0,
        }
    }

    #[inline]
    pub(crate) fn write_bit(&mut self, bit: bool) {
        self.acc |= u128::from(bit) << (127 - self.bits_in_acc);
        self.bits_in_acc += 1;
        if self.bits_in_acc == 64 {
            let word = (self.acc >> 64) as u64;
            self.buf.extend_from_slice(&word.to_be_bytes());
            self.acc = 0;
            self.bits_in_acc = 0;
        }
    }

    /// Writes the low `nbits` bits of `value` in MSB-first order (`0 <= nbits <= 64`).
    #[inline]
    pub(crate) fn write_bits(&mut self, value: u64, nbits: u8) {
        debug_assert!(nbits <= 64);
        if nbits == 0 {
            return;
        }
        let n = u32::from(nbits);
        let mask = u64::MAX >> (64 - n);
        let shift = 128 - self.bits_in_acc - n;
        self.acc |= u128::from(value & mask) << shift;
        self.bits_in_acc += n;
        if self.bits_in_acc >= 64 {
            let word = (self.acc >> 64) as u64;
            self.buf.extend_from_slice(&word.to_be_bytes());
            self.acc <<= 64;
            self.bits_in_acc -= 64;
        }
    }

    /// Writes a single byte when the stream is byte-aligned.
    #[inline]
    pub(crate) fn write_aligned_byte(&mut self, byte: u8) {
        debug_assert_eq!(self.bits_in_acc % 8, 0);
        self.write_bits(u64::from(byte), 8);
    }

    /// Flushes any final partial word with trailing zero padding bits.
    pub(crate) fn finish(mut self) -> Vec<u8> {
        if self.bits_in_acc > 0 {
            let nbytes = self.bits_in_acc.div_ceil(8) as usize;
            let top = ((self.acc >> 64) as u64).to_be_bytes();
            self.buf.extend_from_slice(&top[..nbytes]);
        }
        self.buf
    }
}

/// Safe, word-buffered MSB-first bit reader using a 128-bit shift register.
///
/// Invariant: `0 <= avail <= 127`; valid unread bits are MSB-justified in the top
/// `avail` bits of `acc`, and the lower `128 - avail` bits are always zero.
pub(crate) struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    acc: u128,
    avail: u32,
}

impl<'a> BitReader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            acc: 0,
            avail: 0,
        }
    }

    #[inline]
    fn refill(&mut self, need: u32) {
        debug_assert!(self.avail < need && need <= 64);
        let rem = self.data.len() - self.byte_pos;
        if rem >= 8 {
            let chunk = &self.data[self.byte_pos..self.byte_pos + 8];
            let word = u64::from_be_bytes([
                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
            ]);
            self.acc |= u128::from(word) << (64 - self.avail);
            self.avail += 64;
            self.byte_pos += 8;
        } else {
            while self.avail < need && self.byte_pos < self.data.len() {
                let b = self.data[self.byte_pos];
                self.byte_pos += 1;
                self.acc |= u128::from(b) << (120 - self.avail);
                self.avail += 8;
            }
        }
    }

    #[inline]
    pub(crate) fn read_bit(&mut self) -> Result<bool, Error> {
        if self.avail == 0 {
            self.refill(1);
            if self.avail == 0 {
                return Err(Error::UnexpectedEof);
            }
        }
        let bit = (self.acc >> 127) != 0;
        self.acc <<= 1;
        self.avail -= 1;
        Ok(bit)
    }

    /// Reads `nbits` bits (`0 <= nbits <= 64`) in MSB-first order.
    #[inline]
    pub(crate) fn read_bits(&mut self, nbits: u8) -> Result<u64, Error> {
        debug_assert!(nbits <= 64);
        if nbits == 0 {
            return Ok(0);
        }
        let n = u32::from(nbits);
        if self.avail < n {
            self.refill(n);
            if self.avail < n {
                return Err(Error::UnexpectedEof);
            }
        }
        let out = (self.acc >> (128 - n)) as u64;
        self.acc <<= n;
        self.avail -= n;
        Ok(out)
    }

    /// Reads a byte when aligned to a byte boundary.
    #[inline]
    pub(crate) fn read_aligned_byte(&mut self) -> Result<u8, Error> {
        debug_assert_eq!(self.avail % 8, 0);
        self.read_bits(8).map(|v| v as u8)
    }

    /// Verifies that remaining padding bits in the final partial byte are all zero
    /// before verifying that zero extra trailing bytes remain.
    pub(crate) fn finish_canonical(&mut self) -> Result<(), Error> {
        let pad_bits = self.avail % 8;
        if pad_bits > 0 {
            let pad = (self.acc >> (128 - pad_bits)) as u64;
            if pad != 0 {
                return Err(Error::NonZeroPaddingBits);
            }
            self.acc <<= pad_bits;
            self.avail -= pad_bits;
        }
        let trailing_bytes = ((self.avail / 8) as usize) + (self.data.len() - self.byte_pos);
        if trailing_bytes != 0 {
            return Err(Error::NonCanonicalEncoding {
                detail: "trailing bytes after canonical bitstream",
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{BitReader, BitWriter};
    use crate::error::Error;
    use crate::reference::{BitReaderScalar, BitWriterScalar};

    #[test]
    fn bit_packer_exhaustive_widths_0_to_64_all_alignments_match_scalar() {
        let mut state: u64 = 0x1234_5678_9ABC_DEF0;
        let mut next_u64 = || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        // Sweep every alignment 0..=63 and every width 0..=64.
        for align in 0u8..=63 {
            let mut fast_w = BitWriter::with_capacity(64);
            let mut scal_w = BitWriterScalar::with_capacity(64);
            let mut ops: Vec<(u64, u8)> = Vec::new();

            if align > 0 {
                let prefix = next_u64();
                fast_w.write_bits(prefix, align);
                scal_w.write_bits(prefix, align);
                ops.push((prefix, align));
            }
            for width in 0u8..=64 {
                let v = next_u64();
                fast_w.write_bits(v, width);
                scal_w.write_bits(v, width);
                ops.push((v, width));
            }
            // Also exercise write_bit and byte-aligned write_aligned_byte.
            let bit = (next_u64() & 1) != 0;
            fast_w.write_bit(bit);
            scal_w.write_bit(bit);
            ops.push((u64::from(bit), 1));

            let fast_bytes = fast_w.finish();
            let scal_bytes = scal_w.finish();
            assert_eq!(fast_bytes, scal_bytes, "writer mismatch at align={align}");

            let mut fast_r = BitReader::new(&fast_bytes);
            let mut scal_r = BitReaderScalar::new(&scal_bytes);
            for (idx, &(raw_v, width)) in ops.iter().enumerate() {
                let expected = if width == 0 {
                    0
                } else if width == 64 {
                    raw_v
                } else {
                    raw_v & ((1u64 << width) - 1)
                };
                let got_fast = fast_r.read_bits(width).unwrap();
                let got_scal = scal_r.read_bits(width).unwrap();
                assert_eq!(
                    got_fast, expected,
                    "fast read mismatch align={align} op={idx}"
                );
                assert_eq!(
                    got_scal, expected,
                    "scalar read mismatch align={align} op={idx}"
                );
            }
            fast_r.finish_canonical().unwrap();
            scal_r.finish_canonical().unwrap();
        }

        // Verify finish_canonical error priority: NonZeroPaddingBits checked BEFORE trailing bytes!
        let bad_buf = [0x81u8, 0x00u8]; // read 1 bit -> remaining 7 pad bits in byte 0 are 0x01 != 0 + trailing byte!
        let mut fr = BitReader::new(&bad_buf);
        let mut sr = BitReaderScalar::new(&bad_buf);
        assert!(fr.read_bit().unwrap());
        assert!(sr.read_bit().unwrap());
        assert!(matches!(
            fr.finish_canonical(),
            Err(Error::NonZeroPaddingBits)
        ));
        assert!(matches!(
            sr.finish_canonical(),
            Err(Error::NonZeroPaddingBits)
        ));
    }
}
