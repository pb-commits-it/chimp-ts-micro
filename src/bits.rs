use crate::error::Error;

/// MSB-first bit writer producing zero-padded canonical byte streams.
pub(crate) struct BitWriter {
    buf: Vec<u8>,
    current_byte: u8,
    bit_pos: u8,
}

impl BitWriter {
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

    /// Writes the low `nbits` bits of `value` in MSB-first order (`0 <= nbits <= 64`).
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

    /// Writes a single byte when the stream is byte-aligned.
    pub(crate) fn write_aligned_byte(&mut self, byte: u8) {
        debug_assert_eq!(self.bit_pos, 0);
        self.buf.push(byte);
    }

    /// Flushes any final partial byte with trailing zero padding bits.
    pub(crate) fn finish(mut self) -> Vec<u8> {
        if self.bit_pos > 0 {
            self.buf.push(self.current_byte);
        }
        self.buf
    }
}

/// MSB-first bit reader enforcing canonical EOF and zero trailing padding.
pub(crate) struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_pos: u8,
}

impl<'a> BitReader<'a> {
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

    /// Reads `nbits` bits (`0 <= nbits <= 64`) in MSB-first order.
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

    /// Reads a byte when aligned to a byte boundary.
    pub(crate) fn read_aligned_byte(&mut self) -> Result<u8, Error> {
        debug_assert_eq!(self.bit_pos, 0);
        if self.byte_pos >= self.data.len() {
            return Err(Error::UnexpectedEof);
        }
        let b = self.data[self.byte_pos];
        self.byte_pos += 1;
        Ok(b)
    }

    /// Verifies that remaining padding bits in the final partial byte are all zero
    /// and that zero extra trailing bytes remain.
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
