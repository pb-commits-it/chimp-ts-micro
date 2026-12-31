/// Castagnoli reflected CRC-32C polynomial.
const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

/// Compile-time Slicing-by-8 Castagnoli CRC-32C lookup tables (8 x 256 x 4 = 8 KiB).
const CRC32C_TABLES: [[u32; 256]; 8] = {
    let mut tables = [[0u32; 256]; 8];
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
        tables[0][i] = crc;
        i += 1;
    }
    let mut t = 1usize;
    while t < 8 {
        let mut j = 0usize;
        while j < 256 {
            let prev = tables[t - 1][j];
            tables[t][j] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            j += 1;
        }
        t += 1;
    }
    tables
};

/// Streaming Slicing-by-8 CRC-32C (Castagnoli) hasher.
#[derive(Clone, Debug)]
pub(crate) struct Crc32cHasher {
    state: u32,
}

impl Crc32cHasher {
    pub(crate) fn new() -> Self {
        Self { state: 0xFFFF_FFFF }
    }

    pub(crate) fn update(&mut self, bytes: &[u8]) {
        let mut crc = self.state;
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            let low = crc ^ u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let high = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            crc = CRC32C_TABLES[7][(low & 0xFF) as usize]
                ^ CRC32C_TABLES[6][((low >> 8) & 0xFF) as usize]
                ^ CRC32C_TABLES[5][((low >> 16) & 0xFF) as usize]
                ^ CRC32C_TABLES[4][((low >> 24) & 0xFF) as usize]
                ^ CRC32C_TABLES[3][(high & 0xFF) as usize]
                ^ CRC32C_TABLES[2][((high >> 8) & 0xFF) as usize]
                ^ CRC32C_TABLES[1][((high >> 16) & 0xFF) as usize]
                ^ CRC32C_TABLES[0][((high >> 24) & 0xFF) as usize];
        }
        for &b in chunks.remainder() {
            let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
            crc = (crc >> 8) ^ CRC32C_TABLES[0][idx];
        }
        self.state = crc;
    }

    pub(crate) fn finalize(self) -> u32 {
        !self.state
    }
}

/// Computes CRC-32C (Castagnoli, reflected polynomial `0x82F63B78`, init `0xFFFFFFFF`,
/// final XOR `0xFFFFFFFF`) using safe Slicing-by-8 tables.
pub fn crc32c(data: &[u8]) -> u32 {
    let mut hasher = Crc32cHasher::new();
    hasher.update(data);
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::{crc32c, Crc32cHasher};
    use crate::reference::crc32c_scalar;

    #[test]
    fn crc32c_catalogue_and_rfc3720_b4() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(&[0x00; 32]), 0x8A91_36AA);
        assert_eq!(crc32c(&[0xFF; 32]), 0x62A8_AB43);
        let inc: Vec<u8> = (0u8..32).collect();
        assert_eq!(crc32c(&inc), 0x46DD_794E);
        let dec: Vec<u8> = (0u8..32).rev().collect();
        assert_eq!(crc32c(&dec), 0x113F_DB5C);
    }

    #[test]
    fn slicing_by_8_hasher_matches_scalar_all_lengths_and_chunk_splits() {
        let mut buf = vec![0u8; 512];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(131)) ^ (i >> 3) ^ 0x5A) as u8;
        }

        // Every length 0..=256 matches scalar one-shot.
        for len in 0..=256 {
            let slice = &buf[..len];
            assert_eq!(crc32c(slice), crc32c_scalar(slice), "len={len}");
        }

        // Arbitrary chunk splits across streaming Crc32cHasher match scalar.
        let expected_full = crc32c_scalar(&buf);
        for split in 0..=buf.len() {
            let mut h = Crc32cHasher::new();
            h.update(&buf[..split]);
            h.update(&buf[split..]);
            assert_eq!(h.finalize(), expected_full, "split={split}");
        }
        for chunk_sz in [1usize, 3, 5, 7, 8, 9, 15, 16, 17, 31, 63] {
            let mut h = Crc32cHasher::new();
            for c in buf.chunks(chunk_sz) {
                h.update(c);
            }
            assert_eq!(h.finalize(), expected_full, "chunk_sz={chunk_sz}");
        }
    }
}
