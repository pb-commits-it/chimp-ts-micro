#![allow(dead_code)]

pub mod vectors;

use std::cmp::Ordering;
use std::fs;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use chimp_ts_micro::{Error, SampleBits, SyncWrite, Timestamp, TsKind};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory under `std::env::temp_dir()`.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(prefix: &str) -> Self {
        let pid = std::process::id();
        let seq = TEMP_COUNTER.fetch_add(1, AtomicOrdering::Relaxed);
        let path = std::env::temp_dir().join(format!("chimp-ts-micro-{prefix}-{pid}-{seq}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn file(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub fn hex_decode(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    assert_eq!(s.len() % 2, 0, "hex string must have even length");
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0]);
        let lo = hex_nibble(pair[1]);
        out.push((hi << 4) | lo);
    }
    out
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => panic!("invalid hex char: {}", b as char),
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0F) as usize] as char);
    }
    out
}

/// Pure stdlib SHA-256 used in tests solely to verify `tests/fixtures.json` provenance.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut digest = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        digest[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    hex_encode(&digest)
}

/// Deterministic SplitMix64 PRNG for reproducible differential tests.
#[derive(Clone, Debug)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn gen_range_u64(&mut self, max_exclusive: u64) -> u64 {
        self.next_u64() % max_exclusive
    }
}

/// Instrumented `Read + Seek` wrapper recording exact `[start, end)` byte ranges read.
pub struct CountingReader<R> {
    inner: R,
    pos: u64,
    ranges: Vec<(u64, u64)>,
    bytes_read: u64,
}

impl<R: Read + Seek> CountingReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            pos: 0,
            ranges: Vec::new(),
            bytes_read: 0,
        }
    }

    /// Resets recorded ranges and byte totals (call immediately after `StoreReader::open`).
    pub fn reset_counts(&mut self) {
        self.ranges.clear();
        self.bytes_read = 0;
    }

    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    pub fn ranges(&self) -> &[(u64, u64)] {
        &self.ranges
    }

    /// Returns true if any recorded read overlapped the half-open interval `[start, end)`.
    pub fn touched_range(&self, start: u64, end: u64) -> bool {
        self.ranges.iter().any(|&(a, b)| a < end && start < b)
    }
}

impl<R: Read + Seek> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let start = self.pos;
        let n = self.inner.read(buf)?;
        if n > 0 {
            let end = start + (n as u64);
            self.pos = end;
            self.bytes_read += n as u64;
            self.ranges.push((start, end));
        }
        Ok(n)
    }
}

impl<R: Read + Seek> Seek for CountingReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let new_pos = self.inner.seek(pos)?;
        self.pos = new_pos;
        Ok(new_pos)
    }
}

/// Fault-injecting `SyncWrite` sink used to verify writer rollback and poisoning.
pub struct FailingSink {
    pub data: Vec<u8>,
    pub fail_on_write: bool,
    pub fail_on_sync: bool,
    pub write_calls: usize,
    pub rollback_targets: Vec<u64>,
}

impl FailingSink {
    pub fn new(initial: Vec<u8>, fail_on_write: bool, fail_on_sync: bool) -> Self {
        Self {
            data: initial,
            fail_on_write,
            fail_on_sync,
            write_calls: 0,
            rollback_targets: Vec::new(),
        }
    }
}

impl Write for FailingSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_calls += 1;
        if self.fail_on_write {
            // Simulate partial write before error so rollback is exercised.
            let half = buf.len() / 2;
            self.data.extend_from_slice(&buf[..half]);
            return Err(io::Error::other("injected write error"));
        }
        self.data.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SyncWrite for FailingSink {
    fn sync_all(&mut self) -> io::Result<()> {
        if self.fail_on_sync {
            return Err(io::Error::other("injected sync error"));
        }
        Ok(())
    }

    fn rollback_len(&mut self, len: u64) -> io::Result<()> {
        self.rollback_targets.push(len);
        self.data.truncate(len as usize);
        Ok(())
    }
}

/// Independent uncompressed reference oracle.
///
/// Uses zero bit-packing, zero XOR compression, zero pruning, and zero crate internals.
/// Applies the `MAX_TS_DELTA` bound per `block_capacity` chunk of each append call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleBlockSummary {
    pub block_seq: u32,
    pub count: u32,
    pub block_flags: u16,
    pub min_ts: Timestamp,
    pub max_ts: Timestamp,
    pub min_val_bits: u64,
    pub max_val_bits: u64,
    pub sum_bits: u64,
}

pub struct ReferenceOracle {
    ts_kind: TsKind,
    block_capacity: u32,
    samples: Vec<SampleBits>,
    blocks: Vec<Vec<SampleBits>>,
}

impl ReferenceOracle {
    const CANONICAL_QNAN: u64 = 0x7FF8_0000_0000_0000;
    const MAX_DELTA: u64 = i64::MAX as u64;
    const FLAG_HAS_NAN: u16 = 1 << 0;
    const FLAG_HAS_INF: u16 = 1 << 1;
    const FLAG_HAS_NEG_ZERO: u16 = 1 << 2;
    const FLAG_HAS_SUBNORMAL: u16 = 1 << 3;
    const FLAG_ALL_NAN: u16 = 1 << 4;

    pub fn new(ts_kind: TsKind, block_capacity: u32) -> Self {
        assert!(block_capacity >= 1);
        Self {
            ts_kind,
            block_capacity,
            samples: Vec::new(),
            blocks: Vec::new(),
        }
    }

    fn cmp_ts(a: Timestamp, b: Timestamp) -> Result<Ordering, Error> {
        match (a, b) {
            (Timestamp::I64(x), Timestamp::I64(y)) => Ok(x.cmp(&y)),
            (Timestamp::U64(x), Timestamp::U64(y)) => Ok(x.cmp(&y)),
            (x, y) => Err(Error::TimestampKindMismatch {
                expected: x.kind(),
                actual: y.kind(),
            }),
        }
    }

    fn check_chunk_delta(prev: Timestamp, cur: Timestamp) -> Result<(), Error> {
        match (prev, cur) {
            (Timestamp::I64(p), Timestamp::I64(c)) => {
                if c <= p {
                    return Err(Error::NonMonotonicTimestamp { prev, current: cur });
                }
                if c.abs_diff(p) > Self::MAX_DELTA {
                    return Err(Error::DeltaOutOfRange { prev, current: cur });
                }
                Ok(())
            }
            (Timestamp::U64(p), Timestamp::U64(c)) => {
                if c <= p {
                    return Err(Error::NonMonotonicTimestamp { prev, current: cur });
                }
                if (c - p) > Self::MAX_DELTA {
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

    /// Validates all chunks before mutating state (all-or-nothing + per-block delta bound).
    pub fn append(&mut self, batch: &[SampleBits]) -> Result<(), Error> {
        if batch.is_empty() {
            return Ok(());
        }
        for s in batch {
            if s.ts.kind() != self.ts_kind {
                return Err(Error::TimestampKindMismatch {
                    expected: self.ts_kind,
                    actual: s.ts.kind(),
                });
            }
        }
        let mut prev_block_max = self.samples.last().map(|s| s.ts);
        let mut staged_blocks: Vec<Vec<SampleBits>> = Vec::new();
        for chunk in batch.chunks(self.block_capacity as usize) {
            if let Some(prev_max) = prev_block_max {
                if Self::cmp_ts(chunk[0].ts, prev_max)? != Ordering::Greater {
                    return Err(Error::NonMonotonicTimestamp {
                        prev: prev_max,
                        current: chunk[0].ts,
                    });
                }
            }
            for w in chunk.windows(2) {
                Self::check_chunk_delta(w[0].ts, w[1].ts)?;
            }
            prev_block_max = Some(chunk[chunk.len() - 1].ts);
            staged_blocks.push(chunk.to_vec());
        }
        for blk in staged_blocks {
            self.samples.extend_from_slice(&blk);
            self.blocks.push(blk);
        }
        Ok(())
    }

    pub fn query(&self, start: Timestamp, end: Timestamp) -> Result<Vec<SampleBits>, Error> {
        if start.kind() != self.ts_kind {
            return Err(Error::TimestampKindMismatch {
                expected: self.ts_kind,
                actual: start.kind(),
            });
        }
        if end.kind() != self.ts_kind {
            return Err(Error::TimestampKindMismatch {
                expected: self.ts_kind,
                actual: end.kind(),
            });
        }
        if Self::cmp_ts(start, end)? == Ordering::Greater {
            return Err(Error::InvalidQueryRange { start, end });
        }
        let mut out = Vec::new();
        for &s in &self.samples {
            if Self::cmp_ts(s.ts, start)? != Ordering::Less
                && Self::cmp_ts(s.ts, end)? != Ordering::Greater
            {
                out.push(s);
            }
        }
        Ok(out)
    }

    pub fn block_summaries(&self) -> Vec<OracleBlockSummary> {
        self.blocks
            .iter()
            .enumerate()
            .map(|(seq, blk)| {
                let mut flags: u16 = 0;
                let mut non_nans: Vec<f64> = Vec::new();
                for s in blk {
                    let b = s.value_bits;
                    let exp = (b >> 52) & 0x7FF;
                    let frac = b & 0x000F_FFFF_FFFF_FFFF;
                    if exp == 0x7FF && frac != 0 {
                        flags |= Self::FLAG_HAS_NAN;
                    } else {
                        if exp == 0x7FF && frac == 0 {
                            flags |= Self::FLAG_HAS_INF;
                        }
                        if b == 0x8000_0000_0000_0000 {
                            flags |= Self::FLAG_HAS_NEG_ZERO;
                        }
                        if exp == 0 && frac != 0 {
                            flags |= Self::FLAG_HAS_SUBNORMAL;
                        }
                        non_nans.push(f64::from_bits(b));
                    }
                }
                let (min_val_bits, max_val_bits, sum_bits) = if non_nans.is_empty() {
                    flags |= Self::FLAG_ALL_NAN;
                    (
                        Self::CANONICAL_QNAN,
                        Self::CANONICAL_QNAN,
                        Self::CANONICAL_QNAN,
                    )
                } else {
                    let mut mn = non_nans[0];
                    let mut mx = non_nans[0];
                    for &v in &non_nans[1..] {
                        if v.total_cmp(&mn) == Ordering::Less {
                            mn = v;
                        }
                        if v.total_cmp(&mx) == Ordering::Greater {
                            mx = v;
                        }
                    }
                    let sum_bits = if (flags & Self::FLAG_HAS_NAN) != 0 {
                        Self::CANONICAL_QNAN
                    } else {
                        let mut acc = f64::from_bits(blk[0].value_bits);
                        for s in &blk[1..] {
                            acc += f64::from_bits(s.value_bits);
                        }
                        if acc.is_nan() {
                            Self::CANONICAL_QNAN
                        } else {
                            acc.to_bits()
                        }
                    };
                    (mn.to_bits(), mx.to_bits(), sum_bits)
                };
                OracleBlockSummary {
                    block_seq: seq as u32,
                    count: blk.len() as u32,
                    block_flags: flags,
                    min_ts: blk[0].ts,
                    max_ts: blk[blk.len() - 1].ts,
                    min_val_bits,
                    max_val_bits,
                    sum_bits,
                }
            })
            .collect()
    }
}

/// Independent MSB-first bit builder used ONLY in hostile-input tests to forge raw bitstreams.
pub struct RawBitBuilder {
    buf: Vec<u8>,
    cur: u8,
    pos: u8,
}

impl RawBitBuilder {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            cur: 0,
            pos: 0,
        }
    }

    pub fn push_bits(&mut self, value: u64, nbits: u8) {
        for shift in (0..nbits).rev() {
            let bit = ((value >> shift) & 1) as u8;
            self.cur |= bit << (7 - self.pos);
            self.pos += 1;
            if self.pos == 8 {
                self.buf.push(self.cur);
                self.cur = 0;
                self.pos = 0;
            }
        }
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) {
        assert_eq!(self.pos, 0);
        self.buf.extend_from_slice(bytes);
    }

    pub fn finish(mut self) -> Vec<u8> {
        if self.pos > 0 {
            self.buf.push(self.cur);
        }
        self.buf
    }
}

/// Recomputes `header_crc32c` (bytes 64..68) and footer `block_crc32c` (last 4 bytes)
/// for a mutated block frame slice `[header(72) || payload || footer(8)]`.
pub fn recompute_block_header_and_footer_crcs(frame: &mut [u8]) {
    let hcrc = chimp_ts_micro::crc32c(&frame[0..64]);
    frame[64..68].copy_from_slice(&hcrc.to_le_bytes());
    let body_len = frame.len() - 8;
    let bcrc = chimp_ts_micro::crc32c(&frame[0..body_len]);
    frame[body_len + 4..body_len + 8].copy_from_slice(&bcrc.to_le_bytes());
}
