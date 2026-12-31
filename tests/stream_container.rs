#![forbid(unsafe_code)]

mod support;

use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};

use chimp_ts_micro::{
    crc32c, Error, SampleBits, StoreReader, StoreWriter, StreamCodecId, StreamDecoder,
    StreamEncoder, StreamFooter, StreamHeader, StreamReader, Timestamp, TsKind, BLOCK_FLAG_ALL_NAN,
    BLOCK_FLAG_HAS_NAN, BLOCK_FLAG_HAS_NEG_ZERO, CANONICAL_QNAN_BITS, MAX_BLOCK_SAMPLES,
    MAX_STREAM_BLOCKS, MAX_STREAM_BYTES, MAX_STREAM_INDEX_BYTES, MIN_STREAM_BYTES,
    STREAM_FOOTER_BYTES, STREAM_HEADER_BYTES, STREAM_INDEX_ENTRY_BYTES, STREAM_INDEX_HEADER_BYTES,
    STREAM_INDEX_OVERHEAD_BYTES,
};

use support::vectors::*;
use support::{hex_decode, CountingReader, FailingSink, ReferenceOracle, SplitMix64, TempDir};

/// Strict `Read`-only wrapper (intentionally does NOT implement `Seek`).
struct PipeOnlyReader<R> {
    inner: R,
}

impl<R: Read> Read for PipeOnlyReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

/// Instrumented `Read + Seek` spy recording the largest single `read()` buffer requested.
struct MaxReadSpy<R> {
    inner: R,
    max_single_read: usize,
    read_calls: usize,
}

impl<R> MaxReadSpy<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            max_single_read: 0,
            read_calls: 0,
        }
    }
}

impl<R: Read> Read for MaxReadSpy<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_calls += 1;
        self.max_single_read = self.max_single_read.max(buf.len());
        self.inner.read(buf)
    }
}

impl<R: Seek> Seek for MaxReadSpy<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

/// Virtual seekable reader that reports an arbitrary large `file_len` without allocating it.
struct VirtualLengthReader {
    len: u64,
    pos: u64,
    reads: usize,
}

impl Read for VirtualLengthReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        Ok(0)
    }
}

impl Seek for VirtualLengthReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let next = match pos {
            SeekFrom::Start(off) => off,
            SeekFrom::End(delta) => (self.len as i128 + i128::from(delta)) as u64,
            SeekFrom::Current(delta) => (self.pos as i128 + i128::from(delta)) as u64,
        };
        self.pos = next;
        Ok(next)
    }
}

fn encode_stream_vec(ts_kind: TsKind, block_capacity: u32, samples: &[SampleBits]) -> Vec<u8> {
    let mut enc = StreamEncoder::new(Vec::new(), ts_kind, StreamCodecId::Chimp128, block_capacity)
        .expect("create stream encoder");
    enc.push_batch(samples).expect("push_batch");
    let (buf, _stats) = enc.finish().expect("finish stream");
    buf
}

fn resign_sfi1_and_sfe1(raw: &mut [u8]) {
    let file_len = raw.len();
    let footer_start = file_len - STREAM_FOOTER_BYTES;
    let index_offset =
        u64::from_le_bytes(raw[footer_start + 8..footer_start + 16].try_into().unwrap()) as usize;
    let index_len = u32::from_le_bytes(
        raw[footer_start + 16..footer_start + 20]
            .try_into()
            .unwrap(),
    ) as usize;
    let index_crc = crc32c(&raw[index_offset..index_offset + index_len - 4]);
    raw[index_offset + index_len - 4..index_offset + index_len]
        .copy_from_slice(&index_crc.to_le_bytes());
    raw[footer_start + 20..footer_start + 24].copy_from_slice(&index_crc.to_le_bytes());
    let footer_crc = crc32c(&raw[footer_start..footer_start + 28]);
    raw[footer_start + 28..footer_start + 32].copy_from_slice(&footer_crc.to_le_bytes());
}

#[test]
fn stream_open_is_o1_three_reads_on_200_blocks() {
    let mut samples = Vec::with_capacity(800);
    for i in 0..800i64 {
        samples.push(SampleBits {
            ts: Timestamp::I64(10_000 + i * 10),
            value_bits: (100.0 + (i as f64) * 0.25).to_bits(),
        });
    }
    let raw = encode_stream_vec(TsKind::I64, 4, &samples);
    let file_len = raw.len() as u64;

    let reader =
        StreamReader::open(CountingReader::new(Cursor::new(raw))).expect("open 200 blocks");
    assert_eq!(reader.entries().len(), 200);
    let index_offset = reader.footer().index_offset;
    let expected_index_len = (STREAM_INDEX_OVERHEAD_BYTES + 200 * STREAM_INDEX_ENTRY_BYTES) as u64;
    assert_eq!(
        u64::from(reader.footer().index_byte_len),
        expected_index_len
    );

    // Exact 3 reads: header [0, 32), footer [EOF-32, EOF), index [index_offset, EOF-32).
    let expected_ranges = vec![
        (0u64, STREAM_HEADER_BYTES as u64),
        (file_len - STREAM_FOOTER_BYTES as u64, file_len),
        (index_offset, file_len - STREAM_FOOTER_BYTES as u64),
    ];
    assert_eq!(reader.reader().ranges(), expected_ranges.as_slice());
    assert_eq!(
        reader.reader().bytes_read(),
        (STREAM_HEADER_BYTES as u64) + (STREAM_FOOTER_BYTES as u64) + expected_index_len
    );
    assert!(
        !reader
            .reader()
            .touched_range(STREAM_HEADER_BYTES as u64, index_offset),
        "StreamReader::open must read zero block payload bytes"
    );
}

#[test]
fn stream_range_query_and_cursor_streaming_bit_exact() {
    // 1. I64 negative and zero-straddling series.
    let i64_samples = v6_i64_negative_and_straddling_samples();
    let mut i64_oracle = ReferenceOracle::new(TsKind::I64, 3);
    i64_oracle.append(&i64_samples).unwrap();
    let i64_raw = encode_stream_vec(TsKind::I64, 3, &i64_samples);

    let mut i64_reader =
        StreamReader::open(CountingReader::new(Cursor::new(i64_raw))).expect("open i64 stream");
    let i64_queries = [
        (-500, -301),
        (-300, -300),
        (-250, 5),
        (-199, -101),
        (-300, 300),
        (301, 900),
    ];
    for (s, e) in i64_queries {
        let start = Timestamp::I64(s);
        let end = Timestamp::I64(e);
        let expected = i64_oracle.query(start, end).unwrap();

        i64_reader.reader_mut().reset_counts();
        let (got_bits, stats_bits) = i64_reader.query_bits(start, end).unwrap();
        let ranges_bits = i64_reader.reader().ranges().to_vec();
        assert_eq!(got_bits, expected);

        i64_reader.reader_mut().reset_counts();
        let mut iter = i64_reader.query_iter(start, end).unwrap();
        let got_iter: Vec<SampleBits> = iter.by_ref().collect::<Result<_, _>>().unwrap();
        let stats_iter = iter.stats();
        let ranges_iter = i64_reader.reader().ranges().to_vec();
        assert_eq!(got_iter, expected);
        assert_eq!(stats_iter, stats_bits);
        assert_eq!(ranges_iter, ranges_bits);
    }

    // 2. U64 straddling 2^63 + multi-block randomized series.
    let mut rng = SplitMix64::new(0x0202_0202_1122_3344);
    let mut u64_samples = v7_u64_straddling_2_63_samples();
    let mut cur_ts = U64_HALF + 400;
    for _ in 0..120 {
        cur_ts += 1 + rng.gen_range_u64(500);
        u64_samples.push(SampleBits {
            ts: Timestamp::U64(cur_ts),
            value_bits: rng.next_u64(),
        });
    }
    let mut u64_oracle = ReferenceOracle::new(TsKind::U64, 5);
    u64_oracle.append(&u64_samples).unwrap();
    let u64_raw = encode_stream_vec(TsKind::U64, 5, &u64_samples);
    let mut u64_reader = StreamReader::open(Cursor::new(u64_raw)).expect("open u64 stream");

    let u64_queries = [
        (U64_HALF - 200, U64_HALF + 10),
        (U64_HALF, U64_HALF),
        (U64_HALF - 500, cur_ts + 10),
        (U64_HALF + 301, U64_HALF + 399),
    ];
    for (s, e) in u64_queries {
        let start = Timestamp::U64(s);
        let end = Timestamp::U64(e);
        let expected = u64_oracle.query(start, end).unwrap();
        let (got_bits, _) = u64_reader.query_bits(start, end).unwrap();
        let got_iter: Vec<SampleBits> = u64_reader
            .query_iter(start, end)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(got_bits, expected);
        assert_eq!(got_iter, expected);
    }
}

#[test]
fn stream_decoder_forward_only_pipe_no_seek_and_truncated_exit_1() {
    let samples = v4_all_samples();
    let raw = encode_stream_vec(TsKind::I64, 4, &samples);

    // Full forward-only decode without Seek.
    let pipe = PipeOnlyReader {
        inner: Cursor::new(raw.clone()),
    };
    let dec = StreamDecoder::new(pipe).expect("init forward decoder");
    let (decoded, report) = dec.decode_all().expect("decode all via pipe");
    assert_eq!(decoded, samples);
    assert_eq!(report.blocks_verified, 3);
    assert_eq!(report.samples_verified, samples.len() as u64);
    assert_eq!(report.file_bytes, raw.len() as u64);

    // Trailing byte after SFE1 must fail closed with exit code 1.
    let mut with_trailing = raw.clone();
    with_trailing.push(0x00);
    let err = StreamDecoder::new(PipeOnlyReader {
        inner: Cursor::new(with_trailing),
    })
    .unwrap()
    .verify_all()
    .unwrap_err();
    assert_eq!(err.exit_code(), 1);
    assert!(matches!(
        err,
        Error::InvalidStreamFooter { field: "eof", .. }
    ));

    // Empty input and truncated prefixes map to TruncatedStream (exit code 1).
    let empty_err = match StreamDecoder::new(PipeOnlyReader {
        inner: Cursor::new(Vec::<u8>::new()),
    }) {
        Ok(_) => panic!("empty stream must fail"),
        Err(e) => e,
    };
    assert_eq!(empty_err.exit_code(), 1);
    assert!(matches!(
        empty_err,
        Error::TruncatedStream { bytes_consumed: 0 }
    ));

    let mid_header_err = match StreamDecoder::new(PipeOnlyReader {
        inner: Cursor::new(raw[..17].to_vec()),
    }) {
        Ok(_) => panic!("mid-header truncation must fail"),
        Err(e) => e,
    };
    assert_eq!(mid_header_err.exit_code(), 1);
    assert!(matches!(
        mid_header_err,
        Error::TruncatedStream { bytes_consumed: 17 }
    ));

    for cut in [
        32usize,
        36,
        100,
        raw.len() - 40,
        raw.len() - 10,
        raw.len() - 1,
    ] {
        let dec = StreamDecoder::new(PipeOnlyReader {
            inner: Cursor::new(raw[..cut].to_vec()),
        })
        .expect("header intact");
        let err = dec.verify_all().unwrap_err();
        assert_eq!(err.exit_code(), 1, "cut={cut} must exit 1");
        assert!(
            matches!(err, Error::TruncatedStream { .. }),
            "cut={cut} expected TruncatedStream, got {err:?}"
        );
    }
}

#[test]
fn zero_decode_aggregate_pushdown_v1_and_v2() {
    // Build a 6-block series exercising:
    // Block 0: [100..103] finite values
    // Block 1: [200..203] all -0.0
    // Block 2: [300..303] all -0.0
    // Block 3: [400..403] ALL_NAN (qNaN & sNaN payloads)
    // Block 4: [500..503] ALL_NAN
    // Block 5: [600..603] finite values including +Inf and subnormal
    let samples = vec![
        // Block 0
        SampleBits {
            ts: Timestamp::I64(100),
            value_bits: 1.5f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(101),
            value_bits: (-3.25f64).to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(102),
            value_bits: 4.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(103),
            value_bits: 2.25f64.to_bits(),
        },
        // Block 1: all -0.0
        SampleBits {
            ts: Timestamp::I64(200),
            value_bits: 0x8000_0000_0000_0000,
        },
        SampleBits {
            ts: Timestamp::I64(201),
            value_bits: 0x8000_0000_0000_0000,
        },
        SampleBits {
            ts: Timestamp::I64(202),
            value_bits: 0x8000_0000_0000_0000,
        },
        SampleBits {
            ts: Timestamp::I64(203),
            value_bits: 0x8000_0000_0000_0000,
        },
        // Block 2: all -0.0
        SampleBits {
            ts: Timestamp::I64(300),
            value_bits: 0x8000_0000_0000_0000,
        },
        SampleBits {
            ts: Timestamp::I64(301),
            value_bits: 0x8000_0000_0000_0000,
        },
        SampleBits {
            ts: Timestamp::I64(302),
            value_bits: 0x8000_0000_0000_0000,
        },
        SampleBits {
            ts: Timestamp::I64(303),
            value_bits: 0x8000_0000_0000_0000,
        },
        // Block 3: ALL_NAN
        SampleBits {
            ts: Timestamp::I64(400),
            value_bits: 0x7ff8_0000_0000_0000,
        },
        SampleBits {
            ts: Timestamp::I64(401),
            value_bits: 0xfff8_0000_0000_1337,
        },
        SampleBits {
            ts: Timestamp::I64(402),
            value_bits: 0x7ff0_0000_0000_0001,
        },
        SampleBits {
            ts: Timestamp::I64(403),
            value_bits: 0x7ff8_0000_0000_0042,
        },
        // Block 4: ALL_NAN
        SampleBits {
            ts: Timestamp::I64(500),
            value_bits: 0x7ff8_0000_0000_0000,
        },
        SampleBits {
            ts: Timestamp::I64(501),
            value_bits: 0x7ff0_0000_0000_0009,
        },
        SampleBits {
            ts: Timestamp::I64(502),
            value_bits: 0xfff8_0000_0000_beef,
        },
        SampleBits {
            ts: Timestamp::I64(503),
            value_bits: 0x7ff8_0000_0000_0000,
        },
        // Block 5: finite + subnormal
        SampleBits {
            ts: Timestamp::I64(600),
            value_bits: 0x0000_0000_0000_0001,
        },
        SampleBits {
            ts: Timestamp::I64(601),
            value_bits: 10.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(602),
            value_bits: 20.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(603),
            value_bits: 30.0f64.to_bits(),
        },
    ];

    let dir = TempDir::new("agg_v1_v2");
    let v1_path = dir.file("agg.chimpts");
    let mut w = StoreWriter::create(&v1_path, TsKind::I64, 4).unwrap();
    w.append_bits(&samples).unwrap();
    let v1_raw = std::fs::read(&v1_path).unwrap();
    let v2_raw = encode_stream_vec(TsKind::I64, 4, &samples);

    let mut r1 = StoreReader::open(CountingReader::new(Cursor::new(v1_raw))).unwrap();
    let mut r2 = StreamReader::open(CountingReader::new(Cursor::new(v2_raw))).unwrap();

    // Case A: Empty range between blocks [150, 199] -> zero reads, None fields.
    r1.reader_mut().reset_counts();
    r2.reader_mut().reset_counts();
    let a1 = r1
        .aggregate(Timestamp::I64(150), Timestamp::I64(199))
        .unwrap();
    let a2 = r2
        .aggregate(Timestamp::I64(150), Timestamp::I64(199))
        .unwrap();
    assert_eq!(a1, a2);
    assert_eq!(a1.count, 0);
    assert_eq!(a1.block_flags, 0);
    assert_eq!(a1.min_val_bits, None);
    assert_eq!(a1.max_val_bits, None);
    assert_eq!(a1.sum_bits, None);
    assert_eq!(r1.reader().bytes_read(), 0);
    assert_eq!(r2.reader().bytes_read(), 0);

    // Case B: All -0.0 multi-block fully enclosed [200, 303] -> zero payload reads & sum == -0.0!
    r1.reader_mut().reset_counts();
    r2.reader_mut().reset_counts();
    let b1 = r1
        .aggregate(Timestamp::I64(200), Timestamp::I64(303))
        .unwrap();
    let b2 = r2
        .aggregate(Timestamp::I64(200), Timestamp::I64(303))
        .unwrap();
    assert_eq!(b1, b2);
    assert_eq!(b1.count, 8);
    assert_eq!(b1.blocks_scanned, 0);
    assert_eq!(b1.blocks_metadata_only, 2);
    assert_eq!(b1.blocks_pruned, 4);
    assert_eq!(b1.payload_bytes_read, 0);
    assert_eq!(r1.reader().bytes_read(), 0);
    assert_eq!(r2.reader().bytes_read(), 0);
    assert_eq!(b1.block_flags, BLOCK_FLAG_HAS_NEG_ZERO);
    assert_eq!(b1.min_val_bits, Some(0x8000_0000_0000_0000));
    assert_eq!(b1.max_val_bits, Some(0x8000_0000_0000_0000));
    assert_eq!(b1.sum_bits, Some(0x8000_0000_0000_0000));

    // Case C: Pure ALL_NAN multi-block [400, 503] -> HAS_NAN | ALL_NAN, canonical qNaN, 0 reads.
    r1.reader_mut().reset_counts();
    r2.reader_mut().reset_counts();
    let c1 = r1
        .aggregate(Timestamp::I64(400), Timestamp::I64(503))
        .unwrap();
    let c2 = r2
        .aggregate(Timestamp::I64(400), Timestamp::I64(503))
        .unwrap();
    assert_eq!(c1, c2);
    assert_eq!(c1.count, 8);
    assert_eq!(c1.blocks_scanned, 0);
    assert_eq!(c1.blocks_metadata_only, 2);
    assert_eq!(r1.reader().bytes_read(), 0);
    assert_eq!(r2.reader().bytes_read(), 0);
    assert_eq!(c1.block_flags, BLOCK_FLAG_HAS_NAN | BLOCK_FLAG_ALL_NAN);
    assert_eq!(c1.min_val_bits, Some(CANONICAL_QNAN_BITS));
    assert_eq!(c1.max_val_bits, Some(CANONICAL_QNAN_BITS));
    assert_eq!(c1.sum_bits, Some(CANONICAL_QNAN_BITS));

    // Case D: Mixed ALL_NAN + finite with 2 boundary blocks and 4 interior blocks [101, 602]:
    // Interior blocks 1..=4 are metadata-only (0 payload reads!), only blocks 0 and 5 are decoded!
    // ALL_NAN MUST be cleared while HAS_NAN remains set!
    r1.reader_mut().reset_counts();
    r2.reader_mut().reset_counts();
    let d1 = r1
        .aggregate(Timestamp::I64(101), Timestamp::I64(602))
        .unwrap();
    let d2 = r2
        .aggregate(Timestamp::I64(101), Timestamp::I64(602))
        .unwrap();
    assert_eq!(d1, d2);
    assert_eq!(d1.count, 22);
    assert_eq!(d1.blocks_scanned, 2);
    assert_eq!(d1.blocks_metadata_only, 4);
    assert_eq!(d1.blocks_pruned, 0);
    assert_ne!(d1.block_flags & BLOCK_FLAG_HAS_NAN, 0);
    assert_eq!(
        d1.block_flags & BLOCK_FLAG_ALL_NAN,
        0,
        "mixed ALL_NAN + finite range must clear BLOCK_FLAG_ALL_NAN"
    );
    assert_eq!(d1.min_val_bits, Some((-3.25f64).to_bits()));
    assert_eq!(d1.max_val_bits, Some(20.0f64.to_bits()));
    assert_eq!(d1.sum_bits, Some(CANONICAL_QNAN_BITS));

    // Verify interior blocks 1..=4 payload byte ranges were never touched on r2!
    for blk_idx in 1..=4 {
        let e = r2.entries()[blk_idx];
        let start_off = e.file_offset;
        let end_off = e.file_offset + 72 + u64::from(e.ts_byte_len) + u64::from(e.val_byte_len) + 8;
        assert!(
            !r2.reader().touched_range(start_off, end_off),
            "interior block {blk_idx} must not be read during aggregate"
        );
    }
}

#[test]
fn stream_empty_zero_block_container_roundtrip() {
    let enc = StreamEncoder::new(Vec::new(), TsKind::I64, StreamCodecId::Chimp128, 16)
        .expect("new encoder");
    let (raw, stats) = enc.finish().expect("finish empty");
    assert_eq!(raw.len() as u64, MIN_STREAM_BYTES);
    assert_eq!(raw.len(), 84);
    assert_eq!(stats.file_bytes, 84);
    assert_eq!(stats.blocks_written, 0);
    assert_eq!(stats.samples_written, 0);

    let mut reader = StreamReader::open(Cursor::new(raw.clone())).expect("open empty stream");
    assert!(reader.entries().is_empty());
    let (rows, qstats) = reader
        .query_bits(Timestamp::I64(i64::MIN), Timestamp::I64(i64::MAX))
        .unwrap();
    assert!(rows.is_empty());
    assert_eq!(qstats.blocks_total, 0);
    let iter_rows: Vec<SampleBits> = reader
        .query_iter(Timestamp::I64(-10), Timestamp::I64(10))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(iter_rows.is_empty());
    let agg = reader
        .aggregate(Timestamp::I64(-10), Timestamp::I64(10))
        .unwrap();
    assert_eq!(agg.count, 0);
    assert_eq!(agg.min_val_bits, None);
    let vrep = reader.verify_all().unwrap();
    assert_eq!(vrep.file_bytes, 84);
    assert_eq!(vrep.blocks_verified, 0);

    let dec = StreamDecoder::new(PipeOnlyReader {
        inner: Cursor::new(raw),
    })
    .expect("open empty pipe decoder");
    let (dec_rows, dec_rep) = dec.decode_all().unwrap();
    assert!(dec_rows.is_empty());
    assert_eq!(dec_rep, vrep);
}

#[test]
fn stream_corrupt_header_footer_index_spliced_header_and_forged_index_mismatch_fail_closed() {
    let samples = v4_all_samples();
    let raw = encode_stream_vec(TsKind::I64, 4, &samples);

    // 1. Corrupt header CRC -> StreamHeaderChecksumMismatch (exit 1).
    let mut bad_hdr = raw.clone();
    bad_hdr[12] ^= 0x01;
    let err = StreamReader::open(Cursor::new(bad_hdr.clone()))
        .err()
        .unwrap();
    assert!(matches!(err, Error::StreamHeaderChecksumMismatch { .. }));
    assert_eq!(err.exit_code(), 1);
    let err_dec = StreamDecoder::new(PipeOnlyReader {
        inner: Cursor::new(bad_hdr),
    })
    .err()
    .unwrap();
    assert!(matches!(
        err_dec,
        Error::StreamHeaderChecksumMismatch { .. }
    ));

    // 2. Corrupt footer CRC -> StreamFooterChecksumMismatch (exit 1).
    let mut bad_ftr = raw.clone();
    let last = bad_ftr.len() - 1;
    bad_ftr[last] ^= 0x80;
    let err = StreamReader::open(Cursor::new(bad_ftr.clone()))
        .err()
        .unwrap();
    assert!(matches!(err, Error::StreamFooterChecksumMismatch { .. }));
    assert_eq!(err.exit_code(), 1);
    let err_dec = StreamDecoder::new(PipeOnlyReader {
        inner: Cursor::new(bad_ftr),
    })
    .unwrap()
    .verify_all()
    .unwrap_err();
    assert!(matches!(
        err_dec,
        Error::StreamFooterChecksumMismatch { .. }
    ));

    // 3. Corrupt SFI1 index CRC -> StreamIndexChecksumMismatch (exit 1).
    let mut bad_idx = raw.clone();
    let idx_off = StreamReader::open(Cursor::new(raw.clone()))
        .unwrap()
        .footer()
        .index_offset as usize;
    bad_idx[idx_off + STREAM_INDEX_HEADER_BYTES + 4] ^= 0x01;
    let err = StreamReader::open(Cursor::new(bad_idx.clone()))
        .err()
        .unwrap();
    assert!(matches!(err, Error::StreamIndexChecksumMismatch { .. }));
    assert_eq!(err.exit_code(), 1);
    let err_dec = StreamDecoder::new(PipeOnlyReader {
        inner: Cursor::new(bad_idx),
    })
    .unwrap()
    .verify_all()
    .unwrap_err();
    assert!(matches!(err_dec, Error::StreamIndexChecksumMismatch { .. }));

    // 4. Spliced valid header (different block_capacity -> different header_crc32c) -> InvalidStreamFooter!
    let mut spliced = raw.clone();
    let alt_hdr = StreamHeader::new(TsKind::I64, StreamCodecId::Chimp128, 8).unwrap();
    spliced[0..STREAM_HEADER_BYTES].copy_from_slice(&alt_hdr.to_bytes());
    let err = StreamReader::open(Cursor::new(spliced.clone()))
        .err()
        .unwrap();
    assert!(matches!(
        err,
        Error::InvalidStreamFooter {
            field: "stream_header_crc32c",
            ..
        }
    ));
    assert_eq!(err.exit_code(), 1);
    let err_dec = StreamDecoder::new(PipeOnlyReader {
        inner: Cursor::new(spliced),
    })
    .unwrap()
    .verify_all()
    .unwrap_err();
    assert!(matches!(
        err_dec,
        Error::InvalidStreamFooter {
            field: "stream_header_crc32c",
            ..
        }
    ));

    // 5. Forged SFI1 entry (re-signed CRCs) disagreeing with SFB1 block header -> InvalidStreamIndex on decode!
    let mut forged = raw.clone();
    // Mutate entry 0's sum_bits (offset 64..72 within entry 0) and re-sign SFI1 + SFE1.
    let sum_off = idx_off + STREAM_INDEX_HEADER_BYTES + 64;
    forged[sum_off] ^= 0x01;
    resign_sfi1_and_sfe1(&mut forged);

    let mut sr = StreamReader::open(Cursor::new(forged.clone())).expect("open checks index only");
    let err = sr.verify_all().unwrap_err();
    assert!(matches!(err, Error::InvalidStreamIndex { .. }));
    assert_eq!(err.exit_code(), 1);
    let err_dec = StreamDecoder::new(PipeOnlyReader {
        inner: Cursor::new(forged),
    })
    .unwrap()
    .verify_all()
    .unwrap_err();
    assert!(matches!(err_dec, Error::InvalidStreamIndex { .. }));

    // 6. Unsupported codec id with valid header CRC -> UnsupportedCodec (exit 1).
    let mut bad_codec = raw.clone();
    bad_codec[11] = 99;
    let hcrc = crc32c(&bad_codec[0..28]);
    bad_codec[28..32].copy_from_slice(&hcrc.to_le_bytes());
    let err = StreamReader::open(Cursor::new(bad_codec)).err().unwrap();
    assert!(matches!(err, Error::UnsupportedCodec { codec_id: 99 }));
    assert_eq!(err.exit_code(), 1);
}

#[test]
fn stream_forged_offsets_wrapping_counts_and_overlapping_index_fail_closed() {
    let samples = v4_all_samples();
    let raw = encode_stream_vec(TsKind::I64, 4, &samples);
    let header_crc = StreamReader::open(Cursor::new(raw.clone()))
        .unwrap()
        .header()
        .header_crc32c;

    let make_forged_footer =
        |block_count: u32, index_offset: u64, index_byte_len: u32| -> Vec<u8> {
            let mut buf = raw.clone();
            let footer = StreamFooter {
                block_count,
                index_offset,
                index_byte_len,
                index_crc32c: 0,
                stream_header_crc32c: header_crc,
                footer_crc32c: 0,
            };
            let fstart = buf.len() - STREAM_FOOTER_BYTES;
            buf[fstart..].copy_from_slice(&footer.to_bytes());
            buf
        };

    // 1. index_offset = u64::MAX -> InvalidStreamFooter (exit 1), bounded reads <= 72 B.
    let buf = make_forged_footer(3, u64::MAX, 236);
    let mut spy = MaxReadSpy::new(Cursor::new(buf));
    let err = StreamReader::open(&mut spy).err().unwrap();
    assert!(matches!(err, Error::InvalidStreamFooter { .. }));
    assert_eq!(err.exit_code(), 1);
    assert!(spy.max_single_read <= 72);

    // 2. index_byte_len = u32::MAX -> InvalidStreamFooter (exit 1), bounded reads <= 72 B.
    let buf = make_forged_footer(3, 32, u32::MAX);
    let mut spy = MaxReadSpy::new(Cursor::new(buf));
    let err = StreamReader::open(&mut spy).err().unwrap();
    assert!(matches!(err, Error::InvalidStreamFooter { .. }));
    assert_eq!(err.exit_code(), 1);
    assert!(spy.max_single_read <= 72);

    // 3. u32-wrapping block_count = 59_652_324 (20 + 72 * 59_652_324 == 52 mod 2^32) -> MAX_STREAM_BLOCKS!
    let buf = make_forged_footer(59_652_324, 32, 52);
    let mut spy = MaxReadSpy::new(Cursor::new(buf));
    let err = StreamReader::open(&mut spy).err().unwrap();
    assert!(matches!(
        err,
        Error::ResourceLimitExceeded {
            limit: "MAX_STREAM_BLOCKS",
            actual: 59_652_324,
            max
        } if max == u64::from(MAX_STREAM_BLOCKS)
    ));
    assert_eq!(err.exit_code(), 2);
    assert!(spy.max_single_read <= 72);

    // 4. index_offset < 32 -> InvalidStreamFooter (exit 1).
    let buf = make_forged_footer(3, 16, 236);
    let mut spy = MaxReadSpy::new(Cursor::new(buf));
    let err = StreamReader::open(&mut spy).err().unwrap();
    assert!(matches!(err, Error::InvalidStreamFooter { .. }));
    assert_eq!(err.exit_code(), 1);
    assert!(spy.max_single_read <= 72);

    // 5. index_offset + index_byte_len != file_len - 32 -> InvalidStreamFooter (exit 1).
    let buf = make_forged_footer(3, 40, 236);
    let mut spy = MaxReadSpy::new(Cursor::new(buf));
    let err = StreamReader::open(&mut spy).err().unwrap();
    assert!(matches!(err, Error::InvalidStreamFooter { .. }));
    assert_eq!(err.exit_code(), 1);
    assert!(spy.max_single_read <= 72);

    // 6. index_byte_len > MAX_STREAM_INDEX_BYTES -> rejected before any index read.
    let buf = make_forged_footer(3, 32, MAX_STREAM_INDEX_BYTES + 1);
    let mut spy = MaxReadSpy::new(Cursor::new(buf));
    let err = StreamReader::open(&mut spy).err().unwrap();
    assert!(matches!(err, Error::InvalidStreamFooter { .. }));
    assert!(spy.max_single_read <= 72);

    // 7. file_len > MAX_STREAM_BYTES -> ResourceLimitExceeded with ZERO reads!
    let mut vreader = VirtualLengthReader {
        len: MAX_STREAM_BYTES + 1,
        pos: 0,
        reads: 0,
    };
    let err = StreamReader::open(&mut vreader).err().unwrap();
    assert!(matches!(
        err,
        Error::ResourceLimitExceeded {
            limit: "MAX_STREAM_BYTES",
            ..
        }
    ));
    assert_eq!(err.exit_code(), 2);
    assert_eq!(vreader.reads, 0);

    // 8. Forged SFI1 with overlapping timestamps (min_ts[1] < max_ts[0]) -> NonMonotonicBlockTimestamp (exit 1).
    let idx_off = StreamReader::open(Cursor::new(raw.clone()))
        .unwrap()
        .footer()
        .index_offset as usize;
    let entry1_min_ts_off = idx_off + STREAM_INDEX_HEADER_BYTES + STREAM_INDEX_ENTRY_BYTES + 32;

    let mut overlap = raw.clone();
    overlap[entry1_min_ts_off..entry1_min_ts_off + 8].copy_from_slice(&1025i64.to_le_bytes());
    resign_sfi1_and_sfe1(&mut overlap);
    let err = StreamReader::open(Cursor::new(overlap)).err().unwrap();
    assert!(matches!(err, Error::NonMonotonicBlockTimestamp { .. }));
    assert_eq!(err.exit_code(), 1);

    // 9. Forged SFI1 with duplicate boundary timestamps (min_ts[1] == max_ts[0]) -> NonMonotonicBlockTimestamp (exit 1).
    let mut duplicate = raw.clone();
    duplicate[entry1_min_ts_off..entry1_min_ts_off + 8].copy_from_slice(&1030i64.to_le_bytes());
    resign_sfi1_and_sfe1(&mut duplicate);
    let err = StreamReader::open(Cursor::new(duplicate)).err().unwrap();
    assert!(matches!(err, Error::NonMonotonicBlockTimestamp { .. }));
    assert_eq!(err.exit_code(), 1);
}

#[test]
fn store_reader_query_iter_matches_query_bits_and_counting_reader() {
    let v4 = hex_decode(V4_FULL_FILE_HEX);
    let mut sr = StoreReader::open(CountingReader::new(Cursor::new(v4))).unwrap();

    let ranges = [
        (2000, 2040), // Q1
        (1030, 1030), // Q2
        (2000, 2000), // Q3
        (1031, 1999), // Q4
        (1015, 3060), // Q5
    ];

    for (s, e) in ranges {
        let start = Timestamp::I64(s);
        let end = Timestamp::I64(e);

        sr.reader_mut().reset_counts();
        let (rows_bits, stats_bits) = sr.query_bits(start, end).unwrap();
        let read_ranges_bits = sr.reader().ranges().to_vec();

        sr.reader_mut().reset_counts();
        let mut iter = sr.query_iter(start, end).unwrap();
        let rows_iter: Vec<SampleBits> = iter.by_ref().collect::<Result<_, _>>().unwrap();
        let stats_iter = iter.stats();
        let read_ranges_iter = sr.reader().ranges().to_vec();

        assert_eq!(rows_iter, rows_bits);
        assert_eq!(stats_iter, stats_bits);
        assert_eq!(read_ranges_iter, read_ranges_bits);
    }
}

#[test]
fn stream_encoder_extreme_timestamps_and_huge_gaps() {
    let i64_pair = [
        SampleBits {
            ts: Timestamp::I64(i64::MIN),
            value_bits: 1.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(i64::MAX),
            value_bits: 0x8000_0000_0000_0000,
        },
    ];
    let u64_pair = [
        SampleBits {
            ts: Timestamp::U64(0),
            value_bits: 2.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::U64(u64::MAX),
            value_bits: (-3.5f64).to_bits(),
        },
    ];

    // Inside one block (cap >= 2), gap > i64::MAX fails with DeltaOutOfRange (exit 2).
    let mut enc = StreamEncoder::new(Vec::new(), TsKind::I64, StreamCodecId::Chimp128, 4).unwrap();
    let err = enc.push_batch(&i64_pair).unwrap_err();
    assert!(matches!(err, Error::DeltaOutOfRange { .. }));
    assert_eq!(err.exit_code(), 2);
    assert!(!enc.is_poisoned());
    let _ = enc.finish().unwrap();

    let mut enc = StreamEncoder::new(Vec::new(), TsKind::U64, StreamCodecId::Chimp128, 4).unwrap();
    let err = enc.push_batch(&u64_pair).unwrap_err();
    assert!(matches!(err, Error::DeltaOutOfRange { .. }));
    assert_eq!(err.exit_code(), 2);
    let _ = enc.finish().unwrap();

    // Across blocks via block_capacity == 1: round-trips bit-exact.
    for (kind, pair) in [(TsKind::I64, i64_pair), (TsKind::U64, u64_pair)] {
        let raw = encode_stream_vec(kind, 1, &pair);
        let mut sr = StreamReader::open(Cursor::new(raw.clone())).unwrap();
        assert_eq!(sr.entries().len(), 2);
        let (rows, _) = sr.query_bits(pair[0].ts, pair[1].ts).unwrap();
        assert_eq!(rows, pair);
        let (dec_rows, _) = StreamDecoder::new(Cursor::new(raw))
            .unwrap()
            .decode_all()
            .unwrap();
        assert_eq!(dec_rows, pair);
    }

    // Across blocks via explicit flush_block() with cap == 4: round-trips bit-exact.
    for (kind, pair) in [(TsKind::I64, i64_pair), (TsKind::U64, u64_pair)] {
        let mut enc = StreamEncoder::new(Vec::new(), kind, StreamCodecId::Chimp128, 4).unwrap();
        enc.push(pair[0]).unwrap();
        assert!(enc.flush_block().unwrap().is_some());
        enc.push(pair[1]).unwrap();
        let (raw, stats) = enc.finish().unwrap();
        assert_eq!(stats.blocks_written, 2);
        let (dec_rows, _) = StreamDecoder::new(Cursor::new(raw))
            .unwrap()
            .decode_all()
            .unwrap();
        assert_eq!(dec_rows, pair);
    }
}

#[test]
fn stream_encoder_monotonicity_kind_mismatch_and_push_batch_atomicity() {
    let mut enc = StreamEncoder::new(Vec::new(), TsKind::I64, StreamCodecId::Chimp128, 2).unwrap();

    // Push 2 samples -> flushes block 0 [10, 20].
    enc.push(SampleBits {
        ts: Timestamp::I64(10),
        value_bits: 1.0f64.to_bits(),
    })
    .unwrap();
    enc.push(SampleBits {
        ts: Timestamp::I64(20),
        value_bits: 2.0f64.to_bits(),
    })
    .unwrap();
    assert_eq!(enc.blocks_written(), 1);
    assert_eq!(enc.pending_len(), 0);
    let offset_before = enc.bytes_written();

    // Duplicate timestamp right at block boundary -> NonMonotonicTimestamp (exit 2).
    let err = enc
        .push(SampleBits {
            ts: Timestamp::I64(20),
            value_bits: 3.0f64.to_bits(),
        })
        .unwrap_err();
    assert!(matches!(err, Error::NonMonotonicTimestamp { .. }));
    assert_eq!(err.exit_code(), 2);

    // Out-of-order across two push calls -> NonMonotonicTimestamp.
    let err = enc
        .push(SampleBits {
            ts: Timestamp::I64(15),
            value_bits: 3.0f64.to_bits(),
        })
        .unwrap_err();
    assert!(matches!(err, Error::NonMonotonicTimestamp { .. }));

    // TsKind mismatch -> TimestampKindMismatch.
    let err = enc
        .push(SampleBits {
            ts: Timestamp::U64(30),
            value_bits: 3.0f64.to_bits(),
        })
        .unwrap_err();
    assert!(matches!(err, Error::TimestampKindMismatch { .. }));
    assert_eq!(err.exit_code(), 2);

    // push_batch atomicity: first 2 samples would fill block 1, but sample 3 is non-monotonic.
    // Must leave sink byte-identical, pending untouched, and encoder unpoisoned!
    let bad_batch = [
        SampleBits {
            ts: Timestamp::I64(30),
            value_bits: 3.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(40),
            value_bits: 4.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(40),
            value_bits: 5.0f64.to_bits(),
        },
    ];
    let err = enc.push_batch(&bad_batch).unwrap_err();
    assert!(matches!(err, Error::NonMonotonicTimestamp { .. }));
    assert!(!enc.is_poisoned());
    assert_eq!(enc.blocks_written(), 1);
    assert_eq!(enc.pending_len(), 0);
    assert_eq!(enc.bytes_written(), offset_before);

    // Subsequent valid push_batch + finish succeeds and verifies cleanly.
    let good_batch = [
        SampleBits {
            ts: Timestamp::I64(30),
            value_bits: 3.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(40),
            value_bits: 4.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(50),
            value_bits: 5.0f64.to_bits(),
        },
    ];
    enc.push_batch(&good_batch).unwrap();
    let (raw, stats) = enc.finish().unwrap();
    assert_eq!(stats.blocks_written, 3);
    assert_eq!(stats.samples_written, 5);
    let (decoded, rep) = StreamDecoder::new(Cursor::new(raw))
        .unwrap()
        .decode_all()
        .unwrap();
    assert_eq!(rep.samples_verified, 5);
    assert_eq!(decoded[0].ts, Timestamp::I64(10));
    assert_eq!(decoded[4].ts, Timestamp::I64(50));
}

/// Sink that allows the first `allow_writes` calls to succeed, then injects an I/O error.
struct CountdownFailingSink {
    inner: FailingSink,
    allow_writes: usize,
}

impl Write for CountdownFailingSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.allow_writes == 0 {
            self.inner.fail_on_write = true;
        } else {
            self.allow_writes -= 1;
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[test]
fn stream_encoder_failing_sink_poisoning_and_unsealed_drop() {
    // 1. Write succeeds for the 32-byte header (1 write), then fails on block 0 write.
    let sink = CountdownFailingSink {
        inner: FailingSink::new(Vec::new(), false, false),
        allow_writes: 1,
    };
    let mut enc = StreamEncoder::new(sink, TsKind::I64, StreamCodecId::Chimp128, 2).unwrap();
    let err = enc
        .push_batch(&[
            SampleBits {
                ts: Timestamp::I64(1),
                value_bits: 1.0f64.to_bits(),
            },
            SampleBits {
                ts: Timestamp::I64(2),
                value_bits: 2.0f64.to_bits(),
            },
        ])
        .unwrap_err();
    assert!(matches!(err, Error::Io(_)));
    assert_eq!(err.exit_code(), 2);
    assert!(enc.is_poisoned());

    // Subsequent push, flush_block, and finish all immediately return WriterPoisoned (exit 2).
    assert!(matches!(
        enc.push(SampleBits {
            ts: Timestamp::I64(3),
            value_bits: 3.0f64.to_bits(),
        }),
        Err(Error::WriterPoisoned)
    ));
    assert!(matches!(enc.flush_block(), Err(Error::WriterPoisoned)));
    let fin_err = enc.finish().err().unwrap();
    assert!(matches!(fin_err, Error::WriterPoisoned));
    assert_eq!(fin_err.exit_code(), 2);

    // 2. Dropping an unsealed encoder without calling finish() leaves an unsealed file
    //    that fails closed with exit code 1 on BOTH StreamReader::open and StreamDecoder!
    let mut shared_buf = Vec::new();
    {
        let mut unsealed =
            StreamEncoder::new(&mut shared_buf, TsKind::I64, StreamCodecId::Chimp128, 2).unwrap();
        unsealed
            .push_batch(&[
                SampleBits {
                    ts: Timestamp::I64(10),
                    value_bits: 1.0f64.to_bits(),
                },
                SampleBits {
                    ts: Timestamp::I64(20),
                    value_bits: 2.0f64.to_bits(),
                },
                SampleBits {
                    ts: Timestamp::I64(30),
                    value_bits: 3.0f64.to_bits(),
                },
            ])
            .unwrap();
        // Intentionally drop without calling finish().
    }
    assert!(shared_buf.len() > STREAM_HEADER_BYTES);

    let sr_err = StreamReader::open(Cursor::new(shared_buf.clone()))
        .err()
        .unwrap();
    assert_eq!(sr_err.exit_code(), 1);

    let dec_err = StreamDecoder::new(PipeOnlyReader {
        inner: Cursor::new(shared_buf),
    })
    .unwrap()
    .verify_all()
    .unwrap_err();
    assert_eq!(dec_err.exit_code(), 1);
    assert!(matches!(dec_err, Error::TruncatedStream { .. }));
}

#[test]
fn stream_encoder_byte_cap_tail_reservation_seals_and_decodes_losslessly() {
    // 1. Constructor bounds on StreamEncoder::with_max_stream_bytes.
    let err_low = StreamEncoder::with_max_stream_bytes(
        Vec::new(),
        TsKind::I64,
        StreamCodecId::Chimp128,
        16,
        MIN_STREAM_BYTES - 1,
    )
    .err()
    .unwrap();
    assert!(matches!(err_low, Error::InvalidArgument { .. }));
    assert_eq!(err_low.exit_code(), 2);

    let err_high = StreamEncoder::with_max_stream_bytes(
        Vec::new(),
        TsKind::I64,
        StreamCodecId::Chimp128,
        16,
        MAX_STREAM_BYTES + 1,
    )
    .err()
    .unwrap();
    assert!(matches!(
        err_high,
        Error::ResourceLimitExceeded {
            limit: "MAX_STREAM_BYTES",
            ..
        }
    ));
    assert_eq!(err_high.exit_code(), 2);

    // Exact MIN_STREAM_BYTES (84 B) rejects first push cleanly and still seals an 84 B empty stream.
    let mut min_enc = StreamEncoder::with_max_stream_bytes(
        Vec::new(),
        TsKind::I64,
        StreamCodecId::Chimp128,
        16,
        MIN_STREAM_BYTES,
    )
    .unwrap();
    assert_eq!(min_enc.max_stream_bytes(), MIN_STREAM_BYTES);
    let first_err = min_enc
        .push(SampleBits {
            ts: Timestamp::I64(1),
            value_bits: 1.0f64.to_bits(),
        })
        .unwrap_err();
    assert!(matches!(
        first_err,
        Error::ResourceLimitExceeded {
            limit: "MAX_STREAM_BYTES",
            max,
            ..
        } if max == MIN_STREAM_BYTES
    ));
    assert!(!min_enc.is_poisoned());
    let (empty_raw, empty_stats) = min_enc.finish().unwrap();
    assert_eq!(empty_raw.len() as u64, MIN_STREAM_BYTES);
    assert_eq!(empty_stats.file_bytes, MIN_STREAM_BYTES);
    assert_eq!(empty_stats.samples_written, 0);
    assert!(StreamReader::open(Cursor::new(empty_raw.clone()))
        .unwrap()
        .verify_all()
        .is_ok());
    assert!(
        StreamDecoder::with_max_stream_bytes(Cursor::new(empty_raw), MIN_STREAM_BYTES)
            .unwrap()
            .verify_all()
            .is_ok()
    );

    // 2. Push 1-by-1 to tight byte caps across Chimp128 (cap 65,536), Gorilla (cap 4,096),
    //    and Patas (cap 256), proving:
    //    - the rejecting push fails cleanly with ResourceLimitExceeded without poisoning,
    //    - pending samples remain intact,
    //    - finish() succeeds with file_bytes <= cap, and
    //    - BOTH StreamReader and StreamDecoder decode EVERY accepted sample bit-exact!
    let cases = [
        (
            StreamCodecId::Chimp128,
            MAX_BLOCK_SAMPLES,
            2_000_000u64,
            0xCAFE_0001u64,
        ),
        (StreamCodecId::Gorilla, 4_096u32, 100_000u64, 0xCAFE_0002u64),
        (StreamCodecId::Patas, 256u32, 10_000u64, 0xCAFE_0003u64),
    ];

    for (codec, block_cap, cap_bytes, seed) in cases {
        let mut rng = SplitMix64::new(seed);
        let mut enc = StreamEncoder::with_max_stream_bytes(
            Vec::new(),
            TsKind::I64,
            codec,
            block_cap,
            cap_bytes,
        )
        .expect("create capped encoder");

        let mut accepted: Vec<SampleBits> = Vec::new();
        let mut ts: i64 = 1_000;

        loop {
            let sample = SampleBits {
                ts: Timestamp::I64(ts),
                value_bits: rng.next_u64(),
            };
            ts += 10;

            let offset_before = enc.bytes_written();
            let pending_before = enc.pending_len();
            match enc.push(sample) {
                Ok(()) => accepted.push(sample),
                Err(err) => {
                    assert!(
                        matches!(
                            err,
                            Error::ResourceLimitExceeded {
                                limit: "MAX_STREAM_BYTES",
                                actual,
                                max,
                            } if actual > max && max == cap_bytes
                        ),
                        "{codec:?} unexpected error: {err:?}"
                    );
                    assert_eq!(err.exit_code(), 2);
                    assert!(!enc.is_poisoned());
                    assert_eq!(enc.bytes_written(), offset_before);
                    assert_eq!(enc.pending_len(), pending_before);
                    break;
                }
            }
        }

        assert!(
            enc.blocks_written() >= 1 && enc.pending_len() > 0,
            "{codec:?} expected >=1 full block and non-empty pending tail, got blocks={} pending={}",
            enc.blocks_written(),
            enc.pending_len()
        );
        let expected_blocks_at_finish = enc.blocks_written() + 1;

        // Also prove an over-cap push_batch is rejected atomically without poisoning.
        let batch_err = enc
            .push_batch(&[
                SampleBits {
                    ts: Timestamp::I64(ts + 10),
                    value_bits: rng.next_u64(),
                },
                SampleBits {
                    ts: Timestamp::I64(ts + 20),
                    value_bits: rng.next_u64(),
                },
            ])
            .unwrap_err();
        assert!(matches!(
            batch_err,
            Error::ResourceLimitExceeded {
                limit: "MAX_STREAM_BYTES",
                ..
            }
        ));
        assert!(!enc.is_poisoned());

        let (raw, stats) = enc
            .finish()
            .expect("finish must seal every accepted sample");
        assert_eq!(raw.len() as u64, stats.file_bytes);
        assert!(
            stats.file_bytes <= cap_bytes,
            "{codec:?} sealed {} > cap {}",
            stats.file_bytes,
            cap_bytes
        );
        assert_eq!(stats.blocks_written, expected_blocks_at_finish);
        assert_eq!(stats.samples_written, accepted.len() as u64);

        // Lossless decode verification via seekable StreamReader.
        let mut sr = StreamReader::open(Cursor::new(raw.clone())).expect("open sealed stream");
        let vrep = sr.verify_all().expect("verify sealed stream");
        assert_eq!(vrep.samples_verified, accepted.len() as u64);
        assert_eq!(vrep.file_bytes, stats.file_bytes);
        let (rows, _) = sr
            .query_bits(accepted[0].ts, accepted[accepted.len() - 1].ts)
            .expect("query all accepted samples");
        assert_eq!(rows, accepted, "{codec:?} StreamReader lossless mismatch");

        // Lossless decode verification via forward-only StreamDecoder.
        let dec = StreamDecoder::with_max_stream_bytes(
            PipeOnlyReader {
                inner: Cursor::new(raw),
            },
            cap_bytes,
        )
        .expect("init forward decoder");
        let (dec_rows, dec_rep) = dec.decode_all().expect("decode_all sealed stream");
        assert_eq!(dec_rep, vrep);
        assert_eq!(
            dec_rows, accepted,
            "{codec:?} StreamDecoder lossless mismatch"
        );
    }

    // 3. Verify explicit flush_block() after hitting the worst-case tail reservation on a
    //    highly compressible steady series frees the unused worst-case slack so more samples
    //    can be pushed and finish() still seals and decodes every accepted sample losslessly.
    let mut steady_enc = StreamEncoder::with_max_stream_bytes(
        Vec::new(),
        TsKind::I64,
        StreamCodecId::Gorilla,
        4_096,
        8_000,
    )
    .unwrap();
    let mut steady_accepted = Vec::new();
    let mut sts = 100i64;
    loop {
        let s = SampleBits {
            ts: Timestamp::I64(sts),
            value_bits: 42.0f64.to_bits(),
        };
        sts += 10;
        match steady_enc.push(s) {
            Ok(()) => steady_accepted.push(s),
            Err(Error::ResourceLimitExceeded {
                limit: "MAX_STREAM_BYTES",
                ..
            }) => break,
            Err(other) => panic!("unexpected error: {other:?}"),
        }
    }
    assert!(steady_enc.pending_len() > 0);
    assert!(steady_enc.flush_block().unwrap().is_some());
    // After flushing the tiny compressed block, additional samples now fit cleanly.
    let extra = SampleBits {
        ts: Timestamp::I64(sts + 10),
        value_bits: (-0.0f64).to_bits(),
    };
    steady_enc.push(extra).unwrap();
    steady_accepted.push(extra);
    let (steady_raw, steady_stats) = steady_enc.finish().unwrap();
    assert!(steady_stats.file_bytes <= 8_000);
    let (decoded_steady, _) = StreamDecoder::with_max_stream_bytes(
        PipeOnlyReader {
            inner: Cursor::new(steady_raw),
        },
        8_000,
    )
    .unwrap()
    .decode_all()
    .unwrap();
    assert_eq!(decoded_steady, steady_accepted);
}
