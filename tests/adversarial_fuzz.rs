#![forbid(unsafe_code)]

mod support;

use std::io::{self, Cursor, Read, Seek, SeekFrom};

use chimp_ts_micro::{
    crc32c, decode_chimp128, decode_dod, decode_gorilla, decode_patas, encode_chimp128, encode_dod,
    encode_gorilla, encode_patas, Error, SampleBits, StoreReader, StoreWriter, StreamCodecId,
    StreamDecoder, StreamEncoder, StreamFooter, StreamHeader, StreamReader, Timestamp, TsKind,
    BLOCK_HEADER_BYTES, MAX_BLOCK_SAMPLES, MAX_STREAM_BLOCKS, MAX_STREAM_BYTES,
    MAX_STREAM_INDEX_BYTES, STREAM_FOOTER_BYTES, STREAM_HEADER_BYTES, STREAM_INDEX_HEADER_BYTES,
};

use support::{ReferenceOracle, SplitMix64, TempDir};

/// Safe `Read + Seek` instrumentation recording the largest single `read()` buffer requested.
struct MaxReadTracker<R> {
    inner: R,
    max_single_read_buf: usize,
    read_calls: usize,
}

impl<R> MaxReadTracker<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            max_single_read_buf: 0,
            read_calls: 0,
        }
    }
}

impl<R: Read> Read for MaxReadTracker<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_calls += 1;
        self.max_single_read_buf = self.max_single_read_buf.max(buf.len());
        self.inner.read(buf)
    }
}

impl<R: Seek> Seek for MaxReadTracker<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

fn is_nan_bits(b: u64) -> bool {
    let exp = (b >> 52) & 0x7FF;
    let frac = b & 0x000F_FFFF_FFFF_FFFF;
    exp == 0x7FF && frac != 0
}

fn is_qnan_bits(b: u64) -> bool {
    is_nan_bits(b) && (b & (1u64 << 51)) != 0
}

fn is_snan_bits(b: u64) -> bool {
    is_nan_bits(b) && (b & (1u64 << 51)) == 0
}

fn is_subnormal_bits(b: u64) -> bool {
    let exp = (b >> 52) & 0x7FF;
    let frac = b & 0x000F_FFFF_FFFF_FFFF;
    exp == 0 && frac != 0
}

fn resign_stream_index_and_footer(raw: &mut [u8]) {
    let file_len = raw.len();
    let fstart = file_len - STREAM_FOOTER_BYTES;
    let idx_off = u64::from_le_bytes(raw[fstart + 8..fstart + 16].try_into().unwrap()) as usize;
    let idx_len = u32::from_le_bytes(raw[fstart + 16..fstart + 20].try_into().unwrap()) as usize;
    let icrc = crc32c(&raw[idx_off..idx_off + idx_len - 4]);
    raw[idx_off + idx_len - 4..idx_off + idx_len].copy_from_slice(&icrc.to_le_bytes());
    raw[fstart + 20..fstart + 24].copy_from_slice(&icrc.to_le_bytes());
    let fcrc = crc32c(&raw[fstart..fstart + 28]);
    raw[fstart + 28..fstart + 32].copy_from_slice(&fcrc.to_le_bytes());
}

fn mutate_buffer(seed: &[u8], rng: &mut SplitMix64, mode: u64) -> Vec<u8> {
    let mut out = seed.to_vec();
    match mode % 6 {
        0 => {
            // Single or multi-bit flip.
            if out.is_empty() {
                out.push(0xA5);
            } else {
                let flips = 1 + (rng.gen_range_u64(3) as usize);
                for _ in 0..flips {
                    let pos = (rng.next_u64() as usize) % out.len();
                    let bit = 1u8 << (rng.next_u64() & 7);
                    out[pos] ^= bit;
                }
            }
        }
        1 => {
            // Prefix truncation.
            if out.len() > 1 {
                let new_len = (rng.next_u64() as usize) % out.len();
                out.truncate(new_len);
            } else {
                out.clear();
            }
        }
        2 => {
            // Append trailing byte(s).
            let extra = 1 + (rng.gen_range_u64(4) as usize);
            for _ in 0..extra {
                out.push((rng.next_u64() & 0xFF) as u8);
            }
        }
        3 => {
            // Flip bits in the final byte (targets trailing padding bits).
            if let Some(last) = out.last_mut() {
                *last ^= 0x01 | (1u8 << (rng.gen_range_u64(7) as u8));
            } else {
                out.push(0x01);
            }
        }
        4 => {
            // Corrupt early control/metadata byte right after v0/t0 (offset 8..12).
            if out.len() > 8 {
                let span = (out.len() - 8).min(4);
                let pos = 8 + ((rng.next_u64() as usize) % span);
                out[pos] ^= 0xFF ^ ((rng.next_u64() & 0x7E) as u8);
            } else if !out.is_empty() {
                out[0] ^= 0x80;
            } else {
                out.push(0xFF);
            }
        }
        _ => {
            // Pure random bytes of bounded length.
            let len = (rng.next_u64() as usize) % (seed.len().saturating_add(16).max(4));
            out.clear();
            out.reserve(len);
            for _ in 0..len {
                out.push((rng.next_u64() & 0xFF) as u8);
            }
        }
    }
    if out == seed {
        if let Some(b) = out.last_mut() {
            *b ^= 0x01;
        } else {
            out.push(0x01);
        }
    }
    out
}

#[test]
fn adversarial_ieee754_nan_snan_subnormal_neg_zero_all_codecs_and_containers() {
    let mut rng = SplitMix64::new(0xA11C_E001_55AA_0001);
    let mut values: Vec<u64> = Vec::with_capacity(2_304);

    // Explicitly embed distance-128 hit sequence (129 samples: v[0] == v[128])
    let anchor128 = 0x4024_0000_0000_0000u64;
    values.push(anchor128);
    for i in 1..=127u64 {
        values.push(0x4024_0000_0000_0001 + (i - 1));
    }
    values.push(anchor128);

    // Explicitly embed distance-129 eviction sequence (130 samples: v[start] == v[start + 129])
    let anchor129 = 0x4038_0000_0000_0000u64;
    values.push(anchor129);
    for i in 1..=128u64 {
        values.push(0x4038_0000_0000_0001 + (i - 1));
    }
    values.push(anchor129);

    // Fill remaining samples up to 2_304 with rich adversarial IEEE-754 classes.
    const SPECIAL_POOL: [u64; 14] = [
        0x0000_0000_0000_0000, // +0.0
        0x8000_0000_0000_0000, // -0.0
        0x0000_0000_0000_0001, // min +subnormal
        0x8000_0000_0000_0001, // min -subnormal
        0x000F_FFFF_FFFF_FFFF, // max +subnormal
        0x800F_FFFF_FFFF_FFFF, // max -subnormal
        0x7FF0_0000_0000_0000, // +Inf
        0xFFF0_0000_0000_0000, // -Inf
        0x7FF8_0000_0000_0000, // canonical qNaN
        0x7FF8_0000_0000_0042, // +qNaN payload
        0xFFF8_0000_0000_1337, // -qNaN payload
        0x7FF0_0000_0000_0001, // +sNaN payload
        0xFFF0_0000_0000_0009, // -sNaN payload
        0x7FF7_FFFF_FFFF_FFFF, // max +sNaN payload
    ];

    while values.len() < 2_304 {
        let idx = values.len();
        let bits = match idx % 5 {
            0 => SPECIAL_POOL[(idx / 5) % SPECIAL_POOL.len()],
            1 => {
                // Random payloaded qNaN or sNaN.
                let payload = (rng.next_u64() & 0x0007_FFFF_FFFF_FFFF).max(1);
                let sign = (rng.next_u64() & 1) << 63;
                let quiet = (rng.next_u64() & 1) << 51;
                sign | (0x7FFu64 << 52) | quiet | payload
            }
            2 => {
                // Random subnormal.
                let frac = (rng.next_u64() & 0x000F_FFFF_FFFF_FFFF).max(1);
                let sign = (rng.next_u64() & 1) << 63;
                sign | frac
            }
            _ => rng.next_u64(),
        };
        values.push(bits);
    }

    // Non-vacuity guards on adversarial population.
    assert!(values.len() >= 2_048);
    let pos_zero = values
        .iter()
        .filter(|&&b| b == 0x0000_0000_0000_0000)
        .count();
    let neg_zero = values
        .iter()
        .filter(|&&b| b == 0x8000_0000_0000_0000)
        .count();
    let subnormals = values.iter().filter(|&&b| is_subnormal_bits(b)).count();
    let pos_inf = values
        .iter()
        .filter(|&&b| b == 0x7FF0_0000_0000_0000)
        .count();
    let neg_inf = values
        .iter()
        .filter(|&&b| b == 0xFFF0_0000_0000_0000)
        .count();
    let qnans = values.iter().filter(|&&b| is_qnan_bits(b)).count();
    let snans = values.iter().filter(|&&b| is_snan_bits(b)).count();
    assert!(pos_zero > 0 && neg_zero > 0);
    assert!(subnormals > 0 && pos_inf > 0 && neg_inf > 0);
    assert!(qnans > 0 && snans > 0);
    assert_eq!(values[0], values[128], "distance-128 hit present");
    assert_eq!(values[129], values[258], "distance-129 eviction present");

    // 1. Direct codec round-trips (Chimp128, Gorilla, Patas).
    let n = values.len() as u32;
    let c_enc = encode_chimp128(&values).unwrap();
    assert_eq!(decode_chimp128(&c_enc, n).unwrap(), values);
    let g_enc = encode_gorilla(&values).unwrap();
    assert_eq!(decode_gorilla(&g_enc, n).unwrap(), values);
    let p_enc = encode_patas(&values).unwrap();
    assert_eq!(decode_patas(&p_enc, n).unwrap(), values);

    let samples: Vec<SampleBits> = values
        .iter()
        .enumerate()
        .map(|(i, &value_bits)| SampleBits {
            ts: Timestamp::I64(-10_000 + (i as i64) * 7),
            value_bits,
        })
        .collect();

    // 2. CHIMPTS1 v1 container round-trip (capacity 256 so distance 128 & 129 live inside block 0).
    let dir = TempDir::new("adv_ieee754");
    let v1_path = dir.file("adv.chimpts");
    let mut w1 = StoreWriter::create(&v1_path, TsKind::I64, 256).unwrap();
    w1.append_bits(&samples).unwrap();
    let v1_raw = std::fs::read(&v1_path).unwrap();
    let mut r1 = StoreReader::open(Cursor::new(v1_raw)).unwrap();
    assert_eq!(
        r1.verify_all().unwrap().samples_verified,
        samples.len() as u64
    );
    let (v1_out, _) = r1
        .query_bits(samples[0].ts, samples[samples.len() - 1].ts)
        .unwrap();
    assert_eq!(v1_out, samples);

    // 3. CHIMPSF2 v2 container round-trip across all three codecs and both readers.
    for codec in [
        StreamCodecId::Chimp128,
        StreamCodecId::Gorilla,
        StreamCodecId::Patas,
    ] {
        let mut enc = StreamEncoder::new(Vec::new(), TsKind::I64, codec, 256).unwrap();
        enc.push_batch(&samples).unwrap();
        let (raw, _) = enc.finish().unwrap();

        let mut sr = StreamReader::open(Cursor::new(raw.clone())).unwrap();
        assert_eq!(
            sr.verify_all().unwrap().samples_verified,
            samples.len() as u64
        );
        let (sr_out, _) = sr
            .query_bits(samples[0].ts, samples[samples.len() - 1].ts)
            .unwrap();
        assert_eq!(sr_out, samples);

        let (dec_out, dec_rep) = StreamDecoder::new(Cursor::new(raw))
            .unwrap()
            .decode_all()
            .unwrap();
        assert_eq!(dec_rep.samples_verified, samples.len() as u64);
        assert_eq!(dec_out, samples);
    }
}

#[test]
fn exhaustive_prefix_truncation_sweep_all_codecs_and_both_stream_readers() {
    // 1. Exhaustive prefix truncation on every codec payload (0..len).
    let ts_seq: Vec<Timestamp> = (0..12i64).map(|i| Timestamp::I64(1_000 + i * 17)).collect();
    let val_seq: Vec<u64> = vec![
        0x4024_0000_0000_0000,
        0x4024_3333_3333_3333,
        0x4024_1999_9999_999a,
        0x8000_0000_0000_0000,
        0x0000_0000_0000_0000,
        0x7FF8_0000_0000_0000,
        0x4024_0000_0000_0000,
        0x4035_0000_0000_0000,
    ];

    let dod_enc = encode_dod(TsKind::I64, &ts_seq).unwrap();
    for cut in 0..dod_enc.len() {
        let err = decode_dod(TsKind::I64, &dod_enc[..cut], ts_seq.len() as u32).unwrap_err();
        assert_eq!(err.exit_code(), 1, "DoD cut={cut}");
    }

    let c_enc = encode_chimp128(&val_seq).unwrap();
    for cut in 0..c_enc.len() {
        let err = decode_chimp128(&c_enc[..cut], val_seq.len() as u32).unwrap_err();
        assert_eq!(err.exit_code(), 1, "Chimp128 cut={cut}");
    }

    let g_enc = encode_gorilla(&val_seq).unwrap();
    for cut in 0..g_enc.len() {
        let err = decode_gorilla(&g_enc[..cut], val_seq.len() as u32).unwrap_err();
        assert_eq!(err.exit_code(), 1, "Gorilla cut={cut}");
    }

    let p_enc = encode_patas(&val_seq).unwrap();
    for cut in 0..p_enc.len() {
        let err = decode_patas(&p_enc[..cut], val_seq.len() as u32).unwrap_err();
        assert_eq!(err.exit_code(), 1, "Patas cut={cut}");
    }

    // 2. Exhaustive prefix truncation on a 3-block CHIMPSF2 container across BOTH readers!
    let samples = vec![
        SampleBits {
            ts: Timestamp::I64(100),
            value_bits: 1.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(110),
            value_bits: 1.5f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(200),
            value_bits: 0x8000_0000_0000_0000,
        },
        SampleBits {
            ts: Timestamp::I64(210),
            value_bits: 2.5f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(300),
            value_bits: 3.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(310),
            value_bits: 3.5f64.to_bits(),
        },
    ];
    let mut enc = StreamEncoder::new(Vec::new(), TsKind::I64, StreamCodecId::Chimp128, 2).unwrap();
    enc.push_batch(&samples).unwrap();
    let (raw, stats) = enc.finish().unwrap();
    assert_eq!(stats.blocks_written, 3);

    let mut checked_reader = 0usize;
    let mut checked_decoder = 0usize;

    for cut in 0..raw.len() {
        let prefix = raw[..cut].to_vec();

        let r_err = match StreamReader::open(Cursor::new(prefix.clone())) {
            Ok(mut sr) => sr
                .verify_all()
                .expect_err("truncated stream must fail verify_all"),
            Err(e) => e,
        };
        assert_eq!(r_err.exit_code(), 1, "StreamReader cut={cut} got {r_err:?}");
        checked_reader += 1;

        let d_err = match StreamDecoder::new(Cursor::new(prefix)) {
            Ok(dec) => dec
                .verify_all()
                .expect_err("truncated stream must fail StreamDecoder"),
            Err(e) => e,
        };
        assert_eq!(
            d_err.exit_code(),
            1,
            "StreamDecoder cut={cut} got {d_err:?}"
        );
        checked_decoder += 1;
    }

    assert_eq!(checked_reader, raw.len());
    assert_eq!(checked_decoder, raw.len());
}

#[test]
fn exhaustive_single_bit_flip_sweep_on_chimpsf2_container() {
    // Build a compact 3-block CHIMPSF2 container <= 700 bytes (~4,800 bit flips).
    let samples = vec![
        SampleBits {
            ts: Timestamp::I64(1000),
            value_bits: 10.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(1010),
            value_bits: 10.5f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(2000),
            value_bits: 0x8000_0000_0000_0000,
        },
        SampleBits {
            ts: Timestamp::I64(2010),
            value_bits: 20.5f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(3000),
            value_bits: 30.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(3010),
            value_bits: 30.5f64.to_bits(),
        },
    ];
    let mut enc = StreamEncoder::new(Vec::new(), TsKind::I64, StreamCodecId::Chimp128, 2).unwrap();
    enc.push_batch(&samples).unwrap();
    let (raw, stats) = enc.finish().unwrap();
    assert_eq!(stats.blocks_written, 3);
    assert!(
        raw.len() <= 700,
        "compact bit-flip fixture must be <= 700 B, got {}",
        raw.len()
    );

    let total_bits = raw.len() * 8;
    let mut caught_reader = 0usize;
    let mut caught_decoder = 0usize;

    let mut hit_stream_hdr_crc = 0usize;
    let mut hit_block_hdr_crc = 0usize;
    let mut hit_payload_crc = 0usize;
    let mut hit_block_crc = 0usize;
    let mut hit_index_crc = 0usize;
    let mut hit_footer_crc = 0usize;

    let mut buf = raw.clone();
    for byte_idx in 0..raw.len() {
        for bit_idx in 0..8u8 {
            let mask = 1u8 << bit_idx;
            buf[byte_idx] ^= mask;

            // 1. Seekable StreamReader::open + verify_all.
            let r_err = match StreamReader::open(Cursor::new(buf.as_slice())) {
                Ok(mut sr) => sr
                    .verify_all()
                    .expect_err("flipped bit must fail verify_all"),
                Err(e) => e,
            };
            assert_eq!(
                r_err.exit_code(),
                1,
                "StreamReader flip byte={byte_idx} bit={bit_idx} got {r_err:?}"
            );
            caught_reader += 1;
            match r_err {
                Error::StreamHeaderChecksumMismatch { .. } => hit_stream_hdr_crc += 1,
                Error::HeaderChecksumMismatch { .. } => hit_block_hdr_crc += 1,
                Error::PayloadChecksumMismatch { .. } => hit_payload_crc += 1,
                Error::BlockChecksumMismatch { .. } => hit_block_crc += 1,
                Error::StreamIndexChecksumMismatch { .. } => hit_index_crc += 1,
                Error::StreamFooterChecksumMismatch { .. } => hit_footer_crc += 1,
                _ => {}
            }

            // 2. Forward-only StreamDecoder.
            let d_err = match StreamDecoder::new(Cursor::new(buf.as_slice())) {
                Ok(dec) => dec
                    .verify_all()
                    .expect_err("flipped bit must fail StreamDecoder"),
                Err(e) => e,
            };
            assert_eq!(
                d_err.exit_code(),
                1,
                "StreamDecoder flip byte={byte_idx} bit={bit_idx} got {d_err:?}"
            );
            caught_decoder += 1;

            // Restore flipped bit in place.
            buf[byte_idx] ^= mask;
        }
    }

    assert_eq!(caught_reader, total_bits);
    assert_eq!(caught_decoder, total_bits);
    assert!(
        hit_stream_hdr_crc > 0,
        "must hit StreamHeaderChecksumMismatch"
    );
    assert!(hit_block_hdr_crc > 0, "must hit HeaderChecksumMismatch");
    assert!(hit_payload_crc > 0, "must hit PayloadChecksumMismatch");
    assert!(hit_block_crc > 0, "must hit BlockChecksumMismatch");
    assert!(hit_index_crc > 0, "must hit StreamIndexChecksumMismatch");
    assert!(hit_footer_crc > 0, "must hit StreamFooterChecksumMismatch");
}

#[test]
fn seeded_10000_mutated_bitstreams_never_panic_all_decoders() {
    let mut rng = SplitMix64::new(0x5EED_1000_0000_0004);

    // Prepare rich seed bitstreams for each codec (including seeds with trailing padding bits
    // and near-overflow timestamps for DoD).
    let dod_seeds: Vec<(TsKind, Vec<u8>, u32)> = vec![
        // 3 timestamps -> 1 bit for T0 after byte-aligned d1 -> 7 unused padding bits!
        (
            TsKind::I64,
            encode_dod(
                TsKind::I64,
                &[
                    Timestamp::I64(1000),
                    Timestamp::I64(1010),
                    Timestamp::I64(1020),
                ],
            )
            .unwrap(),
            3,
        ),
        // Near i64::MAX so mutated deltas trigger TimestampOverflow!
        (
            TsKind::I64,
            encode_dod(
                TsKind::I64,
                &[
                    Timestamp::I64(i64::MAX - 4),
                    Timestamp::I64(i64::MAX - 2),
                    Timestamp::I64(i64::MAX),
                ],
            )
            .unwrap(),
            3,
        ),
        // Near u64::MAX so mutated deltas trigger TimestampOverflow!
        (
            TsKind::U64,
            encode_dod(
                TsKind::U64,
                &[
                    Timestamp::U64(u64::MAX - 4),
                    Timestamp::U64(u64::MAX - 2),
                    Timestamp::U64(u64::MAX),
                ],
            )
            .unwrap(),
            3,
        ),
        // Multi-tier 16-sample sequence.
        (
            TsKind::I64,
            encode_dod(
                TsKind::I64,
                &(0..16i64)
                    .map(|i| Timestamp::I64(-500 + i * i * 3 + i))
                    .collect::<Vec<_>>(),
            )
            .unwrap(),
            16,
        ),
    ];

    let val_short = vec![0x4024_0000_0000_0000u64, 0x4024_0000_0000_0000]; // 2 identical -> trailing padding bits!
    let val_mixed = vec![
        0x4024_0000_0000_0000u64,
        0x4024_3333_3333_3333,
        0x4024_1999_9999_999a,
        0x4024_0000_0000_0000,
        0x8000_0000_0000_0000,
        0x7FF8_0000_0000_0000,
    ];
    let val_long: Vec<u64> = (0..64u64)
        .map(|i| 0x4020_0000_0000_0000 ^ (i.wrapping_mul(0x0101_0001)))
        .collect();

    let chimp_seeds: Vec<(Vec<u8>, u32)> = vec![
        (encode_chimp128(&val_short).unwrap(), val_short.len() as u32),
        (encode_chimp128(&val_mixed).unwrap(), val_mixed.len() as u32),
        (encode_chimp128(&val_long).unwrap(), val_long.len() as u32),
    ];
    let gorilla_seeds: Vec<(Vec<u8>, u32)> = vec![
        (encode_gorilla(&val_short).unwrap(), val_short.len() as u32),
        (encode_gorilla(&val_mixed).unwrap(), val_mixed.len() as u32),
        (encode_gorilla(&val_long).unwrap(), val_long.len() as u32),
    ];
    let patas_seeds: Vec<(Vec<u8>, u32)> = vec![
        (encode_patas(&val_short).unwrap(), val_short.len() as u32),
        (encode_patas(&val_mixed).unwrap(), val_mixed.len() as u32),
        (encode_patas(&val_long).unwrap(), val_long.len() as u32),
    ];

    let mut total_valid_count_muts = 0usize;
    let mut total_cap_edge_muts = 0usize;

    // Track per-codec error-class hits for non-vacuity assertions.
    let mut dod_eof = 0usize;
    let mut dod_noncanon = 0usize;
    let mut dod_pad = 0usize;
    let mut dod_ovf = 0usize;

    let mut chimp_eof = 0usize;
    let mut chimp_noncanon = 0usize;
    let mut chimp_pad = 0usize;
    let mut chimp_ring = 0usize;

    let mut gorilla_eof = 0usize;
    let mut gorilla_noncanon = 0usize;
    let mut gorilla_pad = 0usize;

    let mut patas_eof = 0usize;
    let mut patas_noncanon = 0usize;
    let mut patas_ring = 0usize;

    // Run 2,400 valid-count mutations + 100 cap-edge mutations per codec = 10,000 total!
    // (9,600 valid-count >= 9,500; 400 cap-edge <= 500.)
    let cap_counts = [0u32, MAX_BLOCK_SAMPLES + 1, u32::MAX];

    for iter in 0..2_400usize {
        // --- DoD ---
        let (kind, ref seed, seed_count) = dod_seeds[iter % dod_seeds.len()];
        let mutated = mutate_buffer(seed, &mut rng, iter as u64);
        assert_ne!(mutated.as_slice(), seed.as_slice());
        let cnt = if iter % 13 == 0 {
            1 + (rng.gen_range_u64(256) as u32)
        } else {
            seed_count
        };
        if let Err(e) = decode_dod(kind, &mutated, cnt) {
            match e {
                Error::UnexpectedEof => dod_eof += 1,
                Error::NonCanonicalEncoding { .. } => dod_noncanon += 1,
                Error::NonZeroPaddingBits => dod_pad += 1,
                Error::TimestampOverflow => dod_ovf += 1,
                _ => {}
            }
        }
        total_valid_count_muts += 1;

        // --- Chimp128 ---
        let (ref seed, seed_count) = chimp_seeds[iter % chimp_seeds.len()];
        let mutated = mutate_buffer(seed, &mut rng, (iter + 1) as u64);
        assert_ne!(mutated.as_slice(), seed.as_slice());
        let cnt = if iter % 13 == 0 {
            1 + (rng.gen_range_u64(256) as u32)
        } else {
            seed_count
        };
        if let Err(e) = decode_chimp128(&mutated, cnt) {
            match e {
                Error::UnexpectedEof => chimp_eof += 1,
                Error::NonCanonicalEncoding { .. } => chimp_noncanon += 1,
                Error::NonZeroPaddingBits => chimp_pad += 1,
                Error::InvalidRingIndex { .. } => chimp_ring += 1,
                _ => {}
            }
        }
        total_valid_count_muts += 1;

        // --- Gorilla ---
        let (ref seed, seed_count) = gorilla_seeds[iter % gorilla_seeds.len()];
        let mutated = mutate_buffer(seed, &mut rng, (iter + 2) as u64);
        assert_ne!(mutated.as_slice(), seed.as_slice());
        let cnt = if iter % 13 == 0 {
            1 + (rng.gen_range_u64(256) as u32)
        } else {
            seed_count
        };
        if let Err(e) = decode_gorilla(&mutated, cnt) {
            match e {
                Error::UnexpectedEof => gorilla_eof += 1,
                Error::NonCanonicalEncoding { .. } => gorilla_noncanon += 1,
                Error::NonZeroPaddingBits => gorilla_pad += 1,
                _ => {}
            }
        }
        total_valid_count_muts += 1;

        // --- Patas (byte-aligned: has no padding bits, so NonZeroPaddingBits is unreachable) ---
        let (ref seed, seed_count) = patas_seeds[iter % patas_seeds.len()];
        let mutated = mutate_buffer(seed, &mut rng, (iter + 3) as u64);
        assert_ne!(mutated.as_slice(), seed.as_slice());
        let cnt = if iter % 13 == 0 {
            1 + (rng.gen_range_u64(256) as u32)
        } else {
            seed_count
        };
        if let Err(e) = decode_patas(&mutated, cnt) {
            match e {
                Error::UnexpectedEof => patas_eof += 1,
                Error::NonCanonicalEncoding { .. } => patas_noncanon += 1,
                Error::InvalidRingIndex { .. } => patas_ring += 1,
                _ => {}
            }
        }
        total_valid_count_muts += 1;
    }

    for iter in 0..100usize {
        let cap_cnt = cap_counts[iter % cap_counts.len()];
        let m_dod = mutate_buffer(&dod_seeds[0].1, &mut rng, iter as u64);
        assert!(decode_dod(TsKind::I64, &m_dod, cap_cnt).is_err());
        total_cap_edge_muts += 1;

        let m_c = mutate_buffer(&chimp_seeds[0].0, &mut rng, iter as u64);
        assert!(decode_chimp128(&m_c, cap_cnt).is_err());
        total_cap_edge_muts += 1;

        let m_g = mutate_buffer(&gorilla_seeds[0].0, &mut rng, iter as u64);
        assert!(decode_gorilla(&m_g, cap_cnt).is_err());
        total_cap_edge_muts += 1;

        let m_p = mutate_buffer(&patas_seeds[0].0, &mut rng, iter as u64);
        assert!(decode_patas(&m_p, cap_cnt).is_err());
        total_cap_edge_muts += 1;
    }

    assert!(total_valid_count_muts >= 9_500);
    assert!(total_cap_edge_muts <= 500);
    assert_eq!(total_valid_count_muts + total_cap_edge_muts, 10_000);

    // Non-vacuity guards per codec.
    assert!(
        dod_eof > 0 && dod_noncanon > 0 && dod_pad > 0 && dod_ovf > 0,
        "DoD coverage: eof={dod_eof} noncanon={dod_noncanon} pad={dod_pad} ovf={dod_ovf}"
    );
    assert!(
        chimp_eof > 0 && chimp_noncanon > 0 && chimp_pad > 0 && chimp_ring > 0,
        "Chimp128 coverage: eof={chimp_eof} noncanon={chimp_noncanon} pad={chimp_pad} ring={chimp_ring}"
    );
    assert!(
        gorilla_eof > 0 && gorilla_noncanon > 0 && gorilla_pad > 0,
        "Gorilla coverage: eof={gorilla_eof} noncanon={gorilla_noncanon} pad={gorilla_pad}"
    );
    assert!(
        patas_eof > 0 && patas_noncanon > 0 && patas_ring > 0,
        "Patas coverage: eof={patas_eof} noncanon={patas_noncanon} ring={patas_ring}"
    );
}

#[test]
fn seeded_hostile_chimpsf2_frames_bounded_reads_never_panic_or_oom() {
    let mut rng = SplitMix64::new(0x5EED_C0FF_EE00_0005);

    let samples = vec![
        SampleBits {
            ts: Timestamp::I64(100),
            value_bits: 1.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(200),
            value_bits: 2.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(300),
            value_bits: 3.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(400),
            value_bits: 4.0f64.to_bits(),
        },
    ];
    let mut enc = StreamEncoder::new(Vec::new(), TsKind::I64, StreamCodecId::Patas, 2).unwrap();
    enc.push_batch(&samples).unwrap();
    let (base, _) = enc.finish().unwrap();
    let base_hdr_crc = StreamReader::open(Cursor::new(base.clone()))
        .unwrap()
        .header()
        .header_crc32c;
    let base_idx_off = StreamReader::open(Cursor::new(base.clone()))
        .unwrap()
        .footer()
        .index_offset as usize;

    let mut hit_invalid_hdr = 0usize;
    let mut hit_invalid_ftr = 0usize;
    let mut hit_invalid_idx = 0usize;
    let mut hit_payload_oob = 0usize;
    let mut hit_limit_exceeded = 0usize;

    let mut record_err = |e: &Error| match e {
        Error::InvalidStreamHeader { .. } => hit_invalid_hdr += 1,
        Error::InvalidStreamFooter { .. } => hit_invalid_ftr += 1,
        Error::InvalidStreamIndex { .. } => hit_invalid_idx += 1,
        Error::PayloadLengthOutOfBounds { .. } => hit_payload_oob += 1,
        Error::ResourceLimitExceeded { .. } => hit_limit_exceeded += 1,
        _ => {}
    };

    for iter in 0..1_200usize {
        let mut hostile = base.clone();
        match iter % 10 {
            0 => {
                // Corrupt stream header magic or semantic field with valid CRC.
                if (iter / 10) % 2 == 0 {
                    hostile[0] ^= 0x01;
                } else {
                    // Valid magic + valid CRC, invalid format_version = 99.
                    hostile[8..10].copy_from_slice(&99u16.to_le_bytes());
                    let crc = crc32c(&hostile[0..28]);
                    hostile[28..32].copy_from_slice(&crc.to_le_bytes());
                }
            }
            1 => {
                // Valid header CRC with block_capacity > MAX_BLOCK_SAMPLES -> ResourceLimitExceeded.
                hostile[12..16].copy_from_slice(&(MAX_BLOCK_SAMPLES + 100).to_le_bytes());
                let crc = crc32c(&hostile[0..28]);
                hostile[28..32].copy_from_slice(&crc.to_le_bytes());
            }
            2 => {
                // Forged SFE1 footer with huge block_count > MAX_STREAM_BLOCKS.
                let f = StreamFooter {
                    block_count: MAX_STREAM_BLOCKS + 1 + (rng.gen_range_u64(100_000) as u32),
                    index_offset: 32,
                    index_byte_len: 92,
                    index_crc32c: 0,
                    stream_header_crc32c: base_hdr_crc,
                    footer_crc32c: 0,
                };
                let fstart = hostile.len() - STREAM_FOOTER_BYTES;
                hostile[fstart..].copy_from_slice(&f.to_bytes());
            }
            3 => {
                // Forged SFE1 footer with wild index_offset or index_byte_len.
                let f = StreamFooter {
                    block_count: 2,
                    index_offset: rng.next_u64(),
                    index_byte_len: (rng.next_u64() as u32).max(MAX_STREAM_INDEX_BYTES),
                    index_crc32c: 0,
                    stream_header_crc32c: base_hdr_crc,
                    footer_crc32c: 0,
                };
                let fstart = hostile.len() - STREAM_FOOTER_BYTES;
                hostile[fstart..].copy_from_slice(&f.to_bytes());
            }
            4 => {
                // Valid SFI1 CRC with corrupt reserved/entry_size field -> InvalidStreamIndex.
                hostile[base_idx_off + 8..base_idx_off + 12].copy_from_slice(&64u32.to_le_bytes());
                resign_stream_index_and_footer(&mut hostile);
            }
            5 => {
                // Valid SFI1 CRC with forged ts_byte_len = 999_999 -> PayloadLengthOutOfBounds.
                let ts_len_off = base_idx_off + STREAM_INDEX_HEADER_BYTES + 12;
                hostile[ts_len_off..ts_len_off + 4].copy_from_slice(&999_999u32.to_le_bytes());
                resign_stream_index_and_footer(&mut hostile);
            }
            6 => {
                // Spliced valid header with mismatched header CRC in footer -> InvalidStreamFooter.
                let alt = StreamHeader::new(TsKind::I64, StreamCodecId::Gorilla, 8).unwrap();
                hostile[0..STREAM_HEADER_BYTES].copy_from_slice(&alt.to_bytes());
            }
            7 => {
                // Corrupt SFB1 block header payload lengths (re-signed header CRC) -> PayloadLengthOutOfBounds on decode.
                let blk_off = STREAM_HEADER_BYTES;
                hostile[blk_off + 56..blk_off + 60].copy_from_slice(&1_500_000u32.to_le_bytes());
                let hcrc = crc32c(&hostile[blk_off..blk_off + 64]);
                hostile[blk_off + 64..blk_off + 68].copy_from_slice(&hcrc.to_le_bytes());
            }
            8 => {
                // Random byte mutations + random truncation.
                let mode = rng.next_u64();
                hostile = mutate_buffer(&base, &mut rng, mode);
            }
            _ => {
                // Pure random garbage of 0..=400 bytes.
                let len = (rng.next_u64() as usize) % 401;
                hostile = (0..len).map(|_| (rng.next_u64() & 0xFF) as u8).collect();
            }
        }

        // Run through StreamReader wrapped in MaxReadTracker (assert single read <= 65_536).
        let mut tracker = MaxReadTracker::new(Cursor::new(hostile.clone()));
        let r_res = StreamReader::open(&mut tracker).and_then(|mut sr| sr.verify_all());
        assert!(
            tracker.max_single_read_buf <= 65_536,
            "StreamReader requested single read {} > 65536 on iter={iter}",
            tracker.max_single_read_buf
        );
        if let Err(ref e) = r_res {
            record_err(e);
        }

        // Run through StreamDecoder wrapped in MaxReadTracker (assert single read <= 65_536).
        let mut dec_tracker = MaxReadTracker::new(Cursor::new(hostile));
        let d_res = StreamDecoder::with_max_stream_bytes(&mut dec_tracker, MAX_STREAM_BYTES)
            .and_then(|dec| dec.verify_all());
        assert!(
            dec_tracker.max_single_read_buf <= 65_536,
            "StreamDecoder requested single read {} > 65536 on iter={iter}",
            dec_tracker.max_single_read_buf
        );
        if let Err(ref e) = d_res {
            record_err(e);
        }
    }

    assert!(hit_invalid_hdr > 0, "must hit InvalidStreamHeader");
    assert!(hit_invalid_ftr > 0, "must hit InvalidStreamFooter");
    assert!(hit_invalid_idx > 0, "must hit InvalidStreamIndex");
    assert!(hit_payload_oob > 0, "must hit PayloadLengthOutOfBounds");
    assert!(hit_limit_exceeded > 0, "must hit ResourceLimitExceeded");
}

#[test]
fn canonical_reencode_bijection_property_all_codecs() {
    let mut rng = SplitMix64::new(0xB11E_C710_0000_0006);

    // Helper: generate structured + mutated bitstreams per codec and enforce BOTH:
    //   1) ok_decodes >= 50 AND err_decodes >= 500 (non-vacuity)
    //   2) for EVERY Ok(vals), reencode(vals) == input_bytes byte-for-byte!

    // --- 1. Gorilla Delta-of-Delta ---
    let mut dod_ok = 0usize;
    let mut dod_err = 0usize;
    let mut dod_seeds = Vec::new();
    for i in 0..80usize {
        let len = 1 + (i % 12);
        let mut ts = Vec::with_capacity(len);
        let mut cur = -1_000i64 + (i as i64) * 31;
        for j in 0..len {
            if j > 0 {
                cur += 1 + (rng.gen_range_u64(5_000) as i64);
            }
            ts.push(Timestamp::I64(cur));
        }
        let enc = encode_dod(TsKind::I64, &ts).unwrap();
        dod_seeds.push((enc, len as u32));
    }
    // Mutate raw t0 bytes (bytes 0..8) on valid encodings -> mutated bitstreams that still decode Ok!
    for (seed, count) in &dod_seeds {
        let mut m = seed.clone();
        m[(rng.next_u64() as usize) % 8] ^= 1u8 << (rng.next_u64() & 7);
        match decode_dod(TsKind::I64, &m, *count) {
            Ok(vals) => {
                assert_eq!(encode_dod(TsKind::I64, &vals).unwrap(), m);
                dod_ok += 1;
            }
            Err(_) => dod_err += 1,
        }
    }
    // General mutations -> heavy rejection stream + bijection check on any surviving Ok.
    for iter in 0..800usize {
        let (ref seed, count) = dod_seeds[iter % dod_seeds.len()];
        let m = mutate_buffer(seed, &mut rng, iter as u64);
        match decode_dod(TsKind::I64, &m, count) {
            Ok(vals) => {
                assert_eq!(encode_dod(TsKind::I64, &vals).unwrap(), m);
                dod_ok += 1;
            }
            Err(_) => dod_err += 1,
        }
    }
    assert!(
        dod_ok >= 50 && dod_err >= 500,
        "DoD ok={dod_ok} err={dod_err}"
    );

    // --- 2..4. Chimp128, Gorilla, Patas ---
    type CodecFns = (
        &'static str,
        fn(&[u64]) -> Result<Vec<u8>, Error>,
        fn(&[u8], u32) -> Result<Vec<u64>, Error>,
    );
    let value_codecs: [CodecFns; 3] = [
        ("Chimp128", encode_chimp128, decode_chimp128),
        ("Gorilla", encode_gorilla, decode_gorilla),
        ("Patas", encode_patas, decode_patas),
    ];

    for (name, enc_fn, dec_fn) in value_codecs {
        let mut ok_count = 0usize;
        let mut err_count = 0usize;
        let mut seeds: Vec<(Vec<u8>, u32)> = Vec::new();

        for i in 0..80usize {
            let len = 1 + (i % 10);
            let vals: Vec<u64> = (0..len)
                .map(|j| {
                    if j % 3 == 0 {
                        0x4024_0000_0000_0000
                    } else {
                        rng.next_u64()
                    }
                })
                .collect();
            let enc = enc_fn(&vals).unwrap();
            seeds.push((enc, len as u32));
        }

        // Flip bits inside v0 (bytes 0..8) on 1-sample and multi-sample seeds -> mutated valid Ok streams.
        for (seed, count) in &seeds {
            let mut m = seed.clone();
            // Flipping the top byte of v0 preserves 14-bit suffix keys while mutating the bitstream.
            m[0] ^= 1u8 << (rng.next_u64() & 7);
            match dec_fn(&m, *count) {
                Ok(vals) => {
                    assert_eq!(enc_fn(&vals).unwrap(), m, "{name} bijection violated");
                    ok_count += 1;
                }
                Err(_) => err_count += 1,
            }
        }

        // 800 general mutations -> >= 500 Err decodes + bijection check on every Ok.
        for iter in 0..800usize {
            let (ref seed, count) = seeds[iter % seeds.len()];
            let m = mutate_buffer(seed, &mut rng, iter as u64);
            match dec_fn(&m, count) {
                Ok(vals) => {
                    assert_eq!(enc_fn(&vals).unwrap(), m, "{name} bijection violated");
                    ok_count += 1;
                }
                Err(_) => err_count += 1,
            }
        }

        assert!(
            ok_count >= 50 && err_count >= 500,
            "{name} non-vacuity failed: ok={ok_count}, err={err_count}"
        );
    }
}

#[test]
fn cross_codec_stream_decoder_and_reader_equivalence_on_random_workloads() {
    let mut rng = SplitMix64::new(0xC0DE_0007_1234_5678);
    let codecs = [
        StreamCodecId::Chimp128,
        StreamCodecId::Gorilla,
        StreamCodecId::Patas,
    ];
    let kinds = [TsKind::I64, TsKind::U64];
    let capacities = [1u32, 7, 32];

    let mut streams_verified = 0usize;

    for &codec in &codecs {
        for &kind in &kinds {
            for &cap in &capacities {
                let sample_count = 75usize;
                let mut samples = Vec::with_capacity(sample_count);
                let mut cur_i64: i64 = -50_000;
                let mut cur_u64: u64 = (1u64 << 63) - 25_000;

                for i in 0..sample_count {
                    let step = 1 + rng.gen_range_u64(1_000);
                    let ts = match kind {
                        TsKind::I64 => {
                            if i > 0 {
                                cur_i64 += step as i64;
                            }
                            Timestamp::I64(cur_i64)
                        }
                        TsKind::U64 => {
                            if i > 0 {
                                cur_u64 += step;
                            }
                            Timestamp::U64(cur_u64)
                        }
                    };
                    let val_bits = match i % 11 {
                        0 => 0x8000_0000_0000_0000,
                        1 => 0x0000_0000_0000_0000,
                        2 => 0x7FF8_0000_0000_0000,
                        3 => 0x7FF0_0000_0000_0001,
                        _ => rng.next_u64(),
                    };
                    samples.push(SampleBits {
                        ts,
                        value_bits: val_bits,
                    });
                }

                let mut oracle = ReferenceOracle::new(kind, cap);
                oracle.append(&samples).unwrap();

                let mut enc = StreamEncoder::new(Vec::new(), kind, codec, cap).unwrap();
                enc.push_batch(&samples).unwrap();
                let (raw, stats) = enc.finish().unwrap();
                assert_eq!(stats.samples_written, sample_count as u64);

                // Forward-only StreamDecoder matches original samples bit-exact.
                let (dec_rows, dec_rep) = StreamDecoder::new(Cursor::new(raw.clone()))
                    .unwrap()
                    .decode_all()
                    .unwrap();
                assert_eq!(dec_rows, samples);
                assert_eq!(dec_rep.samples_verified, sample_count as u64);
                assert_eq!(dec_rep.codec, codec);
                assert_eq!(dec_rep.ts_kind, kind);

                // Seekable StreamReader::verify_all matches StreamDecoder report.
                let mut sr = StreamReader::open(Cursor::new(raw)).unwrap();
                assert_eq!(sr.verify_all().unwrap(), dec_rep);

                // Range queries via query_bits, query_iter, and aggregate all agree with oracle!
                let query_windows = [
                    (samples[0].ts, samples[sample_count - 1].ts),
                    (samples[5].ts, samples[40].ts),
                    (samples[20].ts, samples[20].ts),
                    (samples[60].ts, samples[sample_count - 1].ts),
                ];
                for (start, end) in query_windows {
                    let expected = oracle.query(start, end).unwrap();
                    let (got_bits, stats_bits) = sr.query_bits(start, end).unwrap();
                    let (got_iter, iter_stats) = {
                        let mut iter = sr.query_iter(start, end).unwrap();
                        let rows: Vec<SampleBits> =
                            iter.by_ref().collect::<Result<_, _>>().unwrap();
                        (rows, iter.stats())
                    };
                    let agg = sr.aggregate(start, end).unwrap();

                    assert_eq!(got_bits, expected);
                    assert_eq!(got_iter, expected);
                    assert_eq!(iter_stats, stats_bits);
                    assert_eq!(agg.count, expected.len() as u64);
                    // Verify block header byte size constant sanity.
                    assert_eq!(BLOCK_HEADER_BYTES, 72);
                }

                streams_verified += 1;
            }
        }
    }

    assert!(
        streams_verified >= 18,
        "expected >= 18 cross-codec streams verified, got {streams_verified}"
    );
}
