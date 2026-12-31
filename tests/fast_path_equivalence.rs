#![forbid(unsafe_code)]

mod support;

use std::io::Cursor;

use chimp_ts_micro::reference::{
    crc32c_scalar, decode_chimp128_scalar, decode_dod_scalar, decode_gorilla_scalar,
    decode_patas_scalar, encode_chimp128_scalar, encode_dod_scalar, encode_gorilla_scalar,
    encode_patas_scalar,
};
use chimp_ts_micro::{
    crc32c, decode_chimp128, decode_dod, decode_gorilla, decode_patas, encode_chimp128, encode_dod,
    encode_gorilla, encode_patas, generate_dataset, run_comparative_benchmark, BenchConfig,
    BenchDatasetKind, Error, SampleBits, StoreReader, StoreWriter, StreamCodecId, StreamDecoder,
    StreamEncoder, StreamReader, Timestamp, TsKind,
};

use support::vectors::*;
use support::{hex_decode, SplitMix64, TempDir};

fn error_discriminant(e: &Error) -> &'static str {
    match e {
        Error::UnexpectedEof => "UnexpectedEof",
        Error::NonCanonicalEncoding { .. } => "NonCanonicalEncoding",
        Error::NonZeroPaddingBits => "NonZeroPaddingBits",
        Error::InvalidRingIndex { .. } => "InvalidRingIndex",
        Error::TimestampOverflow => "TimestampOverflow",
        Error::EmptyInput => "EmptyInput",
        Error::ResourceLimitExceeded { .. } => "ResourceLimitExceeded",
        Error::DeltaOutOfRange { .. } => "DeltaOutOfRange",
        Error::NonMonotonicTimestamp { .. } => "NonMonotonicTimestamp",
        Error::TimestampKindMismatch { .. } => "TimestampKindMismatch",
        _ => "Other",
    }
}

#[test]
fn dod_fast_path_matches_scalar_i64_and_u64() {
    let mut rng = SplitMix64::new(0x1010_2020_3030_4040);

    // Exercise all 6 DoD tiers across I64 (negative & positive) and U64 (straddling 2^63).
    for &len in &[1usize, 2, 3, 17, 128, 512] {
        let mut i64_ts = Vec::with_capacity(len);
        let mut cur_i64 = -500_000_000i64;
        for i in 0..len {
            if i > 0 {
                let step: i64 = match i % 6 {
                    0 => 10,
                    1 => 10 + (rng.gen_range_u64(60) as i64),
                    2 => 200 + (rng.gen_range_u64(250) as i64),
                    3 => 2_000 + (rng.gen_range_u64(1_500) as i64),
                    4 => 100_000 + (rng.gen_range_u64(5_000_000) as i64),
                    _ => 5_000_000_000 + (rng.gen_range_u64(1_000_000_000) as i64),
                };
                cur_i64 = cur_i64.checked_add(step).unwrap();
            }
            i64_ts.push(Timestamp::I64(cur_i64));
        }

        let fast_enc = encode_dod(TsKind::I64, &i64_ts).unwrap();
        let scal_enc = encode_dod_scalar(TsKind::I64, &i64_ts).unwrap();
        assert_eq!(fast_enc, scal_enc);
        assert_eq!(crc32c(&fast_enc), crc32c_scalar(&scal_enc));
        assert_eq!(
            decode_dod(TsKind::I64, &fast_enc, len as u32).unwrap(),
            i64_ts
        );
        assert_eq!(
            decode_dod_scalar(TsKind::I64, &fast_enc, len as u32).unwrap(),
            i64_ts
        );

        let mut u64_ts = Vec::with_capacity(len);
        let mut cur_u64 = U64_HALF - 10_000;
        for i in 0..len {
            if i > 0 {
                cur_u64 += 1 + rng.gen_range_u64(4_000);
            }
            u64_ts.push(Timestamp::U64(cur_u64));
        }
        let fast_enc_u = encode_dod(TsKind::U64, &u64_ts).unwrap();
        let scal_enc_u = encode_dod_scalar(TsKind::U64, &u64_ts).unwrap();
        assert_eq!(fast_enc_u, scal_enc_u);
        assert_eq!(
            decode_dod(TsKind::U64, &fast_enc_u, len as u32).unwrap(),
            u64_ts
        );
        assert_eq!(
            decode_dod_scalar(TsKind::U64, &fast_enc_u, len as u32).unwrap(),
            u64_ts
        );
    }
}

#[test]
fn chimp128_fast_path_and_multi_block_container_match_scalar() {
    // 220 blocks across all 5 synthetic datasets + special IEEE-754 patterns.
    let mut all_samples = Vec::new();
    let mut ts: i64 = 1_000;
    for &ds in &BenchDatasetKind::ALL {
        let ds_samples = generate_dataset(ds, 1_024).unwrap();
        for s in ds_samples {
            ts += 10;
            all_samples.push(SampleBits {
                ts: Timestamp::I64(ts),
                value_bits: s.value_bits,
            });
        }
    }

    // Block-level byte-for-byte parity with scalar reference.
    let cap = 23usize; // 5120 / 23 = 223 blocks!
    assert!(all_samples.len() / cap >= 200);
    for chunk in all_samples.chunks(cap) {
        let vals: Vec<u64> = chunk.iter().map(|s| s.value_bits).collect();
        let fast = encode_chimp128(&vals).unwrap();
        let scal = encode_chimp128_scalar(&vals).unwrap();
        assert_eq!(fast, scal);
        assert_eq!(decode_chimp128(&fast, vals.len() as u32).unwrap(), vals);
        assert_eq!(
            decode_chimp128_scalar(&fast, vals.len() as u32).unwrap(),
            vals
        );
    }

    // Multi-block StoreWriter/StoreReader + StreamEncoder/StreamReader/StreamDecoder reuse.
    let dir = TempDir::new("fast_chimp_200");
    let v1_path = dir.file("multi.chimpts");
    let mut w = StoreWriter::create(&v1_path, TsKind::I64, cap as u32).unwrap();
    w.append_bits(&all_samples).unwrap();
    let v1_raw = std::fs::read(&v1_path).unwrap();
    let mut sr1 = StoreReader::open(Cursor::new(v1_raw)).unwrap();
    assert!(sr1.blocks().len() >= 200);
    assert_eq!(
        sr1.verify_all().unwrap().samples_verified,
        all_samples.len() as u64
    );
    let (v1_rows, _) = sr1
        .query_bits(all_samples[0].ts, all_samples[all_samples.len() - 1].ts)
        .unwrap();
    assert_eq!(v1_rows, all_samples);

    let mut enc =
        StreamEncoder::new(Vec::new(), TsKind::I64, StreamCodecId::Chimp128, cap as u32).unwrap();
    enc.push_batch(&all_samples).unwrap();
    let (v2_raw, stats) = enc.finish().unwrap();
    assert!(stats.blocks_written >= 200);

    let mut sr2 = StreamReader::open(Cursor::new(v2_raw.clone())).unwrap();
    assert_eq!(
        sr2.verify_all().unwrap().samples_verified,
        all_samples.len() as u64
    );
    let (v2_rows, _) = sr2
        .query_bits(all_samples[0].ts, all_samples[all_samples.len() - 1].ts)
        .unwrap();
    assert_eq!(v2_rows, all_samples);

    let (pipe_rows, _) = StreamDecoder::new(Cursor::new(v2_raw))
        .unwrap()
        .decode_all()
        .unwrap();
    assert_eq!(pipe_rows, all_samples);
}

#[test]
fn gorilla_fast_path_matches_scalar() {
    for &ds in &BenchDatasetKind::ALL {
        let samples = generate_dataset(ds, 1_024).unwrap();
        for chunk in samples.chunks(128) {
            let vals: Vec<u64> = chunk.iter().map(|s| s.value_bits).collect();
            let fast = encode_gorilla(&vals).unwrap();
            let scal = encode_gorilla_scalar(&vals).unwrap();
            assert_eq!(fast, scal, "gorilla mismatch on {ds:?}");
            assert_eq!(decode_gorilla(&fast, vals.len() as u32).unwrap(), vals);
            assert_eq!(
                decode_gorilla_scalar(&fast, vals.len() as u32).unwrap(),
                vals
            );
        }
    }

    let fast_sp = encode_gorilla(&V3B_VALUES).unwrap();
    let scal_sp = encode_gorilla_scalar(&V3B_VALUES).unwrap();
    assert_eq!(fast_sp, scal_sp);
    assert_eq!(
        decode_gorilla(&fast_sp, V3B_VALUES.len() as u32).unwrap(),
        V3B_VALUES
    );
}

#[test]
fn patas_fast_path_and_multi_block_container_match_scalar() {
    let mut all_samples = Vec::new();
    let mut ts: i64 = 5_000;
    for &ds in &BenchDatasetKind::ALL {
        let ds_samples = generate_dataset(ds, 1_024).unwrap();
        for s in ds_samples {
            ts += 5;
            all_samples.push(SampleBits {
                ts: Timestamp::I64(ts),
                value_bits: s.value_bits,
            });
        }
    }

    let cap = 23usize;
    assert!(all_samples.len() / cap >= 200);
    for chunk in all_samples.chunks(cap) {
        let vals: Vec<u64> = chunk.iter().map(|s| s.value_bits).collect();
        let fast = encode_patas(&vals).unwrap();
        let scal = encode_patas_scalar(&vals).unwrap();
        assert_eq!(fast, scal);
        assert_eq!(decode_patas(&fast, vals.len() as u32).unwrap(), vals);
        assert_eq!(decode_patas_scalar(&fast, vals.len() as u32).unwrap(), vals);
    }

    let mut enc =
        StreamEncoder::new(Vec::new(), TsKind::I64, StreamCodecId::Patas, cap as u32).unwrap();
    enc.push_batch(&all_samples).unwrap();
    let (raw, stats) = enc.finish().unwrap();
    assert!(stats.blocks_written >= 200);

    let mut sr = StreamReader::open(Cursor::new(raw.clone())).unwrap();
    assert_eq!(
        sr.verify_all().unwrap().samples_verified,
        all_samples.len() as u64
    );
    let (dec_rows, _) = StreamDecoder::new(Cursor::new(raw))
        .unwrap()
        .decode_all()
        .unwrap();
    assert_eq!(dec_rows, all_samples);

    // Also verify FastPathComparison populates cleanly in comparative benchmark report.
    let rep = run_comparative_benchmark(&BenchConfig {
        datasets: vec![BenchDatasetKind::SteadyTelemetry],
        sample_count: 512,
        block_capacity: 64,
        iterations: 1,
    })
    .unwrap();
    assert_eq!(rep.fast_path.len(), 5);
    for fp in &rep.fast_path {
        assert!(fp.encode_speedup > 0.0);
        assert!(fp.decode_speedup > 0.0);
    }
}

#[test]
fn scalar_and_fast_path_error_variant_parity_and_hostile_then_valid_reuse() {
    // 1. Pinned negative fixtures C11a, C11b, C12, C14 produce identical error variants on scalar & fast path.
    for (hex, count) in [(C11A_RAW_HEX, 3u32), (C11B_RAW_HEX, 2), (C14_RAW_HEX, 2)] {
        let bytes = hex_decode(hex);
        let ef = decode_dod(TsKind::I64, &bytes, count).unwrap_err();
        let es = decode_dod_scalar(TsKind::I64, &bytes, count).unwrap_err();
        assert_eq!(error_discriminant(&ef), error_discriminant(&es));
        assert_eq!(ef.exit_code(), es.exit_code());
    }
    let c12 = hex_decode(C12_RAW_HEX);
    let ef = decode_chimp128(&c12, 2).unwrap_err();
    let es = decode_chimp128_scalar(&c12, 2).unwrap_err();
    assert_eq!(error_discriminant(&ef), error_discriminant(&es));

    // Truncated and padded bitstreams produce identical error discriminants across all codecs.
    let valid_dod = encode_dod(TsKind::I64, &[Timestamp::I64(10), Timestamp::I64(20)]).unwrap();
    let valid_chimp = encode_chimp128(&V3A_VALUES).unwrap();
    let valid_gorilla = encode_gorilla(&V3A_VALUES).unwrap();
    let valid_patas = encode_patas(&V3A_VALUES).unwrap();

    for cut in 0..valid_dod.len() {
        let ef = decode_dod(TsKind::I64, &valid_dod[..cut], 2).unwrap_err();
        let es = decode_dod_scalar(TsKind::I64, &valid_dod[..cut], 2).unwrap_err();
        assert_eq!(error_discriminant(&ef), error_discriminant(&es));
    }
    for cut in 0..valid_chimp.len() {
        let ef = decode_chimp128(&valid_chimp[..cut], V3A_VALUES.len() as u32).unwrap_err();
        let es = decode_chimp128_scalar(&valid_chimp[..cut], V3A_VALUES.len() as u32).unwrap_err();
        assert_eq!(error_discriminant(&ef), error_discriminant(&es));
    }
    for cut in 0..valid_gorilla.len() {
        let ef = decode_gorilla(&valid_gorilla[..cut], V3A_VALUES.len() as u32).unwrap_err();
        let es = decode_gorilla_scalar(&valid_gorilla[..cut], V3A_VALUES.len() as u32).unwrap_err();
        assert_eq!(error_discriminant(&ef), error_discriminant(&es));
    }
    for cut in 0..valid_patas.len() {
        let ef = decode_patas(&valid_patas[..cut], V3A_VALUES.len() as u32).unwrap_err();
        let es = decode_patas_scalar(&valid_patas[..cut], V3A_VALUES.len() as u32).unwrap_err();
        assert_eq!(error_discriminant(&ef), error_discriminant(&es));
    }

    // 2. Hostile-then-valid block decode on a shared StoreReader and StreamReader:
    //    corrupting block 1 payload must fail block 1 query, yet subsequent query on valid
    //    block 2 on the EXACT SAME reader (sharing SuffixIndexWorkspace) must succeed bit-exact!
    let mut c5_v1 = hex_decode(V4_FULL_FILE_HEX);
    c5_v1[227] ^= 0x01; // flips payload byte in block 1
    let mut sr1 = StoreReader::open(Cursor::new(c5_v1)).unwrap();
    assert!(sr1
        .query_bits(Timestamp::I64(2000), Timestamp::I64(2040))
        .is_err());
    let (b2_rows, _) = sr1
        .query_bits(Timestamp::I64(3000), Timestamp::I64(3120))
        .unwrap();
    assert_eq!(b2_rows, v4_block2_samples());

    for codec in [StreamCodecId::Chimp128, StreamCodecId::Patas] {
        let mut enc = StreamEncoder::new(Vec::new(), TsKind::I64, codec, 4).unwrap();
        enc.push_batch(&v4_all_samples()).unwrap();
        let (mut raw, _) = enc.finish().unwrap();
        // Flip a payload byte inside block 1 (leaves SFI1/SFE1 valid so StreamReader::open succeeds).
        let b1 = StreamReader::open(Cursor::new(raw.clone()))
            .unwrap()
            .entries()[1];
        let flip_pos = (b1.file_offset as usize) + 72 + (b1.ts_byte_len as usize);
        raw[flip_pos] ^= 0x01;

        let mut sr2 = StreamReader::open(Cursor::new(raw)).unwrap();
        assert!(sr2
            .query_bits(Timestamp::I64(2000), Timestamp::I64(2040))
            .is_err());
        let (b2_rows, _) = sr2
            .query_bits(Timestamp::I64(3000), Timestamp::I64(3120))
            .unwrap();
        assert_eq!(b2_rows, v4_block2_samples());
    }
}
