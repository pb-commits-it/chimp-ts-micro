#![forbid(unsafe_code)]

mod support;

use std::io::Cursor;

use chimp_ts_micro::{
    decode_gorilla, decode_patas, encode_gorilla, encode_patas, run_comparative_benchmark,
    worst_gorilla_bytes, worst_patas_bytes, worst_ts_bytes, worst_val_bytes,
    worst_val_bytes_for_codec, BenchConfig, BenchDatasetKind, Error, StreamCodecId, StreamDecoder,
    StreamEncoder, StreamReader, Timestamp, TsKind, MAX_BENCH_ITERATIONS, MAX_BENCH_SAMPLES,
    MAX_BLOCK_PAYLOAD_BYTES, MAX_BLOCK_SAMPLES,
};

use support::vectors::*;
use support::{hex_encode, CountingReader, RawBitBuilder, ReferenceOracle, SplitMix64};

#[test]
fn gorilla_manually_worked_vectors_and_special_ieee754_bits() {
    // Manually worked vector 1: exact repeat (Case 0).
    // v0 = 0x4024000000000000 (64 b)
    // v1 = v0 -> xor = 0 -> bit '0' (1 b) + 7 zero pad bits -> 0x00
    let vec1 = [0x4024_0000_0000_0000u64, 0x4024_0000_0000_0000];
    let enc1 = encode_gorilla(&vec1).unwrap();
    assert_eq!(hex_encode(&enc1), "402400000000000000");
    assert_eq!(decode_gorilla(&enc1, 2).unwrap(), vec1);

    // Manually worked vector 2: Case 11 -> wider Case 11 -> reusable Case 10.
    // v0 = 10.0  (0x4024_0000_0000_0000)
    // v1 = 10.5  (0x4025_0000_0000_0000): xor = 0x0001_0000_0000_0000, lz=15, tz=48, mlen=1
    //   Case 11: 11 | 01111 | 000000 | 1 (14 b), prev_window=(15, 48)
    // v2 = 10.25 (0x4024_8000_0000_0000): xor = 0x0001_8000_0000_0000, lz=15, tz=47 < 48, mlen=2
    //   Case 11: 11 | 01111 | 000001 | 11 (15 b), prev_window=(15, 47)
    // v3 = 10.75 (0x4025_8000_0000_0000): xor = 0x0001_0000_0000_0000, lz=15 >= 15, tz=48 >= 47
    //   Case 10: 10 | 10 (4 b)
    // Packed after v0: 11011110_00000111_01111000_00111101_00000000 = de07783d00
    let vec2 = [
        0x4024_0000_0000_0000u64,
        0x4025_0000_0000_0000,
        0x4024_8000_0000_0000,
        0x4025_8000_0000_0000,
    ];
    let enc2 = encode_gorilla(&vec2).unwrap();
    assert_eq!(hex_encode(&enc2), "4024000000000000de07783d00");
    assert_eq!(decode_gorilla(&enc2, 4).unwrap(), vec2);

    // Manually worked vector 3: leading-zero 5-bit cap (lz = 31 on xor = 1).
    // v0 = 0x0000_0000_0000_0000, v1 = 0x0000_0000_0000_0001 -> raw_lz=63 -> capped lz=31, tz=0, mlen=33 (mlen-1=32=0b100000)
    // Case 11: 11 | 11111 | 100000 | 32*0 + 1 (46 b) + 2 zero pad bits = ff 00 00 00 00 04
    let vec3 = [0x0000_0000_0000_0000u64, 0x0000_0000_0000_0001];
    let enc3 = encode_gorilla(&vec3).unwrap();
    assert_eq!(hex_encode(&enc3), "0000000000000000ff0000000004");
    assert_eq!(decode_gorilla(&enc3, 2).unwrap(), vec3);

    // All special IEEE-754 bit patterns (+0.0, -0.0, subnormals, +-Inf, qNaN, sNaN payloads).
    let enc_special = encode_gorilla(&V3B_VALUES).unwrap();
    let dec_special = decode_gorilla(&enc_special, V3B_VALUES.len() as u32).unwrap();
    assert_eq!(dec_special, V3B_VALUES);
}

#[test]
fn gorilla_rejects_all_noncanonical_encodings() {
    // 1. Case 10 without active prev_window.
    let mut bb = RawBitBuilder::new();
    bb.push_bits(0x4024_0000_0000_0000, 64);
    bb.push_bits(0b10, 2);
    assert!(matches!(
        decode_gorilla(&bb.finish(), 2),
        Err(Error::NonCanonicalEncoding { .. })
    ));

    // 2. Case 10 with zero raw payload (must use Case 0).
    let mut bb = RawBitBuilder::new();
    bb.push_bits(0x4024_0000_0000_0000, 64);
    // Establish prev_window = (15, 48), mlen = 1.
    bb.push_bits(0b11, 2);
    bb.push_bits(15, 5);
    bb.push_bits(0, 6);
    bb.push_bits(1, 1);
    // Case 10 with raw = 0.
    bb.push_bits(0b10, 2);
    bb.push_bits(0, 1);
    assert!(matches!(
        decode_gorilla(&bb.finish(), 3),
        Err(Error::NonCanonicalEncoding { .. })
    ));

    // 3. Case 11 with lz + mlen > 64 (lz = 31, mlen = 34 => 65 > 64).
    let mut bb = RawBitBuilder::new();
    bb.push_bits(0x4024_0000_0000_0000, 64);
    bb.push_bits(0b11, 2);
    bb.push_bits(31, 5);
    bb.push_bits(33, 6); // mlen = 34
    bb.push_bits(1, 34);
    assert!(matches!(
        decode_gorilla(&bb.finish(), 2),
        Err(Error::NonCanonicalEncoding { .. })
    ));

    // 4. Case 11 with even raw payload (must tighten tz).
    let mut bb = RawBitBuilder::new();
    bb.push_bits(0x4024_0000_0000_0000, 64);
    bb.push_bits(0b11, 2);
    bb.push_bits(15, 5);
    bb.push_bits(1, 6); // mlen = 2
    bb.push_bits(0b10, 2); // even!
    assert!(matches!(
        decode_gorilla(&bb.finish(), 2),
        Err(Error::NonCanonicalEncoding { .. })
    ));

    // 5. Case 11 with non-maximal lz (claimed lz=14 when actual lz=15).
    let mut bb = RawBitBuilder::new();
    bb.push_bits(0x4024_0000_0000_0000, 64);
    bb.push_bits(0b11, 2);
    bb.push_bits(14, 5);
    bb.push_bits(1, 6); // mlen = 2, tz = 48
    bb.push_bits(0b01, 2); // high bit is 0 -> actual lz=15 != 14
    assert!(matches!(
        decode_gorilla(&bb.finish(), 2),
        Err(Error::NonCanonicalEncoding { .. })
    ));

    // 6. Case 11 used despite reusable previous window.
    let mut bb = RawBitBuilder::new();
    bb.push_bits(0x4024_0000_0000_0000, 64);
    // Establish prev_window = (15, 47), mlen = 2.
    bb.push_bits(0b11, 2);
    bb.push_bits(15, 5);
    bb.push_bits(1, 6);
    bb.push_bits(0b11, 2);
    // Now emit Case 11 for lz=15, tz=48 (fits inside (15, 47)!).
    bb.push_bits(0b11, 2);
    bb.push_bits(15, 5);
    bb.push_bits(0, 6);
    bb.push_bits(1, 1);
    assert!(matches!(
        decode_gorilla(&bb.finish(), 3),
        Err(Error::NonCanonicalEncoding { .. })
    ));

    // 7. Non-zero trailing padding bits.
    let mut padded = encode_gorilla(&[0x4024_0000_0000_0000, 0x4024_0000_0000_0000]).unwrap();
    let last = padded.len() - 1;
    padded[last] |= 0x01;
    assert!(matches!(
        decode_gorilla(&padded, 2),
        Err(Error::NonZeroPaddingBits)
    ));

    // 8. Extra trailing byte.
    let mut trailing = encode_gorilla(&[0x4024_0000_0000_0000, 0x4024_0000_0000_0000]).unwrap();
    trailing.push(0x00);
    assert!(matches!(
        decode_gorilla(&trailing, 2),
        Err(Error::NonCanonicalEncoding { .. })
    ));
}

#[test]
fn patas_manually_worked_vectors_ring_128_129_and_special_ieee754_bits() {
    // Manually worked vector 1: exact match (code=0, tz=63, ref_slot=0).
    // v0 BE: 4024000000000000
    // meta[0] = (0 << 9) | (0 << 6) | 63 = 0x003f -> LE 3f00
    let vec1 = [0x4024_0000_0000_0000u64, 0x4024_0000_0000_0000];
    let enc1 = encode_patas(&vec1).unwrap();
    assert_eq!(hex_encode(&enc1), "40240000000000003f00");
    assert_eq!(decode_patas(&enc1, 2).unwrap(), vec1);

    // Manually worked vector 2: 1-byte packed XOR (code=1, tz=48, ref_slot=0).
    // v0 = 0x4024_0000_0000_0000, v1 = 0x4025_0000_0000_0000 -> xor = 1 << 48
    // meta[0] = (0 << 9) | (1 << 6) | 48 = 0x0070 -> LE 7000, packed_data = 01
    let vec2 = [0x4024_0000_0000_0000u64, 0x4025_0000_0000_0000];
    let enc2 = encode_patas(&vec2).unwrap();
    assert_eq!(hex_encode(&enc2), "4024000000000000700001");
    assert_eq!(decode_patas(&enc2, 2).unwrap(), vec2);

    // Manually worked vector 3: 8-byte packed XOR (code=0, tz=0, ref_slot=0).
    // v0 = 0x0000_0000_0000_0000, v1 = 0x8000_0000_0000_0001 -> xor = 0x8000_0000_0000_0001
    // meta[0] = 0x0000 -> LE 0000, packed_data LE = 0100000000000080
    let vec3 = [0x0000_0000_0000_0000u64, 0x8000_0000_0000_0001];
    let enc3 = encode_patas(&vec3).unwrap();
    assert_eq!(hex_encode(&enc3), "000000000000000000000100000000000080");
    assert_eq!(decode_patas(&enc3, 2).unwrap(), vec3);

    // Distance 128 hit vs distance 129 eviction on the 128-slot ring buffer.
    let vals128 = v3d_dist128_values();
    let vals129 = v3d_dist129_values();
    let enc128 = encode_patas(&vals128).unwrap();
    let enc129 = encode_patas(&vals129).unwrap();
    assert_eq!(
        decode_patas(&enc128, vals128.len() as u32).unwrap(),
        vals128
    );
    assert_eq!(
        decode_patas(&enc129, vals129.len() as u32).unwrap(),
        vals129
    );
    // At distance 128, sample 128 matches slot 0 exactly (0 data bytes);
    // at distance 129, slot 0 was evicted so sample 129 XORs with sample 128 (extra data bytes).
    let last_meta_128 = u16::from_le_bytes([
        enc128[8 + 2 * (vals128.len() - 2)],
        enc128[8 + 2 * (vals128.len() - 2) + 1],
    ]);
    assert_eq!((last_meta_128 >> 9) & 0x7F, 0, "dist 128 must hit slot 0");
    assert_eq!(
        last_meta_128 & 0x1FF,
        63,
        "dist 128 must emit exact match (code=0, tz=63)"
    );

    let last_meta_129 = u16::from_le_bytes([
        enc129[8 + 2 * (vals129.len() - 2)],
        enc129[8 + 2 * (vals129.len() - 2) + 1],
    ]);
    assert_eq!(
        (last_meta_129 >> 9) & 0x7F,
        0,
        "dist 129 falls back to (129-1)&127 == 0 (which now holds sample 128, non-zero xor)"
    );
    assert_ne!(
        last_meta_129 & 0x1FF,
        63,
        "dist 129 must NOT be exact match"
    );

    // Special IEEE-754 bit patterns.
    let enc_special = encode_patas(&V3B_VALUES).unwrap();
    assert_eq!(
        decode_patas(&enc_special, V3B_VALUES.len() as u32).unwrap(),
        V3B_VALUES
    );
}

#[test]
fn patas_rejects_all_noncanonical_encodings() {
    // 1. OOB ring index (i=1, ref_slot=1 >= 1) -> InvalidRingIndex.
    let mut bad = encode_patas(&[0x4024_0000_0000_0000, 0x4024_0000_0000_0000]).unwrap();
    let bad_meta: u16 = (1u16 << 9) | 63;
    bad[8..10].copy_from_slice(&bad_meta.to_le_bytes());
    assert!(matches!(
        decode_patas(&bad, 2),
        Err(Error::InvalidRingIndex {
            sample_index: 1,
            ring_index: 1
        })
    ));

    // 2. Stale slot (3 identical samples: sample 2 must reference slot 1, not slot 0).
    let mut stale = encode_patas(&[
        0x4024_0000_0000_0000,
        0x4024_0000_0000_0000,
        0x4024_0000_0000_0000,
    ])
    .unwrap();
    let stale_meta: u16 = 63; // ref_slot=0 instead of 1
    stale[10..12].copy_from_slice(&stale_meta.to_le_bytes());
    assert!(matches!(
        decode_patas(&stale, 3),
        Err(Error::NonCanonicalEncoding { .. })
    ));

    // 3. Reserved metadata (code=0, tz in 8..=62).
    for tz in [8u16, 32, 62] {
        let mut res = Vec::new();
        res.extend_from_slice(&0x4024_0000_0000_0000u64.to_be_bytes());
        res.extend_from_slice(&tz.to_le_bytes());
        assert!(matches!(
            decode_patas(&res, 2),
            Err(Error::NonCanonicalEncoding { .. })
        ));
    }

    // 4. Even shifted_xor (must shift out all trailing zeros).
    let mut even = encode_patas(&[0x4024_0000_0000_0000, 0x4025_0000_0000_0000]).unwrap();
    // Change tz from 48 to 47 and shifted_xor from 0x01 to 0x02 (even!).
    let meta_even: u16 = (1u16 << 6) | 47;
    even[8..10].copy_from_slice(&meta_even.to_le_bytes());
    even[10] = 0x02;
    assert!(matches!(
        decode_patas(&even, 2),
        Err(Error::NonCanonicalEncoding { .. })
    ));

    // 5. Zero top byte (non-minimal byte_count: code=2 with bytes [0x01, 0x00]).
    let mut non_min = Vec::new();
    non_min.extend_from_slice(&0x4024_0000_0000_0000u64.to_be_bytes());
    let meta_2: u16 = (2u16 << 6) | 48;
    non_min.extend_from_slice(&meta_2.to_le_bytes());
    non_min.extend_from_slice(&[0x01, 0x00]);
    assert!(matches!(
        decode_patas(&non_min, 2),
        Err(Error::NonCanonicalEncoding { .. })
    ));

    // 6. Shift overflow (shifted_xor = 0x03 has 62 leading zeros, tz = 63 overflows u64).
    let mut ovf = Vec::new();
    ovf.extend_from_slice(&0x4024_0000_0000_0000u64.to_be_bytes());
    let meta_ovf: u16 = (1u16 << 6) | 63;
    ovf.extend_from_slice(&meta_ovf.to_le_bytes());
    ovf.push(0x03);
    assert!(matches!(
        decode_patas(&ovf, 2),
        Err(Error::NonCanonicalEncoding { .. })
    ));

    // 7. Truncated metadata and truncated packed_data -> UnexpectedEof.
    let valid = encode_patas(&[0x4024_0000_0000_0000, 0x4025_0000_0000_0000]).unwrap();
    for cut in 0..valid.len() {
        assert!(
            matches!(decode_patas(&valid[..cut], 2), Err(Error::UnexpectedEof)),
            "cut={cut} must return UnexpectedEof"
        );
    }

    // 8. Extra trailing byte -> NonCanonicalEncoding.
    let mut trailing = valid;
    trailing.push(0x00);
    assert!(matches!(
        decode_patas(&trailing, 2),
        Err(Error::NonCanonicalEncoding { .. })
    ));
}

#[test]
fn worst_case_bounds_exact_and_under_max_block_payload() {
    let counts = [1u32, 2, 256, MAX_BLOCK_SAMPLES];
    let expected_gorilla = [8u32, 18, 2_463, 630_783];
    let expected_patas = [8u32, 18, 2_558, 655_358];

    for ((&n, &eg), &ep) in counts
        .iter()
        .zip(expected_gorilla.iter())
        .zip(expected_patas.iter())
    {
        assert_eq!(worst_gorilla_bytes(n).unwrap(), eg);
        assert_eq!(worst_patas_bytes(n).unwrap(), ep);
        assert_eq!(
            worst_val_bytes_for_codec(0, n).unwrap(),
            worst_val_bytes(n).unwrap()
        );
        assert_eq!(worst_val_bytes_for_codec(1, n).unwrap(), eg);
        assert_eq!(worst_val_bytes_for_codec(2, n).unwrap(), ep);
        assert!(worst_ts_bytes(n).unwrap() + eg <= MAX_BLOCK_PAYLOAD_BYTES);
        assert!(worst_ts_bytes(n).unwrap() + ep <= MAX_BLOCK_PAYLOAD_BYTES);
    }
    assert!(matches!(
        worst_val_bytes_for_codec(9, 10),
        Err(Error::UnsupportedCodec { codec_id: 9 })
    ));

    // Verify exact attainment at n=2 for Gorilla (77-bit Case 11 -> 18 B) and n=256 for Patas (2558 B),
    // and verify alternating worst-case Gorilla windows never exceed worst_gorilla_bytes(256).
    let g_pair = [0x0000_0000_0000_0000u64, 0x8000_0000_0000_0001];
    let g_enc2 = encode_gorilla(&g_pair).unwrap();
    assert_eq!(g_enc2.len(), worst_gorilla_bytes(2).unwrap() as usize);
    assert_eq!(decode_gorilla(&g_enc2, 2).unwrap(), g_pair);

    let mut rng = SplitMix64::new(0xDEAD_BEEF_CAFE_BABE);
    let mut vals_gorilla = Vec::with_capacity(256);
    let mut cur = 0u64;
    for i in 0..256u64 {
        // Alternate (lz=0, tz=1) and (lz=1, tz=0) so prev_window can never be reused (76 bits/step).
        let xor = if (i & 1) == 0 {
            (rng.next_u64() | 0x8000_0000_0000_0002) & !1u64
        } else {
            (rng.next_u64() | 0x4000_0000_0000_0001) & !(1u64 << 63)
        };
        cur ^= xor;
        vals_gorilla.push(cur);
    }
    let g_enc = encode_gorilla(&vals_gorilla).unwrap();
    assert!(g_enc.len() <= worst_gorilla_bytes(256).unwrap() as usize);
    assert!(g_enc.len() >= 2_400);
    assert_eq!(decode_gorilla(&g_enc, 256).unwrap(), vals_gorilla);

    // Patas attains exact worst_patas_bytes(256) = 2558 B when every step emits 8-byte XOR.
    let mut vals_patas = Vec::with_capacity(256);
    let mut prev_p = 0u64;
    vals_patas.push(prev_p);
    for i in 1..256u64 {
        // Unique 14-bit suffix (i) guarantees suffix-table miss, and flipping MSB + low bits guarantees >= 57 sig_bits (8 B).
        let next_p = ((prev_p ^ 0x8000_0000_0000_0000) & !0x3FFF) | (i & 0x3FFF);
        vals_patas.push(next_p);
        prev_p = next_p;
    }
    let p_enc = encode_patas(&vals_patas).unwrap();
    assert_eq!(p_enc.len(), worst_patas_bytes(256).unwrap() as usize);
    assert_eq!(decode_patas(&p_enc, 256).unwrap(), vals_patas);
}

#[test]
fn stream_container_roundtrip_all_three_codecs_i64_and_u64() {
    let codecs = [
        StreamCodecId::Chimp128,
        StreamCodecId::Gorilla,
        StreamCodecId::Patas,
    ];
    let i64_samples = v6_i64_negative_and_straddling_samples();
    let u64_samples = v7_u64_straddling_2_63_samples();

    for &codec in &codecs {
        for (kind, samples, start, end) in [
            (
                TsKind::I64,
                i64_samples.as_slice(),
                Timestamp::I64(-250),
                Timestamp::I64(5),
            ),
            (
                TsKind::U64,
                u64_samples.as_slice(),
                Timestamp::U64(U64_HALF - 200),
                Timestamp::U64(U64_HALF + 10),
            ),
        ] {
            let mut oracle = ReferenceOracle::new(kind, 3);
            oracle.append(samples).unwrap();
            let expected = oracle.query(start, end).unwrap();

            let mut enc = StreamEncoder::new(Vec::new(), kind, codec, 3).unwrap();
            enc.push_batch(samples).unwrap();
            let (raw, stats) = enc.finish().unwrap();
            assert_eq!(stats.codec, codec);
            assert_eq!(stats.blocks_written, 3);

            // O(1) three-read open.
            let mut sr = StreamReader::open(CountingReader::new(Cursor::new(raw.clone()))).unwrap();
            assert_eq!(sr.header().codec, codec);
            assert_eq!(sr.reader().ranges().len(), 3);

            // Range query & zero-decode aggregate.
            let (rows, _) = sr.query_bits(start, end).unwrap();
            assert_eq!(rows, expected);
            let agg = sr
                .aggregate(samples[0].ts, samples[samples.len() - 1].ts)
                .unwrap();
            assert_eq!(agg.count, samples.len() as u64);
            assert_eq!(agg.blocks_scanned, 0);
            assert_eq!(agg.blocks_metadata_only, 3);

            // Full verify & pipe decode.
            let vrep = sr.verify_all().unwrap();
            assert_eq!(vrep.codec, codec);
            assert_eq!(vrep.samples_verified, samples.len() as u64);

            let (pipe_rows, pipe_rep) = StreamDecoder::new(Cursor::new(raw))
                .unwrap()
                .decode_all()
                .unwrap();
            assert_eq!(pipe_rows, samples);
            assert_eq!(pipe_rep, vrep);
        }
    }
}

#[test]
fn comparative_benchmark_bit_exact_and_deterministic_ratios() {
    let cfg = BenchConfig {
        datasets: BenchDatasetKind::ALL.to_vec(),
        sample_count: 1_024,
        block_capacity: 128,
        iterations: 2,
    };
    let rep1 = run_comparative_benchmark(&cfg).unwrap();
    let rep2 = run_comparative_benchmark(&cfg).unwrap();

    assert_eq!(rep1.results.len(), 5);
    assert_eq!(rep2.results.len(), 5);

    for (r1, r2) in rep1.results.iter().zip(rep2.results.iter()) {
        assert_eq!(r1.dataset, r2.dataset);
        assert_eq!(r1.sample_count, 1_024);
        assert_eq!(r1.blocks, 8);
        assert_eq!(r1.dod_ts_bytes, r2.dod_ts_bytes);
        assert_eq!(
            r1.dod_bits_per_sample.to_bits(),
            r2.dod_bits_per_sample.to_bits()
        );
        assert_eq!(r1.metrics.len(), 3);
        for (m1, m2) in r1.metrics.iter().zip(r2.metrics.iter()) {
            assert_eq!(m1.codec, m2.codec);
            assert_eq!(m1.raw_val_bytes, m2.raw_val_bytes);
            assert_eq!(m1.compressed_val_bytes, m2.compressed_val_bytes);
            assert_eq!(m1.stream_bytes, m2.stream_bytes);
            assert_eq!(
                m1.val_bits_per_sample.to_bits(),
                m2.val_bits_per_sample.to_bits()
            );
            assert_eq!(
                m1.total_bits_per_sample.to_bits(),
                m2.total_bits_per_sample.to_bits()
            );
            assert!(m1.encode_m_samples_per_sec > 0.0);
            assert!(m1.decode_m_samples_per_sec > 0.0);
        }
    }
}

#[test]
fn comparative_benchmark_compression_ordering_sanity() {
    let cfg = BenchConfig {
        datasets: vec![
            BenchDatasetKind::SteadyTelemetry,
            BenchDatasetKind::StepQuantizedSensor,
        ],
        sample_count: 2_048,
        block_capacity: 256,
        iterations: 1,
    };
    let report = run_comparative_benchmark(&cfg).unwrap();

    for res in &report.results {
        // Steady intervals must achieve < 2 bits/sample in Gorilla Delta-of-Delta!
        assert!(
            res.dod_bits_per_sample < 2.0,
            "{:?} expected DoD < 2 b/s, got {}",
            res.dataset,
            res.dod_bits_per_sample
        );
        let chimp = res
            .metrics
            .iter()
            .find(|m| m.codec == StreamCodecId::Chimp128)
            .unwrap();
        let patas = res
            .metrics
            .iter()
            .find(|m| m.codec == StreamCodecId::Patas)
            .unwrap();
        // Chimp128 and Patas must be substantially below raw 64 bits/sample on telemetry/sensor workloads.
        assert!(
            chimp.val_bits_per_sample < 24.0,
            "{:?} Chimp128 expected < 24 b/s, got {}",
            res.dataset,
            chimp.val_bits_per_sample
        );
        assert!(
            patas.val_bits_per_sample < 32.0,
            "{:?} Patas expected < 32 b/s, got {}",
            res.dataset,
            patas.val_bits_per_sample
        );
    }
}

#[test]
fn comparative_benchmark_rejects_invalid_caps() {
    // Empty dataset list -> InvalidArgument (exit 2).
    let err = run_comparative_benchmark(&BenchConfig {
        datasets: Vec::new(),
        sample_count: 16,
        block_capacity: 16,
        iterations: 1,
    })
    .unwrap_err();
    assert!(matches!(err, Error::InvalidArgument { .. }));
    assert_eq!(err.exit_code(), 2);

    // Zero samples -> InvalidArgument (exit 2).
    let err = run_comparative_benchmark(&BenchConfig {
        datasets: vec![BenchDatasetKind::SteadyTelemetry],
        sample_count: 0,
        block_capacity: 16,
        iterations: 1,
    })
    .unwrap_err();
    assert!(matches!(err, Error::InvalidArgument { .. }));

    // Exceeding MAX_BENCH_SAMPLES -> ResourceLimitExceeded (exit 2).
    let err = run_comparative_benchmark(&BenchConfig {
        datasets: vec![BenchDatasetKind::SteadyTelemetry],
        sample_count: MAX_BENCH_SAMPLES + 1,
        block_capacity: 16,
        iterations: 1,
    })
    .unwrap_err();
    assert!(matches!(
        err,
        Error::ResourceLimitExceeded {
            limit: "MAX_BENCH_SAMPLES",
            ..
        }
    ));

    // Zero iterations -> InvalidArgument.
    let err = run_comparative_benchmark(&BenchConfig {
        datasets: vec![BenchDatasetKind::SteadyTelemetry],
        sample_count: 16,
        block_capacity: 16,
        iterations: 0,
    })
    .unwrap_err();
    assert!(matches!(err, Error::InvalidArgument { .. }));

    // Exceeding MAX_BENCH_ITERATIONS -> ResourceLimitExceeded.
    let err = run_comparative_benchmark(&BenchConfig {
        datasets: vec![BenchDatasetKind::SteadyTelemetry],
        sample_count: 16,
        block_capacity: 16,
        iterations: MAX_BENCH_ITERATIONS + 1,
    })
    .unwrap_err();
    assert!(matches!(
        err,
        Error::ResourceLimitExceeded {
            limit: "MAX_BENCH_ITERATIONS",
            ..
        }
    ));
}
