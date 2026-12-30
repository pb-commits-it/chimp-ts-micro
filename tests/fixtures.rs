mod support;

use std::fs;
use std::io::Cursor;

use chimp_ts_micro::{
    crc32c, decode_chimp128, decode_dod, encode_chimp128, encode_dod, worst_ts_bytes,
    worst_val_bytes, SampleBits, StoreReader, StoreWriter, Timestamp, TsKind, BLOCK_FLAG_ALL_NAN,
    BLOCK_FLAG_HAS_NAN, BLOCK_FLAG_HAS_NEG_ZERO, CANONICAL_QNAN_BITS,
};

use support::vectors::*;
use support::{hex_decode, hex_encode, sha256_hex, CountingReader, TempDir};

#[test]
fn fixtures_json_sha256_matches_pin() {
    let bytes = include_bytes!("fixtures.json");
    assert_eq!(
        sha256_hex(bytes),
        FIXTURES_JSON_SHA256,
        "tests/fixtures.json must match pinned SHA-256 verbatim"
    );
    let text = std::str::from_utf8(bytes).expect("valid utf-8");
    assert!(text.contains(V1_EXPECTED_HEX));
    assert!(text.contains(V2_EXPECTED_HEX));
    assert!(text.contains(V3A_EXPECTED_HEX));
    assert!(text.contains(V3B_EXPECTED_VAL_HEX));
    assert!(text.contains(V4_FULL_FILE_HEX));
}

#[test]
fn crc32c_catalogue_and_rfc3720_b4() {
    assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    // RFC 3720 section B.4 vectors
    assert_eq!(crc32c(&[0x00; 32]), 0x8a91_36aa);
    assert_eq!(crc32c(&[0xff; 32]), 0x62a8_ab43);
    let inc: Vec<u8> = (0u8..32).collect();
    assert_eq!(crc32c(&inc), 0x46dd_794e);
    let dec: Vec<u8> = (0u8..32).rev().collect();
    assert_eq!(crc32c(&dec), 0x113f_db5c);
}

#[test]
fn v1_dod_all_tiers_i64() {
    let input: Vec<Timestamp> = V1_TIMESTAMPS.iter().copied().map(Timestamp::I64).collect();
    let encoded = encode_dod(TsKind::I64, &input).expect("encode V1");
    assert_eq!(encoded.len(), 29);
    assert_eq!(hex_encode(&encoded), V1_EXPECTED_HEX);
    let decoded = decode_dod(TsKind::I64, &encoded, input.len() as u32).expect("decode V1");
    assert_eq!(decoded, input);
}

#[test]
fn v2_dod_u64_boundaries() {
    let input: Vec<Timestamp> = V2_TIMESTAMPS.iter().copied().map(Timestamp::U64).collect();
    let encoded = encode_dod(TsKind::U64, &input).expect("encode V2");
    assert_eq!(encoded.len(), 21);
    assert_eq!(hex_encode(&encoded), V2_EXPECTED_HEX);
    let decoded = decode_dod(TsKind::U64, &encoded, input.len() as u32).expect("decode V2");
    assert_eq!(decoded, input);
}

#[test]
fn v3a_chimp128_four_cases() {
    let encoded = encode_chimp128(&V3A_VALUES).expect("encode V3a");
    assert_eq!(encoded.len(), 24);
    assert_eq!(hex_encode(&encoded), V3A_EXPECTED_HEX);
    let decoded = decode_chimp128(&encoded, V3A_VALUES.len() as u32).expect("decode V3a");
    assert_eq!(decoded, V3A_VALUES);
}

#[test]
fn v3d_ring_window_boundary_128_and_129() {
    // Distance == 128 hits ring[0] via Case 00 (9 bits), value-stream CRC only.
    let vals128 = v3d_dist128_values();
    assert_eq!(vals128.len(), 129);
    let enc128 = encode_chimp128(&vals128).expect("encode dist128");
    assert_eq!(enc128.len(), V3D_DIST128_BYTE_LEN);
    assert_eq!(crc32c(&enc128), V3D_DIST128_VAL_CRC32C);
    let dec128 = decode_chimp128(&enc128, vals128.len() as u32).expect("decode dist128");
    assert_eq!(dec128, vals128);

    // Distance == 129 evicts v[0] after ring[0] overwritten by v[128], uses Case 10 qlz 24.
    let vals129 = v3d_dist129_values();
    assert_eq!(vals129.len(), 130);
    let enc129 = encode_chimp128(&vals129).expect("encode dist129");
    assert_eq!(enc129.len(), V3D_DIST129_BYTE_LEN);
    assert_eq!(crc32c(&enc129), V3D_DIST129_VAL_CRC32C);
    let dec129 = decode_chimp128(&enc129, vals129.len() as u32).expect("decode dist129");
    assert_eq!(dec129, vals129);
}

#[test]
fn v3b_ieee754_special_bits_and_zone_map_both_ts_kinds() {
    let encoded_vals = encode_chimp128(&V3B_VALUES).expect("encode V3b values");
    assert_eq!(encoded_vals.len(), 44);
    assert_eq!(hex_encode(&encoded_vals), V3B_EXPECTED_VAL_HEX);
    let decoded_vals =
        decode_chimp128(&encoded_vals, V3B_VALUES.len() as u32).expect("decode V3b values");
    assert_eq!(decoded_vals, V3B_VALUES);

    // Verify block bytes and CRCs are identical for both TsKind::I64 and TsKind::U64.
    let dir = TempDir::new("v3b");
    let mut block_frames: Vec<Vec<u8>> = Vec::new();
    for (idx, kind) in [TsKind::I64, TsKind::U64].into_iter().enumerate() {
        let p = dir.file(&format!("v3b_{idx}.chimpts"));
        let mut w = StoreWriter::create(&p, kind, 16).expect("create");
        let samples: Vec<SampleBits> = V3B_TIMESTAMPS
            .iter()
            .zip(V3B_VALUES.iter())
            .map(|(&t, &v)| SampleBits {
                ts: match kind {
                    TsKind::I64 => Timestamp::I64(t),
                    TsKind::U64 => Timestamp::U64(t as u64),
                },
                value_bits: v,
            })
            .collect();
        let headers = w.append_bits(&samples).expect("append V3b");
        assert_eq!(headers.len(), 1);
        let h = headers[0];
        assert_eq!(h.block_seq, 0);
        assert_eq!(h.count, 10);
        assert_eq!(h.block_flags, 0x000f);
        assert_eq!(h.min_val_bits, 0xfff0_0000_0000_0000);
        assert_eq!(h.max_val_bits, 0x7ff0_0000_0000_0000);
        assert_eq!(h.sum_bits, CANONICAL_QNAN_BITS);
        assert_eq!(h.header_crc32c, 0x6889_c745);
        assert_eq!(h.payload_crc32c, 0xc399_2eb5);

        let raw = fs::read(&p).expect("read");
        let mut r = StoreReader::open(Cursor::new(raw.clone())).expect("open");
        assert_eq!(r.block_entries()[0].block_crc32c, 0x0cf1_d2c8);
        let report = r.verify_all().expect("verify");
        assert_eq!(report.blocks_verified, 1);
        assert_eq!(report.samples_verified, 10);

        let (start, end) = match kind {
            TsKind::I64 => (Timestamp::I64(100), Timestamp::I64(109)),
            TsKind::U64 => (Timestamp::U64(100), Timestamp::U64(109)),
        };
        let (got, _) = r.query_bits(start, end).expect("query");
        assert_eq!(got, samples);
        block_frames.push(raw[32..].to_vec());
    }
    assert_eq!(
        block_frames[0], block_frames[1],
        "V3b block frame bytes must be identical for I64 and U64"
    );
}

#[test]
fn v3c_single_neg_zero_block() {
    let dir = TempDir::new("v3c");
    let p = dir.file("v3c.chimpts");
    let mut w = StoreWriter::create(&p, TsKind::I64, 4).expect("create");
    let sample = SampleBits {
        ts: Timestamp::I64(V3C_TS),
        value_bits: V3C_VAL,
    };
    let headers = w.append_bits(&[sample]).expect("append V3c");
    assert_eq!(headers.len(), 1);
    let h = headers[0];
    assert_eq!(h.block_seq, 0);
    assert_eq!(h.count, 1);
    assert_eq!(h.block_flags, BLOCK_FLAG_HAS_NEG_ZERO);
    assert_eq!(h.min_ts, Timestamp::I64(500));
    assert_eq!(h.max_ts, Timestamp::I64(500));
    assert_eq!(h.min_val_bits, 0x8000_0000_0000_0000);
    assert_eq!(h.max_val_bits, 0x8000_0000_0000_0000);
    assert_eq!(h.sum_bits, 0x8000_0000_0000_0000);
    assert_eq!(h.header_crc32c, 0xe095_92d0);
    assert_eq!(h.payload_crc32c, 0x8b5e_3d1f);

    let ts_hex = hex_encode(&encode_dod(TsKind::I64, &[Timestamp::I64(V3C_TS)]).unwrap());
    let val_hex = hex_encode(&encode_chimp128(&[V3C_VAL]).unwrap());
    assert_eq!(ts_hex, V3C_EXPECTED_TS_HEX);
    assert_eq!(val_hex, V3C_EXPECTED_VAL_HEX);

    let raw = fs::read(&p).expect("read");
    let mut r = StoreReader::open(Cursor::new(raw)).expect("open");
    assert_eq!(r.block_entries()[0].block_crc32c, 0x44a8_ec6f);
    let (got, _) = r
        .query_bits(Timestamp::I64(500), Timestamp::I64(500))
        .expect("query");
    assert_eq!(got, vec![sample]);
    r.verify_all().expect("verify");
}

#[test]
fn v4_three_block_file_byte_exact() {
    let dir = TempDir::new("v4");
    let p = dir.file("v4.chimpts");
    let mut w = StoreWriter::create(&p, TsKind::I64, 4).expect("create V4");
    let headers = w.append_bits(&v4_all_samples()).expect("append V4");
    assert_eq!(headers.len(), 3);

    let raw = fs::read(&p).expect("read V4");
    assert_eq!(raw.len(), V4_TOTAL_BYTES);
    assert_eq!(crc32c(&raw), V4_FULL_FILE_CRC32C);
    assert_eq!(hex_encode(&raw[0..32]), V4_FILE_HEADER_HEX);
    assert_eq!(hex_encode(&raw), V4_FULL_FILE_HEX);

    let mut r = StoreReader::open(Cursor::new(raw)).expect("open V4");
    assert_eq!(r.file_header().header_crc32c, V4_FILE_HEADER_CRC32C);
    assert_eq!(r.block_entries().len(), 3);
    assert_eq!(r.block_entries()[0].file_offset, 32);
    assert_eq!(r.block_entries()[0].frame_bytes, 112);
    assert_eq!(r.block_entries()[0].block_crc32c, 0xe59c_5e5a);
    assert_eq!(r.block_entries()[1].file_offset, 144);
    assert_eq!(r.block_entries()[1].frame_bytes, 109);
    assert_eq!(r.block_entries()[1].block_crc32c, 0x3a9f_62a1);
    assert_eq!(r.block_entries()[2].file_offset, 253);
    assert_eq!(r.block_entries()[2].frame_bytes, 102);
    assert_eq!(r.block_entries()[2].block_crc32c, 0xa53d_6a0d);

    let report = r.verify_all().expect("verify V4");
    assert_eq!(report.file_bytes, 355);
    assert_eq!(report.blocks_verified, 3);
    assert_eq!(report.samples_verified, 11);
    assert_eq!(report.payload_bytes_verified, 83);
}

#[test]
fn v6_i64_negative_and_zero_straddling_blocks() {
    let dir = TempDir::new("v6");
    let p = dir.file("v6.chimpts");
    let mut w = StoreWriter::create(&p, TsKind::I64, 3).expect("create V6");
    let all = v6_i64_negative_and_straddling_samples();
    let headers = w.append_bits(&all).expect("append V6");
    assert_eq!(headers.len(), 3);
    assert_eq!(headers[0].min_ts, Timestamp::I64(-300));
    assert_eq!(headers[0].max_ts, Timestamp::I64(-200));
    assert_eq!(headers[1].min_ts, Timestamp::I64(-100));
    assert_eq!(headers[1].max_ts, Timestamp::I64(5));
    assert_eq!(headers[2].min_ts, Timestamp::I64(100));
    assert_eq!(headers[2].max_ts, Timestamp::I64(300));

    let raw = fs::read(&p).expect("read V6");
    let mut r = StoreReader::open(CountingReader::new(Cursor::new(raw))).expect("open V6");

    // Straddling query Q[-250, 5] must scan B0 & B1, prune B2, and return 5 rows.
    r.reader_mut().reset_counts();
    let (rows, stats) = r
        .query_bits(Timestamp::I64(-250), Timestamp::I64(5))
        .expect("Q[-250, 5]");
    assert_eq!(stats.blocks_scanned, 2);
    assert_eq!(stats.blocks_pruned, 1);
    assert_eq!(rows.len(), 5);
    assert_eq!(rows, all[1..6]);

    // Negative inter-block gap Q[-199, -101] must prune all 3 blocks with 0 bytes read.
    r.reader_mut().reset_counts();
    let (rows, stats) = r
        .query_bits(Timestamp::I64(-199), Timestamp::I64(-101))
        .expect("Q[-199, -101]");
    assert!(rows.is_empty());
    assert_eq!(stats.blocks_pruned, 3);
    assert_eq!(stats.payload_bytes_read, 0);
    assert_eq!(r.reader().bytes_read(), 0);

    // Exact negative edge Q[-200, -200] must return -0.0 bit-exact.
    r.reader_mut().reset_counts();
    let (rows, stats) = r
        .query_bits(Timestamp::I64(-200), Timestamp::I64(-200))
        .expect("Q[-200, -200]");
    assert_eq!(stats.blocks_scanned, 1);
    assert_eq!(stats.blocks_pruned, 2);
    assert_eq!(rows, vec![all[2]]);
    assert_eq!(rows[0].value_bits, 0x8000_0000_0000_0000);

    r.verify_all().expect("verify V6");
}

#[test]
fn v7_u64_straddling_2_63_blocks() {
    let dir = TempDir::new("v7");
    let p = dir.file("v7.chimpts");
    let mut w = StoreWriter::create(&p, TsKind::U64, 3).expect("create V7");
    let all = v7_u64_straddling_2_63_samples();
    let headers = w.append_bits(&all).expect("append V7");
    assert_eq!(headers.len(), 3);
    assert_eq!(headers[0].min_ts, Timestamp::U64(U64_HALF - 300));
    assert_eq!(headers[1].min_ts, Timestamp::U64(U64_HALF - 10));
    assert_eq!(headers[1].max_ts, Timestamp::U64(U64_HALF + 10));
    assert_eq!(headers[2].max_ts, Timestamp::U64(U64_HALF + 300));

    let raw = fs::read(&p).expect("read V7");
    let mut r = StoreReader::open(CountingReader::new(Cursor::new(raw))).expect("open V7");

    // Straddling 2^63 query [HALF - 200, HALF + 10] scans B0 & B1, prunes B2, returns 5 rows.
    r.reader_mut().reset_counts();
    let (rows, stats) = r
        .query_bits(
            Timestamp::U64(U64_HALF - 200),
            Timestamp::U64(U64_HALF + 10),
        )
        .expect("Q[HALF-200, HALF+10]");
    assert_eq!(stats.blocks_scanned, 2);
    assert_eq!(stats.blocks_pruned, 1);
    assert_eq!(rows, all[1..6]);

    // Exact 2^63 point query returns -0.0 bit-exact.
    r.reader_mut().reset_counts();
    let (rows, stats) = r
        .query_bits(Timestamp::U64(U64_HALF), Timestamp::U64(U64_HALF))
        .expect("Q[HALF, HALF]");
    assert_eq!(stats.blocks_scanned, 1);
    assert_eq!(stats.blocks_pruned, 2);
    assert_eq!(rows, vec![all[4]]);
    assert_eq!(rows[0].value_bits, 0x8000_0000_0000_0000);

    // Gap above 2^63 prunes all 3 blocks with 0 bytes read.
    r.reader_mut().reset_counts();
    let (rows, stats) = r
        .query_bits(Timestamp::U64(U64_HALF + 11), Timestamp::U64(U64_HALF + 99))
        .expect("Q gap");
    assert!(rows.is_empty());
    assert_eq!(stats.blocks_pruned, 3);
    assert_eq!(r.reader().bytes_read(), 0);

    r.verify_all().expect("verify V7");
}

#[test]
fn all_nan_block_sets_has_nan_and_all_nan_and_roundtrips_payloads() {
    let dir = TempDir::new("all_nan");
    let p = dir.file("all_nan.chimpts");
    let mut w = StoreWriter::create(&p, TsKind::I64, 8).expect("create");
    let samples = vec![
        SampleBits {
            ts: Timestamp::I64(10),
            value_bits: 0x7ff8_0000_0000_0000, // canonical qNaN
        },
        SampleBits {
            ts: Timestamp::I64(20),
            value_bits: 0xfff8_0000_0000_1337, // negative payload qNaN
        },
        SampleBits {
            ts: Timestamp::I64(30),
            value_bits: 0x7ff0_0000_0000_0001, // signaling payload sNaN
        },
    ];
    let headers = w.append_bits(&samples).expect("append ALL_NAN");
    let h = headers[0];
    assert_eq!(h.block_flags, BLOCK_FLAG_HAS_NAN | BLOCK_FLAG_ALL_NAN);
    assert_eq!(h.min_val_bits, CANONICAL_QNAN_BITS);
    assert_eq!(h.max_val_bits, CANONICAL_QNAN_BITS);
    assert_eq!(h.sum_bits, CANONICAL_QNAN_BITS);

    let raw = fs::read(&p).expect("read");
    let mut r = StoreReader::open(Cursor::new(raw)).expect("open");
    let (got, _) = r
        .query_bits(Timestamp::I64(10), Timestamp::I64(30))
        .expect("query");
    assert_eq!(got, samples);
    r.verify_all().expect("verify");
}

#[test]
fn analytical_worst_case_bounds_exact_and_attained() {
    assert_eq!(worst_ts_bytes(1).unwrap(), 8);
    assert_eq!(worst_val_bytes(1).unwrap(), 8);
    assert_eq!(worst_ts_bytes(2).unwrap(), 17);
    assert_eq!(worst_val_bytes(2).unwrap(), 17);
    assert_eq!(worst_ts_bytes(256).unwrap(), 2208);
    assert_eq!(worst_val_bytes(256).unwrap(), 2208);
    assert_eq!(worst_ts_bytes(65_536).unwrap(), 565_248);
    assert_eq!(worst_val_bytes(65_536).unwrap(), 565_248);

    // Crafted alternating all-T5 timestamp stream attains exact 2,208-byte bound at N = 256.
    let mut ts = Vec::with_capacity(256);
    let mut cur: u64 = 0;
    ts.push(Timestamp::U64(cur));
    let d1: u64 = 1u64 << 56; // 9-byte ULEB128 (56 + 1 bits = 57 bits -> 9 bytes)
    cur += d1;
    ts.push(Timestamp::U64(cur));
    let mut prev_d = d1;
    for i in 2..256 {
        let next_d = if i % 2 == 0 { 1u64 } else { 1u64 << 33 };
        let _ = prev_d;
        cur += next_d;
        ts.push(Timestamp::U64(cur));
        prev_d = next_d;
    }
    let encoded = encode_dod(TsKind::U64, &ts).expect("encode worst-case T5");
    assert_eq!(encoded.len(), 2208);
    let decoded = decode_dod(TsKind::U64, &encoded, 256).expect("decode worst-case T5");
    assert_eq!(decoded, ts);

    // Sanity check V4 full hex decode matches V4_TOTAL_BYTES
    assert_eq!(hex_decode(V4_FULL_FILE_HEX).len(), V4_TOTAL_BYTES);
}
