#![cfg(feature = "mutants")]

mod support;

use std::fs;
use std::io::Cursor;

use chimp_ts_micro::mutants::{with_mutant, Mutant};
use chimp_ts_micro::{
    crc32c, decode_dod, decode_gorilla, encode_chimp128, encode_dod, encode_gorilla, encode_patas,
    Error, SampleBits, StoreReader, StoreWriter, StreamCodecId, StreamDecoder, StreamEncoder,
    StreamReader, Timestamp, TsKind, BLOCK_FLAG_HAS_NEG_ZERO, STREAM_FOOTER_BYTES,
    STREAM_INDEX_HEADER_BYTES,
};

use support::vectors::*;
use support::{hex_decode, hex_encode, CountingReader, TempDir};

#[test]
fn mutant_d1_float_eq_normalize_neg_zero_turns_red() {
    // Clean baseline passes V3b, V3c, and Q3.
    assert_eq!(
        hex_encode(&encode_chimp128(&V3B_VALUES).unwrap()),
        V3B_EXPECTED_VAL_HEX
    );

    // Under D1: V3b encoded hex diverges, V3c loses -0.0 in payload & zone map, and Q3 loses -0.0.
    with_mutant(Mutant::D1FloatEqNormalizeNegZero, || {
        let v3b_mut = hex_encode(&encode_chimp128(&V3B_VALUES).unwrap());
        assert_ne!(
            v3b_mut, V3B_EXPECTED_VAL_HEX,
            "D1 must turn V3b hex check RED"
        );

        let dir = TempDir::new("mut_d1");
        let p = dir.file("v3c.chimpts");
        let mut w = StoreWriter::create(&p, TsKind::I64, 4).unwrap();
        let hdrs = w
            .append_bits(&[SampleBits {
                ts: Timestamp::I64(V3C_TS),
                value_bits: V3C_VAL,
            }])
            .unwrap();
        assert_ne!(
            hdrs[0].block_flags, BLOCK_FLAG_HAS_NEG_ZERO,
            "D1 must turn V3c block_flags RED"
        );
        assert_ne!(
            hdrs[0].min_val_bits, 0x8000_0000_0000_0000,
            "D1 must turn V3c min_val_bits RED"
        );

        // V4 Q3 [2000, 2000] written under D1 loses -0.0 bit identity (RED).
        let p4 = dir.file("v4_d1.chimpts");
        let mut w4 = StoreWriter::create(&p4, TsKind::I64, 4).unwrap();
        w4.append_bits(&v4_all_samples()).unwrap();
        let mut r4 = StoreReader::open(Cursor::new(fs::read(&p4).unwrap())).unwrap();
        let (q3, _) = r4
            .query_bits(Timestamp::I64(2000), Timestamp::I64(2000))
            .unwrap();
        assert_ne!(
            q3[0].value_bits, 0x8000_0000_0000_0000,
            "D1 must turn V4 Q3 -0.0 check RED"
        );
    });
}

#[test]
fn mutant_d2_zone_map_off_by_one_turns_red() {
    let v4 = hex_decode(V4_FULL_FILE_HEX);
    let mut sr = StoreReader::open(Cursor::new(v4)).unwrap();

    // Clean baseline returns exact boundary points for Q2 and Q3.
    assert_eq!(
        sr.query_bits(Timestamp::I64(1030), Timestamp::I64(1030))
            .unwrap()
            .0
            .len(),
        1
    );
    assert_eq!(
        sr.query_bits(Timestamp::I64(2000), Timestamp::I64(2000))
            .unwrap()
            .0
            .len(),
        1
    );

    // Under D2: Q2 [1030,1030] and Q3 [2000,2000] return 0 rows (RED).
    with_mutant(Mutant::D2ZoneMapOffByOne, || {
        let (q2, _) = sr
            .query_bits(Timestamp::I64(1030), Timestamp::I64(1030))
            .unwrap();
        let (q3, _) = sr
            .query_bits(Timestamp::I64(2000), Timestamp::I64(2000))
            .unwrap();
        assert_eq!(q2.len(), 0, "D2 must turn Q2 RED");
        assert_eq!(q3.len(), 0, "D2 must turn Q3 RED");
    });
}

#[test]
fn mutant_d3_fake_pruning_turns_red() {
    let v4 = hex_decode(V4_FULL_FILE_HEX);
    let mut sr = StoreReader::open(CountingReader::new(Cursor::new(v4))).unwrap();

    with_mutant(Mutant::D3FakePruning, || {
        // Q4 reads > 0 bytes instead of 0 (RED)
        sr.reader_mut().reset_counts();
        let (_, s4) = sr
            .query_bits(Timestamp::I64(1031), Timestamp::I64(1999))
            .unwrap();
        assert_ne!(s4.payload_bytes_read, 0, "D3 must turn Q4 payload read RED");
        assert_ne!(
            sr.reader().bytes_read(),
            0,
            "D3 must turn Q4 CountingReader RED"
        );

        // Q1 scans all blocks instead of only [216, 253) (RED)
        sr.reader_mut().reset_counts();
        let (_, s1) = sr
            .query_bits(Timestamp::I64(2000), Timestamp::I64(2040))
            .unwrap();
        assert_ne!(s1.blocks_pruned, 2, "D3 must turn Q1 blocks_pruned RED");
        assert_ne!(
            sr.reader().ranges(),
            &[(216, 253)],
            "D3 must turn Q1 byte ranges RED"
        );

        // C5 pruned query Q[3000, 3120] fails instead of succeeding (RED)
        let mut c5 = hex_decode(V4_FULL_FILE_HEX);
        c5[227] ^= 0x01;
        let mut c5_sr = StoreReader::open(Cursor::new(c5)).unwrap();
        assert!(
            c5_sr
                .query_bits(Timestamp::I64(3000), Timestamp::I64(3120))
                .is_err(),
            "D3 must turn C5 pruned query RED"
        );
    });
}

#[test]
fn mutant_d4_ignore_trailing_bytes_turns_red() {
    let v4 = hex_decode(V4_FULL_FILE_HEX);
    let mut c3 = v4.clone();
    c3.extend_from_slice(&hex_decode(C3_APPEND_HEX));

    with_mutant(Mutant::D4IgnoreTrailingBytes, || {
        // C1, C2, C3 silently succeed instead of failing with TornTail (RED)!
        assert!(
            StoreReader::open(Cursor::new(v4[..352].to_vec())).is_ok(),
            "D4 must turn C1 RED"
        );
        assert!(
            StoreReader::open(Cursor::new(v4[..340].to_vec())).is_ok(),
            "D4 must turn C2 RED"
        );
        assert!(
            StoreReader::open(Cursor::new(c3)).is_ok(),
            "D4 must turn C3 RED"
        );

        // All 320 non-boundary truncations of V4 are silently accepted under D4 (RED)!
        let mut accepted_non_boundary = 0usize;
        for len in 32..v4.len() {
            if matches!(len, 32 | 144 | 253) {
                continue;
            }
            if StoreReader::open(Cursor::new(v4[..len].to_vec())).is_ok() {
                accepted_non_boundary += 1;
            }
        }
        assert_eq!(
            accepted_non_boundary, 320,
            "D4 accepts all 320 non-boundary truncations"
        );
    });
}

#[test]
fn mutant_d5_ring_window_off_by_one_turns_red() {
    let vals128 = v3d_dist128_values();
    let vals129 = v3d_dist129_values();

    // D5a (< 128) breaks distance-128 exact hit (encodes 681 B / 5443 bits instead of 677 B / 5410 bits)
    with_mutant(Mutant::D5aRingWindowLt128, || {
        let enc = encode_chimp128(&vals128).unwrap();
        assert_ne!(
            enc.len(),
            V3D_DIST128_BYTE_LEN,
            "D5a must turn V3d_128 len RED"
        );
        assert_ne!(
            crc32c(&enc),
            V3D_DIST128_VAL_CRC32C,
            "D5a must turn V3d_128 CRC RED"
        );
    });

    // D5b (<= 129) breaks distance-129 eviction (encodes 687 B / 5494 bits instead of 686 B / 5485 bits)
    with_mutant(Mutant::D5bRingWindowLe129, || {
        let enc = encode_chimp128(&vals129).unwrap();
        assert_ne!(
            enc.len(),
            V3D_DIST129_BYTE_LEN,
            "D5b must turn V3d_129 len RED"
        );
        assert_ne!(
            crc32c(&enc),
            V3D_DIST129_VAL_CRC32C,
            "D5b must turn V3d_129 CRC RED"
        );
    });
}

#[test]
fn mutant_d6_wrapping_ts_delta_turns_red() {
    // Baseline rejects C9 and C14.
    assert!(matches!(
        encode_dod(
            TsKind::I64,
            &[Timestamp::I64(i64::MIN), Timestamp::I64(i64::MAX)]
        ),
        Err(Error::DeltaOutOfRange { .. })
    ));
    assert!(matches!(
        decode_dod(TsKind::I64, &hex_decode(C14_RAW_HEX), 2),
        Err(Error::TimestampOverflow)
    ));

    // Under D6: C9 encodes and C14 decodes silently (RED).
    with_mutant(Mutant::D6WrappingTsDelta, || {
        assert!(
            encode_dod(
                TsKind::I64,
                &[Timestamp::I64(i64::MIN), Timestamp::I64(i64::MAX)]
            )
            .is_ok(),
            "D6 must turn C9 RED"
        );
        assert!(
            decode_dod(TsKind::I64, &hex_decode(C14_RAW_HEX), 2).is_ok(),
            "D6 must turn C14 RED"
        );
    });
}

#[test]
fn mutant_d7_wrong_signedness_zone_map_turns_red_on_v6_and_v7() {
    // Build V6 (I64 negative & zero-straddling) and V7 (U64 straddling 2^63).
    let dir = TempDir::new("mut_d7");

    let p6 = dir.file("v6.chimpts");
    let mut w6 = StoreWriter::create(&p6, TsKind::I64, 3).unwrap();
    w6.append_bits(&v6_i64_negative_and_straddling_samples())
        .unwrap();
    let mut r6 = StoreReader::open(Cursor::new(fs::read(&p6).unwrap())).unwrap();

    let p7 = dir.file("v7.chimpts");
    let mut w7 = StoreWriter::create(&p7, TsKind::U64, 3).unwrap();
    w7.append_bits(&v7_u64_straddling_2_63_samples()).unwrap();
    let mut r7 = StoreReader::open(Cursor::new(fs::read(&p7).unwrap())).unwrap();

    // Baseline passes V6 Q[-250, 5] (5 rows) and V7 Q[HALF-200, HALF+10] (5 rows).
    assert_eq!(
        r6.query_bits(Timestamp::I64(-250), Timestamp::I64(5))
            .unwrap()
            .0
            .len(),
        5
    );
    assert_eq!(
        r7.query_bits(
            Timestamp::U64(U64_HALF - 200),
            Timestamp::U64(U64_HALF + 10)
        )
        .unwrap()
        .0
        .len(),
        5
    );

    // Under D7: V4 still passes, but V6 Q[-250, 5] and V7 Q[HALF-200, HALF+10] both fail (RED)!
    with_mutant(Mutant::D7WrongSignednessZoneMap, || {
        let mut r4 = StoreReader::open(Cursor::new(hex_decode(V4_FULL_FILE_HEX))).unwrap();
        assert_eq!(
            r4.query_bits(Timestamp::I64(2000), Timestamp::I64(2040))
                .unwrap()
                .0
                .len(),
            4
        );

        let (q6, _) = r6
            .query_bits(Timestamp::I64(-250), Timestamp::I64(5))
            .unwrap();
        assert_ne!(q6.len(), 5, "D7 must turn V6 Q[-250, 5] RED");

        let (q7, _) = r7
            .query_bits(
                Timestamp::U64(U64_HALF - 200),
                Timestamp::U64(U64_HALF + 10),
            )
            .unwrap();
        assert_ne!(q7.len(), 5, "D7 must turn V7 Q[HALF-200, HALF+10] RED");
    });
}

#[test]
fn mutant_d8_stream_index_skip_verify_turns_red() {
    let samples = v4_all_samples();
    let mut enc = StreamEncoder::new(Vec::new(), TsKind::I64, StreamCodecId::Chimp128, 4).unwrap();
    enc.push_batch(&samples).unwrap();
    let (raw, _) = enc.finish().unwrap();

    let idx_off = StreamReader::open(Cursor::new(raw.clone()))
        .unwrap()
        .footer()
        .index_offset as usize;

    // 1. Corrupt SFI1 index byte (breaks SFI1 CRC): baseline rejects, D8 silently accepts!
    let mut bad_crc = raw.clone();
    bad_crc[idx_off + STREAM_INDEX_HEADER_BYTES + 64] ^= 0x01;
    assert!(StreamReader::open(Cursor::new(bad_crc.clone())).is_err());
    assert!(StreamDecoder::new(Cursor::new(bad_crc.clone()))
        .unwrap()
        .verify_all()
        .is_err());

    // 2. Forged re-signed SFI1 entry disagreeing with SFB1 block sum_bits: baseline rejects, D8 accepts!
    let mut forged = bad_crc.clone();
    let fstart = forged.len() - STREAM_FOOTER_BYTES;
    let ilen = u32::from_le_bytes(forged[fstart + 16..fstart + 20].try_into().unwrap()) as usize;
    let icrc = crc32c(&forged[idx_off..idx_off + ilen - 4]);
    forged[idx_off + ilen - 4..idx_off + ilen].copy_from_slice(&icrc.to_le_bytes());
    forged[fstart + 20..fstart + 24].copy_from_slice(&icrc.to_le_bytes());
    let fcrc = crc32c(&forged[fstart..fstart + 28]);
    forged[fstart + 28..fstart + 32].copy_from_slice(&fcrc.to_le_bytes());

    assert!(StreamReader::open(Cursor::new(forged.clone()))
        .unwrap()
        .verify_all()
        .is_err());

    with_mutant(Mutant::D8StreamIndexSkipVerify, || {
        assert!(
            StreamReader::open(Cursor::new(bad_crc.clone())).is_ok(),
            "D8 must skip SFI1 CRC check on open (RED)"
        );
        assert!(
            StreamDecoder::new(Cursor::new(bad_crc))
                .unwrap()
                .verify_all()
                .is_ok(),
            "D8 must skip SFI1 CRC check in StreamDecoder (RED)"
        );
        assert!(
            StreamReader::open(Cursor::new(forged))
                .unwrap()
                .verify_all()
                .is_ok(),
            "D8 must skip SFI1-vs-SFB1 entry cross-check (RED)"
        );
    });
}

#[test]
fn mutant_d9_gorilla_normalize_neg_zero_turns_red() {
    let baseline_enc = encode_gorilla(&V3B_VALUES).unwrap();
    let baseline_dec = decode_gorilla(&baseline_enc, V3B_VALUES.len() as u32).unwrap();
    assert_eq!(baseline_dec[1], 0x8000_0000_0000_0000);

    with_mutant(Mutant::D9GorillaNormalizeNegZero, || {
        let mut_enc = encode_gorilla(&V3B_VALUES).unwrap();
        assert_ne!(mut_enc, baseline_enc, "D9 must diverge Gorilla encoding");
        let mut_dec = decode_gorilla(&mut_enc, V3B_VALUES.len() as u32).unwrap();
        assert_ne!(
            mut_dec[1], 0x8000_0000_0000_0000,
            "D9 must lose -0.0 bit identity (RED)"
        );
    });
}

#[test]
fn mutant_d10_patas_ring_window_off_by_one_turns_red() {
    let vals128 = v3d_dist128_values();
    let baseline_enc = encode_patas(&vals128).unwrap();
    let baseline_crc = crc32c(&baseline_enc);

    with_mutant(Mutant::D10PatasRingWindowOffByOne, || {
        let mut_enc = encode_patas(&vals128).unwrap();
        assert_ne!(
            mut_enc.len(),
            baseline_enc.len(),
            "D10 must miss distance-128 exact hit and grow payload length (RED)"
        );
        assert_ne!(
            crc32c(&mut_enc),
            baseline_crc,
            "D10 must change Patas distance-128 CRC (RED)"
        );
    });
}
