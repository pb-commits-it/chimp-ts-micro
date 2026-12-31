mod support;

use std::fs;
use std::io::{self, Cursor, Read, Seek, SeekFrom};

use chimp_ts_micro::{
    crc32c, decode_chimp128, decode_dod, encode_chimp128, encode_dod, parse_block_header,
    parse_file_header, Error, SampleBits, StoreReader, StoreWriter, Timestamp, TsKind,
    BLOCK_FLAG_ALL_NAN, MAX_BLOCK_PAYLOAD_BYTES, MAX_BLOCK_SAMPLES, MAX_FILE_BYTES,
    MAX_QUERY_RESULT_SAMPLES,
};

use support::vectors::*;
use support::{hex_decode, recompute_block_header_and_footer_crcs, RawBitBuilder, TempDir};

fn v4_file_header() -> chimp_ts_micro::FileHeader {
    let raw: [u8; 32] = hex_decode(V4_FILE_HEADER_HEX).try_into().unwrap();
    parse_file_header(&raw).expect("valid V4 file header")
}

fn resign_file_header(buf: &mut [u8; 32]) {
    let crc = crc32c(&buf[0..28]);
    buf[28..32].copy_from_slice(&crc.to_le_bytes());
}

#[test]
fn c4_header_bitflip_and_c6_footer_magic_corrupt() {
    // C4: flip bit 0 at file offset 168 (B1 max_ts_bits LSB)
    let mut c4 = hex_decode(V4_FULL_FILE_HEX);
    c4[168] ^= 0x01;
    let err_c4 = StoreReader::open(Cursor::new(c4)).err().expect("C4 fails");
    assert!(matches!(
        err_c4,
        Error::HeaderChecksumMismatch {
            block_seq: 1,
            expected: 0x017b_26ef,
            actual: 0xdcbb_33c4,
            valid_blocks: 1,
            committed_offset: 144,
        }
    ));
    assert_eq!(err_c4.open_context(), Some((1, 144)));
    assert_eq!(err_c4.exit_code(), 1);

    // C6: overwrite B2 footer magic at offset 347 with "BAD1"
    let mut c6 = hex_decode(V4_FULL_FILE_HEX);
    c6[347..351].copy_from_slice(b"BAD1");
    let err_c6 = StoreReader::open(Cursor::new(c6)).err().expect("C6 fails");
    assert!(matches!(
        err_c6,
        Error::InvalidFooterMagic {
            block_seq: 2,
            found: [b'B', b'A', b'D', b'1'],
            valid_blocks: 2,
            committed_offset: 253,
        }
    ));
    assert_eq!(err_c6.open_context(), Some((2, 253)));
    assert_eq!(err_c6.exit_code(), 1);
}

#[test]
fn c7_c8_c9_c10_timestamp_encode_and_cross_block_validation() {
    // C7: duplicate timestamp
    let err_c7 =
        encode_dod(TsKind::I64, &[Timestamp::I64(1000), Timestamp::I64(1000)]).unwrap_err();
    assert!(matches!(err_c7, Error::NonMonotonicTimestamp { .. }));
    assert_eq!(err_c7.exit_code(), 2);

    // C8: backwards timestamp
    let err_c8 = encode_dod(TsKind::I64, &[Timestamp::I64(1000), Timestamp::I64(999)]).unwrap_err();
    assert!(matches!(err_c8, Error::NonMonotonicTimestamp { .. }));
    assert_eq!(err_c8.exit_code(), 2);

    // C9: delta > i64::MAX
    let err_c9 = encode_dod(
        TsKind::I64,
        &[Timestamp::I64(i64::MIN), Timestamp::I64(i64::MAX)],
    )
    .unwrap_err();
    assert!(matches!(err_c9, Error::DeltaOutOfRange { .. }));
    assert_eq!(err_c9.exit_code(), 2);

    // Also U64 delta > i64::MAX
    let err_c9_u64 = encode_dod(
        TsKind::U64,
        &[Timestamp::U64(0), Timestamp::U64((i64::MAX as u64) + 1)],
    )
    .unwrap_err();
    assert!(matches!(err_c9_u64, Error::DeltaOutOfRange { .. }));

    // C10: cross-block monotonicity on append
    let dir = TempDir::new("c10");
    let p = dir.file("c10.chimpts");
    let mut w = StoreWriter::create(&p, TsKind::I64, 4).expect("create");
    w.append_bits(&v4_block0_samples()).expect("append B0");
    let bad_next = vec![
        SampleBits {
            ts: Timestamp::I64(1030),
            value_bits: 0,
        },
        SampleBits {
            ts: Timestamp::I64(1040),
            value_bits: 0,
        },
    ];
    let err_c10 = w.append_bits(&bad_next).unwrap_err();
    assert!(matches!(err_c10, Error::NonMonotonicTimestamp { .. }));
    assert_eq!(err_c10.exit_code(), 2);
}

#[test]
fn c11_c12_c13_c14() {
    // C11a: dod=0 encoded inside T1 instead of T0
    let err_c11a = decode_dod(TsKind::I64, &hex_decode(C11A_RAW_HEX), 3).unwrap_err();
    assert!(matches!(err_c11a, Error::NonCanonicalEncoding { .. }));
    assert_eq!(err_c11a.exit_code(), 1);

    // C11b: non-zero trailing padding bit
    let err_c11b = decode_dod(TsKind::I64, &hex_decode(C11B_RAW_HEX), 3).unwrap_err();
    assert!(matches!(err_c11b, Error::NonZeroPaddingBits));
    assert_eq!(err_c11b.exit_code(), 1);

    // C12: Chimp128 ring idx 5 when i=1 (< 128)
    let err_c12 = decode_chimp128(&hex_decode(C12_RAW_HEX), 2).unwrap_err();
    assert!(matches!(
        err_c12,
        Error::InvalidRingIndex {
            sample_index: 1,
            ring_index: 5
        }
    ));
    assert_eq!(err_c12.exit_code(), 1);

    // C13: valid-CRC header claiming count=1, ts_byte_len=2_000_000
    let c13_bytes: [u8; 72] = hex_decode(C13_RAW_HEADER_HEX).try_into().unwrap();
    let err_c13 = parse_block_header(&c13_bytes, &v4_file_header()).unwrap_err();
    assert!(matches!(
        err_c13,
        Error::PayloadLengthOutOfBounds {
            block_seq: 0,
            count: 1,
            ts_byte_len: 2_000_000,
            val_byte_len: 8,
            ..
        }
    ));
    assert_eq!(err_c13.exit_code(), 1);

    // C14: t0 = i64::MAX - 5, d1 = 10 -> TimestampOverflow
    let err_c14 = decode_dod(TsKind::I64, &hex_decode(C14_RAW_HEX), 2).unwrap_err();
    assert!(matches!(err_c14, Error::TimestampOverflow));
    assert_eq!(err_c14.exit_code(), 1);
}

#[test]
fn chimp128_decoder_rejects_both_hostile_noncanonical_encodings() {
    // Hostile stream 1: Case 00 pointing to an older in-window slot instead of most recent slot.
    // Values: v[0] = 0x4024_0000_0000_0000 (key 0), v[1] = 0x4024_0000_0000_0000 (Case 00 idx 0),
    // v[2] = 0x4024_0000_0000_0000: canonical indices[0] == 1 (slot 1), but hostile stream uses idx 0!
    let mut b = RawBitBuilder::new();
    b.push_bits(0x4024_0000_0000_0000, 64); // i=0
    b.push_bits(0b00, 2);
    b.push_bits(0, 7); // i=1: valid Case 00 -> idx 0
    b.push_bits(0b00, 2);
    b.push_bits(0, 7); // i=2: NON-CANONICAL Case 00 -> older idx 0 (must be idx 1!)
    let err_stale_slot_00 = decode_chimp128(&b.finish(), 3).unwrap_err();
    assert!(matches!(
        err_stale_slot_00,
        Error::NonCanonicalEncoding { .. }
    ));

    // Hostile stream 2: Case 01 pointing to an older in-window slot instead of most recent slot.
    // v[0] = 0x4024_0000_0000_0000 (key 0), v[1] = 0x4024_0000_0000_0000 (slot 1, key 0),
    // v[2] = 0x4024_4000_0000_0000 (key 0): xor vs ring[0] == 0x0000_4000_0000_0000 (qlz=16 code=3, center_len=2, center=0b01),
    // hostile stream references idx=0 instead of idx=1!
    let mut b = RawBitBuilder::new();
    b.push_bits(0x4024_0000_0000_0000, 64); // i=0
    b.push_bits(0b00, 2);
    b.push_bits(0, 7); // i=1 -> slot 1 now holds key 0
    b.push_bits(0b01, 2);
    b.push_bits(0, 7); // NON-CANONICAL older slot 0 (must be 1!)
    b.push_bits(3, 3); // qlz=16
    b.push_bits(2, 6); // center_len=2
    b.push_bits(0b01, 2); // center_bits=01 -> tz=46
    let err_stale_slot_01 = decode_chimp128(&b.finish(), 3).unwrap_err();
    assert!(matches!(
        err_stale_slot_01,
        Error::NonCanonicalEncoding { .. }
    ));

    // Hostile stream 3: Case 10 emitted when an in-window 14-bit key match exists.
    // v[0] = 0x4024_0000_0000_0000 (key 0x0000),
    // v[1] = 0x4024_0000_0000_0001 (key 0x0001, Case 11 code=7 qlz=24, xor=1, tz=0),
    // v[2] = 0x4024_0000_0000_0000 (key 0x0000 matches ring[0]!):
    // XOR vs ring[1] is 0x0000_0000_0000_0001 (tz=0 <= 13, qlz=24 == stored_qlz).
    // Hostile stream uses Case 10 (reusing stored_qlz=24) instead of Case 00 idx 0!
    let mut b = RawBitBuilder::new();
    b.push_bits(0x4024_0000_0000_0000, 64); // i=0 (key 0)
    b.push_bits(0b11, 2);
    b.push_bits(7, 3); // qlz=24
    b.push_bits(1, 40); // i=1: xor=1 -> v[1]=0x4024_0000_0000_0001, stored_qlz=Some(24)
    b.push_bits(0b10, 2);
    b.push_bits(1, 40); // i=2: NON-CANONICAL Case 10 producing v[2]=0x4024_0000_0000_0000 (matches ring[0]!)
    let err_missed_match_10 = decode_chimp128(&b.finish(), 3).unwrap_err();
    assert!(matches!(
        err_missed_match_10,
        Error::NonCanonicalEncoding { .. }
    ));

    // Hostile stream 4: Case 11 emitted when an in-window key match exists (different qlz from stored_qlz).
    // v[0] = 0x4024_0000_0000_0000 (key 0),
    // v[1] = 0x4024_0000_0000_0001 (key 1, stored_qlz=24),
    // v[2] = 0x8024_0000_0000_0000 (key 0 matches ring[0]!; xor vs ring[1] = 0xc000_0000_0000_0001, qlz=0, tz=0).
    let mut b = RawBitBuilder::new();
    b.push_bits(0x4024_0000_0000_0000, 64); // i=0
    b.push_bits(0b11, 2);
    b.push_bits(7, 3);
    b.push_bits(1, 40); // i=1 -> stored_qlz=24
    b.push_bits(0b11, 2);
    b.push_bits(0, 3); // qlz=0 != 24
    b.push_bits(0xc000_0000_0000_0001, 64); // i=2 -> v[2] has key 0 matching ring[0]!
    let err_missed_match_11 = decode_chimp128(&b.finish(), 3).unwrap_err();
    assert!(matches!(
        err_missed_match_11,
        Error::NonCanonicalEncoding { .. }
    ));
}

#[test]
fn file_header_negative_fixtures() {
    let valid_fh: [u8; 32] = hex_decode(V4_FILE_HEADER_HEX).try_into().unwrap();

    // 1. Invalid magic
    let mut b = valid_fh;
    b[0] = b'X';
    assert!(matches!(
        parse_file_header(&b).unwrap_err(),
        Error::InvalidFileHeader { field: "magic", .. }
    ));

    // 2. CRC mismatch
    let mut b = valid_fh;
    b[31] ^= 0x01;
    assert!(matches!(
        parse_file_header(&b).unwrap_err(),
        Error::FileHeaderChecksumMismatch { .. }
    ));

    // 3. Invalid format_version
    let mut b = valid_fh;
    b[8..10].copy_from_slice(&2u16.to_le_bytes());
    resign_file_header(&mut b);
    assert!(matches!(
        parse_file_header(&b).unwrap_err(),
        Error::InvalidFileHeader {
            field: "format_version",
            ..
        }
    ));

    // 4. Invalid ts_kind
    let mut b = valid_fh;
    b[10] = 2;
    resign_file_header(&mut b);
    assert!(matches!(
        parse_file_header(&b).unwrap_err(),
        Error::InvalidFileHeader {
            field: "ts_kind",
            ..
        }
    ));

    // 5. Non-zero flags
    let mut b = valid_fh;
    b[11] = 1;
    resign_file_header(&mut b);
    assert!(matches!(
        parse_file_header(&b).unwrap_err(),
        Error::InvalidFileHeader { field: "flags", .. }
    ));

    // 6. Non-zero reserved
    let mut b = valid_fh;
    b[20] = 1;
    resign_file_header(&mut b);
    assert!(matches!(
        parse_file_header(&b).unwrap_err(),
        Error::InvalidFileHeader {
            field: "reserved",
            ..
        }
    ));

    // 7a. block_capacity == 0
    let mut b = valid_fh;
    b[12..16].copy_from_slice(&0u32.to_le_bytes());
    resign_file_header(&mut b);
    assert!(matches!(
        parse_file_header(&b).unwrap_err(),
        Error::InvalidFileHeader {
            field: "block_capacity",
            ..
        }
    ));

    // 7b. block_capacity > MAX_BLOCK_SAMPLES
    let mut b = valid_fh;
    b[12..16].copy_from_slice(&(MAX_BLOCK_SAMPLES + 1).to_le_bytes());
    resign_file_header(&mut b);
    let err = parse_file_header(&b).unwrap_err();
    assert!(matches!(
        err,
        Error::ResourceLimitExceeded {
            limit: "MAX_BLOCK_SAMPLES",
            ..
        }
    ));
    assert_eq!(err.exit_code(), 2);

    // 8a. max_block_payload_bytes < 16
    let mut b = valid_fh;
    b[16..20].copy_from_slice(&15u32.to_le_bytes());
    resign_file_header(&mut b);
    assert!(matches!(
        parse_file_header(&b).unwrap_err(),
        Error::InvalidFileHeader {
            field: "max_block_payload_bytes",
            ..
        }
    ));

    // 8b. max_block_payload_bytes > MAX_BLOCK_PAYLOAD_BYTES
    let mut b = valid_fh;
    b[16..20].copy_from_slice(&(MAX_BLOCK_PAYLOAD_BYTES + 1).to_le_bytes());
    resign_file_header(&mut b);
    let err = parse_file_header(&b).unwrap_err();
    assert!(matches!(
        err,
        Error::ResourceLimitExceeded {
            limit: "MAX_BLOCK_PAYLOAD_BYTES",
            ..
        }
    ));
    assert_eq!(err.exit_code(), 2);
}

#[test]
fn block_header_seq_monotonicity_flags_reserved_and_zonemap_mismatch() {
    let v4 = hex_decode(V4_FULL_FILE_HEX);

    // 1. block_seq gap (block 1 claims seq=2 with valid CRCs)
    let mut gap = v4.clone();
    gap[144 + 4..144 + 8].copy_from_slice(&2u32.to_le_bytes());
    recompute_block_header_and_footer_crcs(&mut gap[144..253]);
    let err = StoreReader::open(Cursor::new(gap)).err().expect("seq gap");
    assert!(matches!(
        err,
        Error::BlockSeqMismatch {
            expected: 1,
            actual: 2,
            valid_blocks: 1,
            committed_offset: 144,
        }
    ));

    // 2. block_seq duplicate (block 1 claims seq=0 with valid CRCs)
    let mut dup = v4.clone();
    dup[144 + 4..144 + 8].copy_from_slice(&0u32.to_le_bytes());
    recompute_block_header_and_footer_crcs(&mut dup[144..253]);
    let err = StoreReader::open(Cursor::new(dup)).err().expect("seq dup");
    assert!(matches!(
        err,
        Error::BlockSeqMismatch {
            expected: 1,
            actual: 0,
            valid_blocks: 1,
            committed_offset: 144,
        }
    ));

    // 3. On-disk min_ts <= prev.max_ts (B1 claims min_ts=1030 == B0 max_ts=1030, valid CRCs)
    let mut eq_ts = v4.clone();
    eq_ts[144 + 16..144 + 24].copy_from_slice(&1030i64.to_le_bytes());
    recompute_block_header_and_footer_crcs(&mut eq_ts[144..253]);
    let err = StoreReader::open(Cursor::new(eq_ts))
        .err()
        .expect("on-disk equal min_ts");
    assert!(matches!(
        err,
        Error::NonMonotonicBlockTimestamp {
            block_seq: 1,
            valid_blocks: 1,
            committed_offset: 144,
            ..
        }
    ));
    assert_eq!(err.exit_code(), 1);

    // On-disk min_ts < prev.max_ts (B1 claims min_ts=500, valid CRCs)
    let mut lt_ts = v4.clone();
    lt_ts[144 + 16..144 + 24].copy_from_slice(&500i64.to_le_bytes());
    recompute_block_header_and_footer_crcs(&mut lt_ts[144..253]);
    assert!(matches!(
        StoreReader::open(Cursor::new(lt_ts)).err().unwrap(),
        Error::NonMonotonicBlockTimestamp { block_seq: 1, .. }
    ));

    // 4. Block-flag reserved bits 5..15 non-zero (bit 5 = 0x0020)
    let mut bad_flag = v4.clone();
    bad_flag[32 + 12..32 + 14].copy_from_slice(&0x0020u16.to_le_bytes());
    recompute_block_header_and_footer_crcs(&mut bad_flag[32..144]);
    assert!(matches!(
        StoreReader::open(Cursor::new(bad_flag)).err().unwrap(),
        Error::InvalidBlockHeader {
            field: "block_flags",
            valid_blocks: 0,
            committed_offset: 32,
            ..
        }
    ));

    // 5. Block-header reserved u16 non-zero
    let mut bad_res = v4.clone();
    bad_res[32 + 14..32 + 16].copy_from_slice(&1u16.to_le_bytes());
    recompute_block_header_and_footer_crcs(&mut bad_res[32..144]);
    assert!(matches!(
        StoreReader::open(Cursor::new(bad_res)).err().unwrap(),
        Error::InvalidBlockHeader {
            field: "reserved",
            valid_blocks: 0,
            committed_offset: 32,
            ..
        }
    ));

    // 6. ALL_NAN set without HAS_NAN (valid CRC)
    let mut bad_all_nan = v4.clone();
    bad_all_nan[32 + 12..32 + 14].copy_from_slice(&BLOCK_FLAG_ALL_NAN.to_le_bytes());
    recompute_block_header_and_footer_crcs(&mut bad_all_nan[32..144]);
    assert!(matches!(
        StoreReader::open(Cursor::new(bad_all_nan)).err().unwrap(),
        Error::InvalidBlockHeader {
            field: "block_flags",
            ..
        }
    ));

    // 7. Valid-CRC zone-map mismatch across every zone-map header field (all 3 CRCs recomputed valid).
    // (a) sum_bits mismatch
    let mut zm_sum = v4.clone();
    zm_sum[144 + 48..144 + 56].copy_from_slice(&0x3ff0_0000_0000_0000u64.to_le_bytes());
    recompute_block_header_and_footer_crcs(&mut zm_sum[144..253]);
    let mut sr = StoreReader::open(Cursor::new(zm_sum)).expect("open succeeds with valid CRCs");
    let v_err = sr.verify_all().unwrap_err();
    assert!(matches!(
        v_err,
        Error::ZoneMapMismatch {
            block_seq: 1,
            field: "sum_bits",
            ..
        }
    ));
    assert_eq!(v_err.exit_code(), 1);
    let q_err = sr
        .query_bits(Timestamp::I64(2000), Timestamp::I64(2040))
        .unwrap_err();
    assert!(matches!(
        q_err,
        Error::ZoneMapMismatch {
            block_seq: 1,
            field: "sum_bits",
            ..
        }
    ));

    // (b) min_val_bits mismatch
    let mut zm_minv = v4.clone();
    zm_minv[144 + 32..144 + 40].copy_from_slice(&0x3ff0_0000_0000_0000u64.to_le_bytes());
    recompute_block_header_and_footer_crcs(&mut zm_minv[144..253]);
    let mut sr = StoreReader::open(Cursor::new(zm_minv)).unwrap();
    assert!(matches!(
        sr.verify_all().unwrap_err(),
        Error::ZoneMapMismatch {
            block_seq: 1,
            field: "min_val_bits",
            ..
        }
    ));

    // (c) max_val_bits mismatch
    let mut zm_maxv = v4.clone();
    zm_maxv[144 + 40..144 + 48].copy_from_slice(&0x3ff0_0000_0000_0000u64.to_le_bytes());
    recompute_block_header_and_footer_crcs(&mut zm_maxv[144..253]);
    let mut sr = StoreReader::open(Cursor::new(zm_maxv)).unwrap();
    assert!(matches!(
        sr.verify_all().unwrap_err(),
        Error::ZoneMapMismatch {
            block_seq: 1,
            field: "max_val_bits",
            ..
        }
    ));

    // (d) block_flags mismatch (clear HAS_NEG_ZERO on B1 while keeping valid CRCs)
    let mut zm_flags = v4.clone();
    zm_flags[144 + 12..144 + 14].copy_from_slice(&0u16.to_le_bytes());
    recompute_block_header_and_footer_crcs(&mut zm_flags[144..253]);
    let mut sr = StoreReader::open(Cursor::new(zm_flags)).unwrap();
    assert!(matches!(
        sr.verify_all().unwrap_err(),
        Error::ZoneMapMismatch {
            block_seq: 1,
            field: "block_flags",
            ..
        }
    ));

    // (e) min_ts mismatch (change B1 min_ts from 2000 to 1999, still > B0 max_ts=1030 and < B1 max_ts=2040)
    let mut zm_mints = v4.clone();
    zm_mints[144 + 16..144 + 24].copy_from_slice(&1999i64.to_le_bytes());
    recompute_block_header_and_footer_crcs(&mut zm_mints[144..253]);
    let mut sr = StoreReader::open(Cursor::new(zm_mints)).unwrap();
    assert!(matches!(
        sr.verify_all().unwrap_err(),
        Error::ZoneMapMismatch {
            block_seq: 1,
            field: "min_ts",
            ..
        }
    ));

    // (f) max_ts mismatch (change B1 max_ts from 2040 to 2041, still < B2 min_ts=3000)
    let mut zm_maxts = v4;
    zm_maxts[144 + 24..144 + 32].copy_from_slice(&2041i64.to_le_bytes());
    recompute_block_header_and_footer_crcs(&mut zm_maxts[144..253]);
    let mut sr = StoreReader::open(Cursor::new(zm_maxts)).unwrap();
    assert!(matches!(
        sr.verify_all().unwrap_err(),
        Error::ZoneMapMismatch {
            block_seq: 1,
            field: "max_ts",
            ..
        }
    ));
}

#[test]
fn dod_and_chimp128_bitstream_negative_fixtures() {
    // 1. Overlong ULEB128 (8a 00) for d1
    let mut overlong = Vec::new();
    overlong.extend_from_slice(&1000i64.to_be_bytes());
    overlong.extend_from_slice(&[0x8a, 0x00]);
    assert!(matches!(
        decode_dod(TsKind::I64, &overlong, 2).unwrap_err(),
        Error::NonCanonicalEncoding { .. }
    ));

    // 2. d1 == 0 (0x00)
    let mut d1_zero = Vec::new();
    d1_zero.extend_from_slice(&1000i64.to_be_bytes());
    d1_zero.push(0x00);
    assert!(matches!(
        decode_dod(TsKind::I64, &d1_zero, 2).unwrap_err(),
        Error::NonCanonicalEncoding { .. }
    ));

    // 3. 10-byte ULEB128 (9th byte has continuation bit set)
    let mut uleb10 = Vec::new();
    uleb10.extend_from_slice(&1000i64.to_be_bytes());
    uleb10.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x80, 0x01]);
    assert!(matches!(
        decode_dod(TsKind::I64, &uleb10, 2).unwrap_err(),
        Error::NonCanonicalEncoding { .. }
    ));

    // 4. T5 carrying a 32-bit value (dod = 5000 encoded under 11111 + 64b instead of T4)
    let mut t5_32 = RawBitBuilder::new();
    t5_32.push_bits(1000, 64);
    t5_32.push_bytes(&[0x0a]); // d1 = 10
    t5_32.push_bits(0b11111, 5);
    t5_32.push_bits(5000, 64);
    assert!(matches!(
        decode_dod(TsKind::I64, &t5_32.finish(), 3).unwrap_err(),
        Error::NonCanonicalEncoding { .. }
    ));

    // 5. Extra trailing byte after valid DoD stream
    let mut trailing_dod = encode_dod(TsKind::I64, &[Timestamp::I64(1000)]).unwrap();
    trailing_dod.push(0x00);
    assert!(matches!(
        decode_dod(TsKind::I64, &trailing_dod, 1).unwrap_err(),
        Error::NonCanonicalEncoding { .. }
    ));

    // 6. Chimp128 Case 01 with even center_bits ((center_bits & 1) == 0)
    let mut c01_even = RawBitBuilder::new();
    c01_even.push_bits(0x4024_0000_0000_0000, 64);
    c01_even.push_bits(0b01, 2);
    c01_even.push_bits(0, 7); // idx=0
    c01_even.push_bits(3, 3); // qlz=16
    c01_even.push_bits(3, 6); // center_len=3
    c01_even.push_bits(0b010, 3); // EVEN center_bits!
    assert!(matches!(
        decode_chimp128(&c01_even.finish(), 2).unwrap_err(),
        Error::NonCanonicalEncoding { .. }
    ));

    // 7. Chimp128 Case 01 with qlz + center_len > 50 (qlz=24, center_len=27 -> 51 > 50)
    let mut c01_oob = RawBitBuilder::new();
    c01_oob.push_bits(0x4024_0000_0000_0000, 64);
    c01_oob.push_bits(0b01, 2);
    c01_oob.push_bits(0, 7);
    c01_oob.push_bits(7, 3); // qlz=24
    c01_oob.push_bits(27, 6); // 24 + 27 = 51 > 50!
    c01_oob.push_bits(1, 27);
    assert!(matches!(
        decode_chimp128(&c01_oob.finish(), 2).unwrap_err(),
        Error::NonCanonicalEncoding { .. }
    ));

    // 8. Chimp128 Case 10 with no stored_qlz (at i = 1)
    let mut c10_none = RawBitBuilder::new();
    c10_none.push_bits(0x4024_0000_0000_0000, 64);
    c10_none.push_bits(0b10, 2);
    c10_none.push_bits(1, 64);
    assert!(matches!(
        decode_chimp128(&c10_none.finish(), 2).unwrap_err(),
        Error::NonCanonicalEncoding { .. }
    ));

    // 9. Chimp128 Case 11 with stored_qlz == Some(qlz)
    let mut c11_same = RawBitBuilder::new();
    c11_same.push_bits(0x4024_0000_0000_0000, 64); // i=0
    c11_same.push_bits(0b11, 2);
    c11_same.push_bits(7, 3); // qlz=24
    c11_same.push_bits(1, 40); // i=1 -> stored_qlz = Some(24)
    c11_same.push_bits(0b11, 2);
    c11_same.push_bits(7, 3); // SAME qlz=24 -> must use Case 10!
    c11_same.push_bits(3, 40);
    assert!(matches!(
        decode_chimp128(&c11_same.finish(), 3).unwrap_err(),
        Error::NonCanonicalEncoding { .. }
    ));

    // 10. Chimp128 Case 10 with tz >= 14
    let mut c10_tz14 = RawBitBuilder::new();
    c10_tz14.push_bits(0x4024_0000_0000_0000, 64); // i=0
    c10_tz14.push_bits(0b11, 2);
    c10_tz14.push_bits(7, 3); // qlz=24
    c10_tz14.push_bits(1, 40); // i=1 -> stored_qlz = Some(24)
    c10_tz14.push_bits(0b10, 2);
    c10_tz14.push_bits(1u64 << 14, 40); // tz = 14 >= 14!
    assert!(matches!(
        decode_chimp128(&c10_tz14.finish(), 3).unwrap_err(),
        Error::NonCanonicalEncoding { .. }
    ));

    // 11. Chimp128 Case 11 with tz >= 14
    let mut c11_tz14 = RawBitBuilder::new();
    c11_tz14.push_bits(0x4024_0000_0000_0000, 64);
    c11_tz14.push_bits(0b11, 2);
    c11_tz14.push_bits(7, 3); // qlz=24
    c11_tz14.push_bits(1u64 << 14, 40); // tz = 14 >= 14!
    assert!(matches!(
        decode_chimp128(&c11_tz14.finish(), 2).unwrap_err(),
        Error::NonCanonicalEncoding { .. }
    ));

    // 12. Extra trailing byte after valid Chimp128 stream
    let mut trailing_val = encode_chimp128(&[0x4024_0000_0000_0000]).unwrap();
    trailing_val.push(0x00);
    assert!(matches!(
        decode_chimp128(&trailing_val, 1).unwrap_err(),
        Error::NonCanonicalEncoding { .. }
    ));

    // 13. Non-zero padding bits in Chimp128 stream
    let mut pad_val = encode_chimp128(&[0x4024_0000_0000_0000, 0x4024_0000_0000_0000]).unwrap();
    // 64 + 9 = 73 bits => 10 bytes, low 7 bits of byte 9 are padding; set LSB.
    pad_val[9] |= 0x01;
    assert!(matches!(
        decode_chimp128(&pad_val, 2).unwrap_err(),
        Error::NonZeroPaddingBits
    ));

    // 14. Suboptimal DoD tiers T2, T3, T4 + decoded delta <= 0 + U64 overflow on decode
    let mut t2_sub = RawBitBuilder::new();
    t2_sub.push_bits(1000, 64);
    t2_sub.push_bytes(&[0x0a]);
    t2_sub.push_bits(0b110, 3);
    t2_sub.push_bits(10, 9); // fits in T1!
    assert!(matches!(
        decode_dod(TsKind::I64, &t2_sub.finish(), 3).unwrap_err(),
        Error::NonCanonicalEncoding { .. }
    ));

    let mut t3_sub = RawBitBuilder::new();
    t3_sub.push_bits(1000, 64);
    t3_sub.push_bytes(&[0x0a]);
    t3_sub.push_bits(0b1110, 4);
    t3_sub.push_bits(100, 12); // fits in T2!
    assert!(matches!(
        decode_dod(TsKind::I64, &t3_sub.finish(), 3).unwrap_err(),
        Error::NonCanonicalEncoding { .. }
    ));

    let mut t4_sub = RawBitBuilder::new();
    t4_sub.push_bits(1000, 64);
    t4_sub.push_bytes(&[0x0a]);
    t4_sub.push_bits(0b11110, 5);
    t4_sub.push_bits(1000, 32); // fits in T3!
    assert!(matches!(
        decode_dod(TsKind::I64, &t4_sub.finish(), 3).unwrap_err(),
        Error::NonCanonicalEncoding { .. }
    ));

    // Decoded next_d == 0 (prev_d = 10, dod = -10 in T1)
    let mut zero_delta = RawBitBuilder::new();
    zero_delta.push_bits(1000, 64);
    zero_delta.push_bytes(&[0x0a]);
    zero_delta.push_bits(0b10, 2);
    zero_delta.push_bits((-10i64) as u64 & 0x7F, 7);
    assert!(matches!(
        decode_dod(TsKind::I64, &zero_delta.finish(), 3).unwrap_err(),
        Error::NonCanonicalEncoding { .. }
    ));

    // U64 TimestampOverflow on decode (t0 = u64::MAX - 5, d1 = 10)
    let mut u64_ovf = Vec::new();
    u64_ovf.extend_from_slice(&(u64::MAX - 5).to_be_bytes());
    u64_ovf.push(0x0a);
    assert!(matches!(
        decode_dod(TsKind::U64, &u64_ovf, 2).unwrap_err(),
        Error::TimestampOverflow
    ));

    // Case 01 with center_len == 0
    let mut c01_len0 = RawBitBuilder::new();
    c01_len0.push_bits(0x4024_0000_0000_0000, 64);
    c01_len0.push_bits(0b01, 2);
    c01_len0.push_bits(0, 7);
    c01_len0.push_bits(0, 3);
    c01_len0.push_bits(0, 6);
    assert!(matches!(
        decode_chimp128(&c01_len0.finish(), 2).unwrap_err(),
        Error::NonCanonicalEncoding { .. }
    ));
}

#[test]
fn non_final_footer_magic_and_footer_crc_only_corruption() {
    let v4 = hex_decode(V4_FULL_FILE_HEX);

    // Non-final footer magic corruption (B0 footer at offset 136..140) -> caught on open()!
    let mut b0_magic = v4.clone();
    b0_magic[136..140].copy_from_slice(b"BAD0");
    let err = StoreReader::open(Cursor::new(b0_magic))
        .err()
        .expect("non-final B0 footer magic fails open");
    assert!(matches!(
        err,
        Error::InvalidFooterMagic {
            block_seq: 0,
            valid_blocks: 0,
            committed_offset: 32,
            ..
        }
    ));

    // Non-final footer-CRC-only corruption (B1 footer CRC at offset 249..253):
    // open() succeeds (O(blocks)), verify_all() & overlapping query fail BlockChecksumMismatch,
    // pruned query succeeds!
    let mut b1_fcrc = v4.clone();
    b1_fcrc[249] ^= 0x01;
    let mut sr = StoreReader::open(Cursor::new(b1_fcrc)).expect("open succeeds for non-final fcrc");
    let (ok_rows, _) = sr
        .query_bits(Timestamp::I64(3000), Timestamp::I64(3120))
        .expect("pruned query ignores B1");
    assert_eq!(ok_rows.len(), 3);
    assert!(matches!(
        sr.query_bits(Timestamp::I64(2000), Timestamp::I64(2040))
            .unwrap_err(),
        Error::BlockChecksumMismatch { block_seq: 1, .. }
    ));
    assert!(matches!(
        sr.verify_all().unwrap_err(),
        Error::BlockChecksumMismatch { block_seq: 1, .. }
    ));

    // Final block footer-CRC-only corruption (B2 footer CRC at offset 351..355) -> caught on open()!
    let mut b2_fcrc = v4;
    b2_fcrc[351] ^= 0x01;
    let err = StoreReader::open(Cursor::new(b2_fcrc))
        .err()
        .expect("final block footer CRC fails open");
    assert!(matches!(
        err,
        Error::BlockChecksumMismatch {
            block_seq: 2,
            valid_blocks: 2,
            committed_offset: 253,
            ..
        }
    ));
}

struct OversizedSeekReader {
    fake_len: u64,
    pos: u64,
}

impl Read for OversizedSeekReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Ok(0)
    }
}

impl Seek for OversizedSeekReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.pos = match pos {
            SeekFrom::Start(p) => p,
            SeekFrom::End(off) => (self.fake_len as i64 + off) as u64,
            SeekFrom::Current(off) => (self.pos as i64 + off) as u64,
        };
        Ok(self.pos)
    }
}

#[test]
fn resource_limits_file_bytes_and_query_result_samples() {
    // MAX_FILE_BYTES exceeded on open()
    let err = StoreReader::open(OversizedSeekReader {
        fake_len: MAX_FILE_BYTES + 1,
        pos: 0,
    })
    .err()
    .expect("oversized file must fail");
    assert!(matches!(
        err,
        Error::ResourceLimitExceeded {
            limit: "MAX_FILE_BYTES",
            ..
        }
    ));
    assert_eq!(err.exit_code(), 2);

    // MAX_QUERY_RESULT_SAMPLES exceeded (17 blocks * 65_536 = 1_114_112 > 1_048_576, ~1.4 MiB file)
    let dir = TempDir::new("max_query_samples");
    let p = dir.file("big_const.chimpts");
    let mut w = StoreWriter::create(&p, TsKind::I64, MAX_BLOCK_SAMPLES).expect("create");
    let val_bits = 1.0f64.to_bits();
    for blk in 0..17i64 {
        let base = blk * i64::from(MAX_BLOCK_SAMPLES);
        let samples: Vec<SampleBits> = (0..i64::from(MAX_BLOCK_SAMPLES))
            .map(|i| SampleBits {
                ts: Timestamp::I64(base + i),
                value_bits: val_bits,
            })
            .collect();
        w.append_bits(&samples).expect("append block");
    }
    let raw = fs::read(&p).expect("read");
    let mut sr = StoreReader::open(Cursor::new(raw)).expect("open");
    let err = sr
        .query_bits(Timestamp::I64(0), Timestamp::I64(2_000_000))
        .unwrap_err();
    assert!(matches!(
        err,
        Error::ResourceLimitExceeded {
            limit: "MAX_QUERY_RESULT_SAMPLES",
            actual,
            max
        } if actual == (MAX_QUERY_RESULT_SAMPLES as u64) + 1 && max == MAX_QUERY_RESULT_SAMPLES as u64
    ));
    assert_eq!(err.exit_code(), 2);
}

#[test]
fn exhaustive_error_exit_code_table_and_query_f64() {
    let exit1: Vec<Error> = vec![
        Error::TruncatedHeader { file_len: 10 },
        Error::InvalidFileHeader {
            field: "magic",
            detail: "bad",
        },
        Error::FileHeaderChecksumMismatch {
            expected: 1,
            actual: 2,
        },
        Error::TornTail {
            valid_blocks: 0,
            committed_offset: 32,
            file_len: 50,
        },
        Error::InvalidBlockMagic {
            valid_blocks: 0,
            committed_offset: 32,
            found: *b"XXXX",
        },
        Error::HeaderChecksumMismatch {
            block_seq: 0,
            expected: 1,
            actual: 2,
            valid_blocks: 0,
            committed_offset: 32,
        },
        Error::BlockSeqMismatch {
            expected: 1,
            actual: 2,
            valid_blocks: 1,
            committed_offset: 144,
        },
        Error::InvalidBlockHeader {
            field: "reserved",
            detail: "non-zero",
            valid_blocks: 0,
            committed_offset: 32,
        },
        Error::NonMonotonicBlockTimestamp {
            block_seq: 1,
            prev_max_ts: Timestamp::I64(10),
            min_ts: Timestamp::I64(10),
            valid_blocks: 1,
            committed_offset: 144,
        },
        Error::PayloadLengthOutOfBounds {
            block_seq: 0,
            count: 1,
            ts_byte_len: 99,
            val_byte_len: 8,
            valid_blocks: 0,
            committed_offset: 32,
        },
        Error::InvalidFooterMagic {
            block_seq: 0,
            found: *b"BAD1",
            valid_blocks: 0,
            committed_offset: 32,
        },
        Error::PayloadChecksumMismatch {
            block_seq: 0,
            expected: 1,
            actual: 2,
            valid_blocks: 0,
            committed_offset: 32,
        },
        Error::BlockChecksumMismatch {
            block_seq: 0,
            expected: 1,
            actual: 2,
            valid_blocks: 0,
            committed_offset: 32,
        },
        Error::ZoneMapMismatch {
            block_seq: 0,
            field: "sum_bits",
            valid_blocks: 0,
            committed_offset: 32,
        },
        Error::UnexpectedEof,
        Error::NonCanonicalEncoding { detail: "bad" },
        Error::NonZeroPaddingBits,
        Error::InvalidRingIndex {
            sample_index: 1,
            ring_index: 5,
        },
        Error::TimestampOverflow,
        Error::TruncatedStream { bytes_consumed: 12 },
        Error::InvalidStreamHeader {
            field: "magic",
            detail: "bad",
        },
        Error::StreamHeaderChecksumMismatch {
            expected: 1,
            actual: 2,
        },
        Error::InvalidStreamFooter {
            field: "magic",
            detail: "bad",
        },
        Error::StreamFooterChecksumMismatch {
            expected: 1,
            actual: 2,
        },
        Error::InvalidStreamIndex {
            field: "magic",
            detail: "bad",
        },
        Error::StreamIndexChecksumMismatch {
            expected: 1,
            actual: 2,
        },
        Error::UnsupportedCodec { codec_id: 99 },
    ];
    for e in &exit1 {
        assert_eq!(e.exit_code(), 1, "expected exit 1 for {e:?}");
        assert!(!e.to_string().is_empty());
    }

    let exit2: Vec<Error> = vec![
        Error::InvalidArgument {
            detail: "bad".to_string(),
        },
        Error::EmptyInput,
        Error::TimestampKindMismatch {
            expected: TsKind::I64,
            actual: TsKind::U64,
        },
        Error::NonMonotonicTimestamp {
            prev: Timestamp::I64(10),
            current: Timestamp::I64(10),
        },
        Error::DeltaOutOfRange {
            prev: Timestamp::I64(i64::MIN),
            current: Timestamp::I64(i64::MAX),
        },
        Error::InvalidQueryRange {
            start: Timestamp::I64(10),
            end: Timestamp::I64(5),
        },
        Error::ResourceLimitExceeded {
            limit: "MAX_FILE_BYTES",
            actual: 10,
            max: 5,
        },
        Error::WriterPoisoned,
        Error::Io(io::Error::other("io")),
    ];
    for e in &exit2 {
        assert_eq!(e.exit_code(), 2, "expected exit 2 for {e:?}");
        assert!(!e.to_string().is_empty());
    }

    // Verify query_f64 convenience wrapper preserves -0.0 sign bit on V4 Q3.
    let mut sr = StoreReader::open(Cursor::new(hex_decode(V4_FULL_FILE_HEX))).unwrap();
    let (rows, _) = sr
        .query_f64(Timestamp::I64(2000), Timestamp::I64(2000))
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, Timestamp::I64(2000));
    assert_eq!(rows[0].1.to_bits(), 0x8000_0000_0000_0000);
}
