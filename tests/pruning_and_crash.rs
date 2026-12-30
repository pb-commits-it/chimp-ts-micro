mod support;

use std::fs;
use std::io::Cursor;

use chimp_ts_micro::{
    Error, SampleBits, StoreReader, StoreWriter, Timestamp, TsKind, FILE_HEADER_BYTES,
};

use support::vectors::*;
use support::{hex_decode, CountingReader, FailingSink, SplitMix64, TempDir};

#[test]
fn v4_queries_q1_through_q6_with_counting_reader() {
    let v4 = hex_decode(V4_FULL_FILE_HEX);
    let mut sr = StoreReader::open(CountingReader::new(Cursor::new(v4))).expect("open V4");

    // Q1 [2000, 2040]: scan B1 only -> reader reads exact [216, 253) (37 B); payload 29 B, skipped 54 B.
    sr.reader_mut().reset_counts();
    let (q1, s1) = sr
        .query_bits(Timestamp::I64(2000), Timestamp::I64(2040))
        .expect("Q1");
    assert_eq!(q1, v4_block1_samples());
    assert_eq!(s1.blocks_total, 3);
    assert_eq!(s1.blocks_scanned, 1);
    assert_eq!(s1.blocks_pruned, 2);
    assert_eq!(s1.payload_bytes_read, 29);
    assert_eq!(s1.payload_bytes_skipped, 54);
    assert_eq!(s1.samples_decoded, 4);
    assert_eq!(s1.samples_returned, 4);
    assert_eq!(sr.reader().ranges(), &[(216, 253)]);
    assert_eq!(sr.reader().bytes_read(), 37);

    // Q2 [1030, 1030]: exact max edge of B0 -> reader reads exact [104, 144) (40 B).
    sr.reader_mut().reset_counts();
    let (q2, s2) = sr
        .query_bits(Timestamp::I64(1030), Timestamp::I64(1030))
        .expect("Q2");
    assert_eq!(
        q2,
        vec![SampleBits {
            ts: Timestamp::I64(1030),
            value_bits: 0x4024_0000_0000_0000
        }]
    );
    assert_eq!(s2.blocks_scanned, 1);
    assert_eq!(s2.blocks_pruned, 2);
    assert_eq!(s2.payload_bytes_read, 32);
    assert_eq!(s2.payload_bytes_skipped, 51);
    assert_eq!(sr.reader().ranges(), &[(104, 144)]);
    assert_eq!(sr.reader().bytes_read(), 40);

    // Q3 [2000, 2000]: exact min edge of B1 -> returns -0.0 bit-exact; reader reads [216, 253) (37 B).
    sr.reader_mut().reset_counts();
    let (q3, s3) = sr
        .query_bits(Timestamp::I64(2000), Timestamp::I64(2000))
        .expect("Q3");
    assert_eq!(
        q3,
        vec![SampleBits {
            ts: Timestamp::I64(2000),
            value_bits: 0x8000_0000_0000_0000
        }]
    );
    assert_eq!(s3.blocks_scanned, 1);
    assert_eq!(s3.blocks_pruned, 2);
    assert_eq!(s3.payload_bytes_read, 29);
    assert_eq!(s3.payload_bytes_skipped, 54);
    assert_eq!(sr.reader().ranges(), &[(216, 253)]);
    assert_eq!(sr.reader().bytes_read(), 37);

    // Q4 [1031, 1999]: inter-block gap -> zero reader reads, 0 payload read, 83 skipped.
    sr.reader_mut().reset_counts();
    let (q4, s4) = sr
        .query_bits(Timestamp::I64(1031), Timestamp::I64(1999))
        .expect("Q4");
    assert!(q4.is_empty());
    assert_eq!(s4.blocks_scanned, 0);
    assert_eq!(s4.blocks_pruned, 3);
    assert_eq!(s4.payload_bytes_read, 0);
    assert_eq!(s4.payload_bytes_skipped, 83);
    assert_eq!(sr.reader().ranges(), &[]);
    assert_eq!(sr.reader().bytes_read(), 0);

    // Q5 [1020, 3000]: spans all 3 blocks -> 7 samples, 83 payload B, 107 reader B.
    sr.reader_mut().reset_counts();
    let (q5, s5) = sr
        .query_bits(Timestamp::I64(1020), Timestamp::I64(3000))
        .expect("Q5");
    assert_eq!(q5.len(), 7);
    assert_eq!(q5[0].ts, Timestamp::I64(1020));
    assert_eq!(q5[2].value_bits, 0x8000_0000_0000_0000);
    assert_eq!(q5[6].ts, Timestamp::I64(3000));
    assert_eq!(s5.blocks_scanned, 3);
    assert_eq!(s5.blocks_pruned, 0);
    assert_eq!(s5.payload_bytes_read, 83);
    assert_eq!(s5.payload_bytes_skipped, 0);
    assert_eq!(sr.reader().ranges(), &[(104, 144), (216, 253), (325, 355)]);
    assert_eq!(sr.reader().bytes_read(), 107);

    // Q6 [5000, 4000]: inverted range -> InvalidQueryRange with zero reader reads.
    sr.reader_mut().reset_counts();
    let err = sr
        .query_bits(Timestamp::I64(5000), Timestamp::I64(4000))
        .unwrap_err();
    assert!(matches!(err, Error::InvalidQueryRange { .. }));
    assert_eq!(sr.reader().bytes_read(), 0);
}

#[test]
fn c5_corrupt_b1_skipped_by_pruned_query() {
    let mut bytes = hex_decode(V4_FULL_FILE_HEX);
    bytes[227] ^= 0x01; // Corrupt B1 val_bytes[0]

    // open() succeeds because B1 is not the final block.
    let mut sr = StoreReader::open(CountingReader::new(Cursor::new(bytes))).expect("open C5");

    // Pruned query Q[3000, 3120] skips B1 and NEVER touches [216, 245) (B1 payload).
    sr.reader_mut().reset_counts();
    let (rows, stats) = sr
        .query_bits(Timestamp::I64(3000), Timestamp::I64(3120))
        .expect("pruned query succeeds");
    assert_eq!(rows, v4_block2_samples());
    assert_eq!(stats.blocks_scanned, 1);
    assert_eq!(stats.blocks_pruned, 2);
    assert!(!sr.reader().touched_range(216, 245));
    assert_eq!(sr.reader().ranges(), &[(325, 355)]);

    // Overlapping query Q[2000, 2040] detects exact PayloadChecksumMismatch.
    let q_err = sr
        .query_bits(Timestamp::I64(2000), Timestamp::I64(2040))
        .unwrap_err();
    assert!(matches!(
        q_err,
        Error::PayloadChecksumMismatch {
            block_seq: 1,
            expected: 0x1221_c750,
            actual: 0x1d48_c57b,
            ..
        }
    ));

    // verify_all() also detects exact PayloadChecksumMismatch.
    let v_err = sr.verify_all().unwrap_err();
    assert!(matches!(
        v_err,
        Error::PayloadChecksumMismatch {
            block_seq: 1,
            expected: 0x1221_c750,
            actual: 0x1d48_c57b,
            ..
        }
    ));
}

#[test]
fn multi_session_reopen_append_matches_v4_byte_for_byte() {
    let dir = TempDir::new("continuity");
    let p = dir.file("v4_reopen.chimpts");

    {
        let mut w = StoreWriter::create(&p, TsKind::I64, 4).expect("create");
        w.append_bits(&v4_block0_samples()).expect("append B0");
    }
    {
        let mut w = StoreWriter::open_append(&p).expect("reopen 1");
        assert_eq!(w.blocks_written(), 1);
        assert_eq!(w.committed_offset(), 144);
        w.append_bits(&v4_block1_samples()).expect("append B1");
    }
    {
        let mut w = StoreWriter::open_append(&p).expect("reopen 2");
        assert_eq!(w.blocks_written(), 2);
        assert_eq!(w.committed_offset(), 253);
        w.append_bits(&v4_block2_samples()).expect("append B2");
    }

    let raw = fs::read(&p).expect("read");
    assert_eq!(raw, hex_decode(V4_FULL_FILE_HEX));
}

#[test]
fn writer_create_new_all_or_nothing_rollback_and_poisoning() {
    let dir = TempDir::new("writer_durability");
    let p = dir.file("excl.chimpts");

    // create uses O_EXCL / create_new; second create on existing file fails with Io(AlreadyExists).
    let mut w = StoreWriter::create(&p, TsKind::I64, 2).expect("create 1");
    let err2 = StoreWriter::create(&p, TsKind::I64, 2)
        .err()
        .expect("create 2 must fail");
    assert!(matches!(err2, Error::Io(ref e) if e.kind() == std::io::ErrorKind::AlreadyExists));
    assert_eq!(err2.exit_code(), 2);

    // All-or-nothing validation — chunk 0 is valid, chunk 1 is non-monotonic;
    // zero bytes must be written to disk!
    let bad_batch = vec![
        SampleBits {
            ts: Timestamp::I64(10),
            value_bits: 1.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(20),
            value_bits: 2.0f64.to_bits(),
        },
        // Chunk 1 starts monotonically, then duplicates:
        SampleBits {
            ts: Timestamp::I64(30),
            value_bits: 3.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(30),
            value_bits: 4.0f64.to_bits(),
        },
    ];
    let err = w.append_bits(&bad_batch).unwrap_err();
    assert!(matches!(err, Error::NonMonotonicTimestamp { .. }));
    assert_eq!(w.blocks_written(), 0);
    assert_eq!(w.committed_offset(), FILE_HEADER_BYTES as u64);
    assert_eq!(fs::metadata(&p).unwrap().len(), FILE_HEADER_BYTES as u64);
    assert!(!w.is_poisoned());

    // Subsequent valid append still succeeds because validation error does not poison writer.
    w.append_bits(&bad_batch[0..2]).expect("valid append");
    assert_eq!(w.blocks_written(), 1);

    // I/O write error rolls back to committed_offset and poisons the writer.
    let fh = *w.file_header();
    let initial = vec![0u8; 32];
    let sink = FailingSink::new(initial.clone(), true, false);
    let mut fw = StoreWriter::with_sink(fh, 0, None, 32, sink);
    let io_err = fw.append_bits(&bad_batch[0..2]).unwrap_err();
    assert!(matches!(io_err, Error::Io(_)));
    assert!(fw.is_poisoned());
    assert_eq!(fw.blocks_written(), 0);
    assert_eq!(fw.committed_offset(), 32);

    // Subsequent call returns WriterPoisoned without issuing another write.
    let poisoned_err = fw.append_bits(&bad_batch[0..2]).unwrap_err();
    assert!(matches!(poisoned_err, Error::WriterPoisoned));
    assert_eq!(poisoned_err.exit_code(), 2);

    // sync_all failure also rolls back and poisons the writer.
    let sync_sink = FailingSink::new(initial, false, true);
    let mut sw = StoreWriter::with_sink(fh, 0, None, 32, sync_sink);
    let sync_err = sw.append_bits(&bad_batch[0..2]).unwrap_err();
    assert!(matches!(sync_err, Error::Io(_)));
    assert!(sw.is_poisoned());
    assert!(matches!(
        sw.append_bits(&bad_batch[0..2]).unwrap_err(),
        Error::WriterPoisoned
    ));

    // Append-mode writes prevent an accidental second writer from overwriting an acknowledged block.
    let p_conc = dir.file("concurrent.chimpts");
    {
        let _ = StoreWriter::create(&p_conc, TsKind::I64, 4).expect("create conc");
    }
    let mut w_a = StoreWriter::open_append(&p_conc).expect("open A");
    let mut w_b = StoreWriter::open_append(&p_conc).expect("open B");
    w_a.append_f64(&[(Timestamp::I64(10), 1.5), (Timestamp::I64(20), 2.5)])
        .expect("A append block 0");
    let after_a = fs::read(&p_conc).expect("read after A");
    w_b.append_f64(&[(Timestamp::I64(30), 3.5), (Timestamp::I64(40), 4.5)])
        .expect("B append duplicate block 0 in O_APPEND");
    let after_b = fs::read(&p_conc).expect("read after B");
    // Block 0 written by A is strictly preserved intact (not overwritten!).
    assert_eq!(&after_b[..after_a.len()], &after_a[..]);
    assert!(after_b.len() > after_a.len());
    // Reopen fails closed with BlockSeqMismatch(expected=1, actual=0).
    let conc_err = StoreReader::open(Cursor::new(after_b))
        .err()
        .expect("duplicate block_seq must fail closed");
    assert!(matches!(
        conc_err,
        Error::BlockSeqMismatch {
            expected: 1,
            actual: 0,
            valid_blocks: 1,
            committed_offset,
        } if committed_offset == after_a.len() as u64
    ));
    assert_eq!(conc_err.exit_code(), 1);
}

#[test]
fn per_block_delta_bound_batching_semantics() {
    let dir = TempDir::new("delta_batching");
    let wide = vec![
        SampleBits {
            ts: Timestamp::I64(i64::MIN),
            value_bits: 1.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(i64::MAX),
            value_bits: 2.0f64.to_bits(),
        },
    ];

    // Inside a single block (block_capacity = 2), [i64::MIN, i64::MAX] fails DeltaOutOfRange.
    let p1 = dir.file("cap2.chimpts");
    let mut w1 = StoreWriter::create(&p1, TsKind::I64, 2).expect("create cap2");
    assert!(matches!(
        w1.append_bits(&wide).unwrap_err(),
        Error::DeltaOutOfRange { .. }
    ));

    // Across two blocks (block_capacity = 1 in one append call), it is valid!
    let p2 = dir.file("cap1.chimpts");
    let mut w2 = StoreWriter::create(&p2, TsKind::I64, 1).expect("create cap1");
    let hdrs = w2.append_bits(&wide).expect("append cap1");
    assert_eq!(hdrs.len(), 2);
    let mut r2 = StoreReader::open(Cursor::new(fs::read(&p2).unwrap())).expect("open cap1");
    let (rows, _) = r2
        .query_bits(Timestamp::I64(i64::MIN), Timestamp::I64(i64::MAX))
        .expect("query cap1");
    assert_eq!(rows, wide);
    r2.verify_all().expect("verify cap1");

    // Across two separate appends on block_capacity = 4, it is also valid!
    let p3 = dir.file("two_appends.chimpts");
    let mut w3 = StoreWriter::create(&p3, TsKind::I64, 4).expect("create cap4");
    w3.append_bits(&wide[0..1]).expect("append 1");
    w3.append_bits(&wide[1..2]).expect("append 2");
    let mut r3 = StoreReader::open(Cursor::new(fs::read(&p3).unwrap())).expect("open cap4");
    let (rows3, _) = r3
        .query_bits(Timestamp::I64(i64::MIN), Timestamp::I64(i64::MAX))
        .expect("query cap4");
    assert_eq!(rows3, wide);
    r3.verify_all().expect("verify cap4");
}

#[test]
fn torn_tail_c1_c2_c3_and_exhaustive_truncation_sweep() {
    let v4 = hex_decode(V4_FULL_FILE_HEX);

    // Explicit C1: truncate to 352 B (3 bytes missing from B2 footer)
    let err_c1 = StoreReader::open(Cursor::new(v4[..352].to_vec()))
        .err()
        .expect("C1 must fail");
    assert!(matches!(
        err_c1,
        Error::TornTail {
            valid_blocks: 2,
            committed_offset: 253,
            file_len: 352
        }
    ));
    assert_eq!(err_c1.open_context(), Some((2, 253)));
    assert_eq!(err_c1.exit_code(), 1);

    // Explicit C2: truncate to 340 B (mid-payload of B2)
    let err_c2 = StoreReader::open(Cursor::new(v4[..340].to_vec()))
        .err()
        .expect("C2 must fail");
    assert!(matches!(
        err_c2,
        Error::TornTail {
            valid_blocks: 2,
            committed_offset: 253,
            file_len: 340
        }
    ));

    // Explicit C3: 17 trailing bytes appended after committed EOF
    let mut c3 = v4.clone();
    c3.extend_from_slice(&hex_decode(C3_APPEND_HEX));
    let err_c3 = StoreReader::open(Cursor::new(c3))
        .err()
        .expect("C3 must fail");
    assert!(matches!(
        err_c3,
        Error::TornTail {
            valid_blocks: 3,
            committed_offset: 355,
            file_len: 372
        }
    ));

    // Verify open_append on a torn-tail file refuses fail-closed and NEVER modifies the file.
    let dir = TempDir::new("torn_no_mutate");
    let torn_path = dir.file("torn.chimpts");
    fs::write(&torn_path, &v4[..352]).expect("write torn");
    let err_reopen = StoreWriter::open_append(&torn_path)
        .err()
        .expect("open_append must refuse torn tail");
    assert!(matches!(
        err_reopen,
        Error::TornTail {
            valid_blocks: 2,
            committed_offset: 253,
            file_len: 352
        }
    ));
    assert_eq!(fs::read(&torn_path).unwrap(), &v4[..352]);

    // Exhaustive truncation sweep over every length 0..355.
    let mut truncated_header_count = 0usize;
    let mut valid_boundary_count = 0usize;
    let mut torn_tail_count = 0usize;

    for len in 0..v4.len() {
        let slice = v4[..len].to_vec();
        let res = StoreReader::open(Cursor::new(slice));
        match len {
            0..=31 => {
                assert!(
                    matches!(res, Err(Error::TruncatedHeader { file_len }) if file_len == len as u64),
                    "len={len} expected TruncatedHeader"
                );
                truncated_header_count += 1;
            }
            32 => {
                let r = res.expect("len=32 valid 0-block boundary");
                assert_eq!(r.blocks().len(), 0);
                valid_boundary_count += 1;
            }
            144 => {
                let r = res.expect("len=144 valid 1-block boundary");
                assert_eq!(r.blocks().len(), 1);
                valid_boundary_count += 1;
            }
            253 => {
                let r = res.expect("len=253 valid 2-block boundary");
                assert_eq!(r.blocks().len(), 2);
                valid_boundary_count += 1;
            }
            _ => {
                let (exp_blocks, exp_off) = if len < 144 {
                    (0u32, 32u64)
                } else if len < 253 {
                    (1u32, 144u64)
                } else {
                    (2u32, 253u64)
                };
                assert!(
                    matches!(
                        res,
                        Err(Error::TornTail {
                            valid_blocks,
                            committed_offset,
                            file_len
                        }) if valid_blocks == exp_blocks && committed_offset == exp_off && file_len == len as u64
                    ),
                    "len={len} expected TornTail({exp_blocks}, {exp_off}, {len})"
                );
                torn_tail_count += 1;
            }
        }
    }
    assert_eq!(truncated_header_count, 32);
    assert_eq!(valid_boundary_count, 3);
    assert_eq!(torn_tail_count, 320);
}

#[test]
fn trailing_garbage_1_to_200_bytes_follows_pinned_taxonomy() {
    let v4 = hex_decode(V4_FULL_FILE_HEX);
    let mut rng = SplitMix64::new(0x5EED_2026_1228);
    let mut torn_count = 0usize;
    let mut bad_magic_count = 0usize;

    for extra_len in 1..=200usize {
        let mut buf = v4.clone();
        for _ in 0..extra_len {
            buf.push((rng.next_u64() & 0xFF) as u8);
        }
        // Ensure random bytes don't accidentally start with BLK1 on >=72 cases.
        if extra_len >= 72 && &buf[355..359] == b"BLK1" {
            buf[355] ^= 0xFF;
        }
        let err = StoreReader::open(Cursor::new(buf))
            .err()
            .expect("trailing garbage must fail closed");
        assert_eq!(err.exit_code(), 1);
        assert_eq!(err.open_context(), Some((3, 355)));
        if extra_len < 72 {
            assert!(matches!(
                err,
                Error::TornTail {
                    valid_blocks: 3,
                    committed_offset: 355,
                    file_len
                } if file_len == (355 + extra_len) as u64
            ));
            torn_count += 1;
        } else {
            assert!(matches!(
                err,
                Error::InvalidBlockMagic {
                    valid_blocks: 3,
                    committed_offset: 355,
                    ..
                }
            ));
            bad_magic_count += 1;
        }
    }
    assert_eq!(torn_count, 71);
    assert_eq!(bad_magic_count, 129);
}

#[test]
fn exhaustive_single_bit_flip_sweep_2840_bits_on_v4() {
    let v4 = hex_decode(V4_FULL_FILE_HEX);
    let mut caught_on_open = 0usize;
    let mut caught_on_verify = 0usize;

    for byte_idx in 0..v4.len() {
        for bit in 0..8u8 {
            let mut mutated = v4.clone();
            mutated[byte_idx] ^= 1u8 << bit;
            match StoreReader::open(Cursor::new(mutated)) {
                Err(e) => {
                    assert_eq!(e.exit_code(), 1, "byte={byte_idx} bit={bit} err={e}");
                    caught_on_open += 1;
                }
                Ok(mut sr) => {
                    let v_err = sr
                        .verify_all()
                        .expect_err(&format!("bit flip at byte={byte_idx} bit={bit} undetected"));
                    assert_eq!(v_err.exit_code(), 1);
                    caught_on_verify += 1;
                }
            }
        }
    }
    assert_eq!(caught_on_open + caught_on_verify, v4.len() * 8);
    assert_eq!(caught_on_open, 2224);
    assert_eq!(caught_on_verify, 616);
}
