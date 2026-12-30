mod support;

use std::fs;
use std::io::Cursor;

use chimp_ts_micro::{SampleBits, StoreReader, StoreWriter, Timestamp, TsKind};

use support::{ReferenceOracle, SplitMix64, TempDir};

fn pick_interesting_value_bits(rng: &mut SplitMix64, history: &[u64]) -> u64 {
    match rng.gen_range_u64(12) {
        0 => 0x0000_0000_0000_0000, // +0.0
        1 => 0x8000_0000_0000_0000, // -0.0
        2 => 0x0000_0000_0000_0001, // min +subnormal
        3 => 0x8000_0000_0000_0001, // min -subnormal
        4 => 0x7ff0_0000_0000_0000, // +Inf
        5 => 0xfff0_0000_0000_0000, // -Inf
        6 => 0x7ff8_0000_0000_0000, // canonical qNaN
        7 => 0xfff8_0000_0000_0000 | (rng.next_u64() & 0x0007_FFFF_FFFF_FFFF).max(1), // payload qNaN
        8 => 0x7ff0_0000_0000_0000 | (rng.next_u64() & 0x0007_FFFF_FFFF_FFFF).max(1), // signaling sNaN
        9 if !history.is_empty() => {
            // Ring-buffer repeat at distance 1..=135 (tests boundary around 128/129)
            let max_back = history.len().min(135);
            let back = 1 + (rng.gen_range_u64(max_back as u64) as usize);
            let base = history[history.len() - back];
            if rng.gen_range_u64(2) == 0 {
                base // exact repeat (Case 00 when <= 128)
            } else {
                // Force 14-bit suffix collision (Case 01 when <= 128)
                (base & 0x3FFF) | ((rng.next_u64() & !0x3FFF) & 0x4FFF_FFFF_FFFF_C000)
            }
        }
        10 => {
            // Smooth sensor-like float
            let base = 100.0 + ((rng.next_u64() % 2000) as f64) * 0.0625;
            base.to_bits()
        }
        _ => rng.next_u64(),
    }
}

fn generate_i64_batches(
    rng: &mut SplitMix64,
    num_batches: usize,
    batch_len: usize,
) -> Vec<Vec<SampleBits>> {
    let mut batches = Vec::with_capacity(num_batches);
    // Start strictly negative so series crosses zero.
    let mut cur_ts: i64 = -50_000 - (rng.gen_range_u64(50_000) as i64);
    let mut history: Vec<u64> = Vec::new();
    let mut cur_delta: i64 = 10;

    for _ in 0..num_batches {
        let mut batch = Vec::with_capacity(batch_len);
        for _ in 0..batch_len {
            let jitter = match rng.gen_range_u64(8) {
                0 => 0i64,                                          // T0
                1 => (rng.gen_range_u64(127) as i64) - 64,          // T1
                2 => (rng.gen_range_u64(511) as i64) - 256,         // T2
                3 => (rng.gen_range_u64(4095) as i64) - 2048,       // T3
                4 => (rng.gen_range_u64(200_000) as i64) - 100_000, // T4
                5 => 3_000_000_000i64,                              // T5 jump
                _ => 1,
            };
            cur_delta = (cur_delta.saturating_add(jitter)).clamp(1, 5_000_000_000);
            cur_ts = cur_ts.saturating_add(cur_delta);
            let value_bits = pick_interesting_value_bits(rng, &history);
            history.push(value_bits);
            batch.push(SampleBits {
                ts: Timestamp::I64(cur_ts),
                value_bits,
            });
        }
        batches.push(batch);
    }
    batches
}

fn generate_u64_batches(
    rng: &mut SplitMix64,
    num_batches: usize,
    batch_len: usize,
) -> Vec<Vec<SampleBits>> {
    let mut batches = Vec::with_capacity(num_batches);
    // Start just below 2^63 so series crosses 2^63 cleanly.
    let mut cur_ts: u64 = (1u64 << 63) - 25_000;
    let mut history: Vec<u64> = Vec::new();
    let mut cur_delta: u64 = 100;

    for _ in 0..num_batches {
        let mut batch = Vec::with_capacity(batch_len);
        for _ in 0..batch_len {
            cur_delta = match rng.gen_range_u64(6) {
                0 => cur_delta,
                1 => (cur_delta + 17).min(100_000),
                2 => cur_delta.saturating_sub(13).max(1),
                3 => 5_000,
                4 => 4_000_000_000,
                _ => 1 + rng.gen_range_u64(500),
            };
            cur_ts += cur_delta;
            let value_bits = pick_interesting_value_bits(rng, &history);
            history.push(value_bits);
            batch.push(SampleBits {
                ts: Timestamp::U64(cur_ts),
                value_bits,
            });
        }
        batches.push(batch);
    }
    batches
}

fn run_differential_case(
    ts_kind: TsKind,
    block_capacity: u32,
    batches: &[Vec<SampleBits>],
    seed: u64,
) {
    let dir = TempDir::new(&format!("diff_{}_{}", ts_kind.as_str(), block_capacity));
    let path = dir.file("store.chimpts");

    let mut oracle = ReferenceOracle::new(ts_kind, block_capacity);
    {
        let _ = StoreWriter::create(&path, ts_kind, block_capacity).expect("create");
    }

    // Reopen before every batch to exercise crash-safe reopen continuity across capacities.
    for batch in batches {
        let mut writer = StoreWriter::open_append(&path).expect("open_append");
        let w_res = writer.append_bits(batch);
        let o_res = oracle.append(batch);
        assert_eq!(w_res.is_ok(), o_res.is_ok());
        w_res.expect("valid batch append");
    }

    let raw = fs::read(&path).expect("read store");
    let mut reader = StoreReader::open(Cursor::new(raw)).expect("open reader");

    // 1. Verify full-file integrity.
    let v_report = reader.verify_all().expect("verify_all");
    let all_samples: Vec<SampleBits> = batches.iter().flat_map(|b| b.iter().copied()).collect();
    assert_eq!(v_report.samples_verified, all_samples.len() as u64);

    // 2. Verify exact zone-map header equality with independent ReferenceOracle.
    let expected_blocks = oracle.block_summaries();
    assert_eq!(reader.blocks().len(), expected_blocks.len());
    for (actual, expected) in reader.blocks().iter().zip(expected_blocks.iter()) {
        assert_eq!(actual.block_seq, expected.block_seq);
        assert_eq!(actual.count, expected.count);
        assert_eq!(actual.block_flags, expected.block_flags);
        assert_eq!(actual.min_ts, expected.min_ts);
        assert_eq!(actual.max_ts, expected.max_ts);
        assert_eq!(actual.min_val_bits, expected.min_val_bits);
        assert_eq!(actual.max_val_bits, expected.max_val_bits);
        assert_eq!(actual.sum_bits, expected.sum_bits);
    }

    // 3. Exhaustive boundary, gap, full-span, and randomized queries asserting bit-exact equality.
    let mut q_ranges: Vec<(Timestamp, Timestamp)> = Vec::new();
    let first_ts = all_samples[0].ts;
    let last_ts = all_samples[all_samples.len() - 1].ts;
    q_ranges.push((first_ts, last_ts));
    q_ranges.push((first_ts, first_ts));
    q_ranges.push((last_ts, last_ts));

    // Exact block edges and inter-block gaps
    for b in reader.blocks() {
        q_ranges.push((b.min_ts, b.min_ts));
        q_ranges.push((b.max_ts, b.max_ts));
        q_ranges.push((b.min_ts, b.max_ts));
    }
    for pair in reader.blocks().windows(2) {
        match (pair[0].max_ts, pair[1].min_ts) {
            (Timestamp::I64(a), Timestamp::I64(b)) if b > a + 1 => {
                q_ranges.push((Timestamp::I64(a + 1), Timestamp::I64(b - 1)));
            }
            (Timestamp::U64(a), Timestamp::U64(b)) if b > a + 1 => {
                q_ranges.push((Timestamp::U64(a + 1), Timestamp::U64(b - 1)));
            }
            _ => {}
        }
    }

    let mut q_rng = SplitMix64::new(seed ^ 0xA5A5_5A5A);
    for _ in 0..24 {
        let i = q_rng.gen_range_u64(all_samples.len() as u64) as usize;
        let j = q_rng.gen_range_u64(all_samples.len() as u64) as usize;
        let (lo, hi) = if i <= j { (i, j) } else { (j, i) };
        q_ranges.push((all_samples[lo].ts, all_samples[hi].ts));
    }

    for (start, end) in q_ranges {
        let expected = oracle.query(start, end).expect("oracle query");
        let (actual, stats) = reader.query_bits(start, end).expect("store query");
        assert_eq!(actual, expected, "bit mismatch for query [{start}, {end}]");
        assert_eq!(stats.samples_returned, expected.len() as u64);
        assert_eq!(
            stats.blocks_scanned + stats.blocks_pruned,
            stats.blocks_total
        );
    }
}

#[test]
fn differential_oracle_i64_all_capacities() {
    let capacities = [1u32, 2, 4, 17, 128, 256];
    for (idx, &cap) in capacities.iter().enumerate() {
        let seed = 0x2026_1228_0001u64 + (idx as u64);
        let mut rng = SplitMix64::new(seed);
        let batches = generate_i64_batches(&mut rng, 4, 73);
        run_differential_case(TsKind::I64, cap, &batches, seed);
    }
}

#[test]
fn differential_oracle_u64_straddling_2_63_all_capacities() {
    let capacities = [1u32, 2, 4, 17, 128, 256];
    for (idx, &cap) in capacities.iter().enumerate() {
        let seed = 0x2026_1228_1001u64 + (idx as u64);
        let mut rng = SplitMix64::new(seed);
        let batches = generate_u64_batches(&mut rng, 4, 73);
        run_differential_case(TsKind::U64, cap, &batches, seed);
    }
}

#[test]
fn differential_oracle_cross_block_huge_gap() {
    // Gap > i64::MAX between blocks is valid in both StoreWriter and ReferenceOracle.
    let dir = TempDir::new("diff_cross_block_gap");
    let path = dir.file("wide_gap.chimpts");
    let mut oracle = ReferenceOracle::new(TsKind::I64, 1);
    let mut writer = StoreWriter::create(&path, TsKind::I64, 1).expect("create");

    let samples = vec![
        SampleBits {
            ts: Timestamp::I64(i64::MIN),
            value_bits: 0x8000_0000_0000_0000,
        },
        SampleBits {
            ts: Timestamp::I64(0),
            value_bits: 0x7ff8_0000_0000_0000,
        },
        SampleBits {
            ts: Timestamp::I64(i64::MAX),
            value_bits: 0x7ff0_0000_0000_0001,
        },
    ];
    oracle.append(&samples).expect("oracle accepts cap=1");
    writer.append_bits(&samples).expect("writer accepts cap=1");

    let raw = fs::read(&path).expect("read");
    let mut reader = StoreReader::open(Cursor::new(raw)).expect("open");
    let (actual, _) = reader
        .query_bits(Timestamp::I64(i64::MIN), Timestamp::I64(i64::MAX))
        .expect("full query");
    let expected = oracle
        .query(Timestamp::I64(i64::MIN), Timestamp::I64(i64::MAX))
        .expect("oracle full query");
    assert_eq!(actual, expected);
    reader.verify_all().expect("verify");
}
