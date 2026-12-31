use std::hint::black_box;
use std::time::Instant;

use crate::chimp128::SuffixIndexWorkspace;
use crate::crc32c::crc32c;
use crate::dod::{decode_dod, encode_dod};
use crate::error::Error;
use crate::format::{SampleBits, Timestamp, TsKind, MAX_BLOCK_SAMPLES};
use crate::reference::{
    crc32c_scalar, decode_chimp128_scalar, decode_dod_scalar, decode_gorilla_scalar,
    decode_patas_scalar, encode_chimp128_scalar, encode_dod_scalar, encode_gorilla_scalar,
    encode_patas_scalar,
};
use crate::stream::{StreamCodecId, StreamEncoder};

pub const MAX_BENCH_SAMPLES: usize = 262_144;
pub const MAX_BENCH_ITERATIONS: u32 = 64;

/// Deterministic offline synthetic workload families for comparative codec benchmarking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BenchDatasetKind {
    SteadyTelemetry,
    RandomWalkFinance,
    StepQuantizedSensor,
    BurstyIotJitter,
    AdversarialSpecials,
}

impl BenchDatasetKind {
    pub const ALL: [BenchDatasetKind; 5] = [
        BenchDatasetKind::SteadyTelemetry,
        BenchDatasetKind::RandomWalkFinance,
        BenchDatasetKind::StepQuantizedSensor,
        BenchDatasetKind::BurstyIotJitter,
        BenchDatasetKind::AdversarialSpecials,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            BenchDatasetKind::SteadyTelemetry => "steady_telemetry",
            BenchDatasetKind::RandomWalkFinance => "random_walk_finance",
            BenchDatasetKind::StepQuantizedSensor => "step_quantized_sensor",
            BenchDatasetKind::BurstyIotJitter => "bursty_iot_jitter",
            BenchDatasetKind::AdversarialSpecials => "adversarial_specials",
        }
    }

    pub fn from_name(raw: &str) -> Result<Self, Error> {
        match raw {
            "steady_telemetry" => Ok(BenchDatasetKind::SteadyTelemetry),
            "random_walk_finance" => Ok(BenchDatasetKind::RandomWalkFinance),
            "step_quantized_sensor" => Ok(BenchDatasetKind::StepQuantizedSensor),
            "bursty_iot_jitter" => Ok(BenchDatasetKind::BurstyIotJitter),
            "adversarial_specials" => Ok(BenchDatasetKind::AdversarialSpecials),
            _ => Err(Error::InvalidArgument {
                detail: format!("unknown benchmark dataset '{raw}'"),
            }),
        }
    }
}

/// Configuration for [`run_comparative_benchmark`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchConfig {
    pub datasets: Vec<BenchDatasetKind>,
    pub sample_count: usize,
    pub block_capacity: u32,
    pub iterations: u32,
}

impl Default for BenchConfig {
    fn default() -> Self {
        Self {
            datasets: BenchDatasetKind::ALL.to_vec(),
            sample_count: 16_384,
            block_capacity: 256,
            iterations: 3,
        }
    }
}

/// Per-codec deterministic compression ratio and measured throughput summary.
#[derive(Clone, Debug, PartialEq)]
pub struct CodecMetric {
    pub codec: StreamCodecId,
    pub raw_val_bytes: u64,
    pub compressed_val_bytes: u64,
    pub stream_bytes: u64,
    pub val_bits_per_sample: f64,
    pub total_bits_per_sample: f64,
    pub encode_ns: u64,
    pub decode_ns: u64,
    pub encode_m_samples_per_sec: f64,
    pub decode_m_samples_per_sec: f64,
}

/// Per-dataset benchmark results comparing DoD timestamps and all three float64 codecs.
#[derive(Clone, Debug, PartialEq)]
pub struct DatasetBenchResult {
    pub dataset: BenchDatasetKind,
    pub sample_count: usize,
    pub block_capacity: u32,
    pub blocks: u32,
    pub dod_ts_bytes: u64,
    pub dod_bits_per_sample: f64,
    pub metrics: Vec<CodecMetric>,
}

/// Scalar-vs-fast-path throughput comparison for a single codec or primitive.
#[derive(Clone, Debug, PartialEq)]
pub struct FastPathComparison {
    pub name: &'static str,
    pub scalar_encode_ns: u64,
    pub fast_encode_ns: u64,
    pub scalar_decode_ns: u64,
    pub fast_decode_ns: u64,
    pub encode_speedup: f64,
    pub decode_speedup: f64,
}

/// Full offline comparative benchmark report.
#[derive(Clone, Debug, PartialEq)]
pub struct BenchmarkReport {
    pub sample_count: usize,
    pub block_capacity: u32,
    pub iterations: u32,
    pub results: Vec<DatasetBenchResult>,
    pub fast_path: Vec<FastPathComparison>,
}

struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Deterministically generates `sample_count` synthetic `(timestamp, value_bits)` samples.
pub fn generate_dataset(
    kind: BenchDatasetKind,
    sample_count: usize,
) -> Result<Vec<SampleBits>, Error> {
    if sample_count == 0 {
        return Err(Error::InvalidArgument {
            detail: "sample_count must be >= 1".to_string(),
        });
    }
    if sample_count > MAX_BENCH_SAMPLES {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_BENCH_SAMPLES",
            actual: sample_count as u64,
            max: MAX_BENCH_SAMPLES as u64,
        });
    }

    let mut out = Vec::with_capacity(sample_count);
    let mut ts: i64 = 1_700_000_000_000;

    match kind {
        BenchDatasetKind::SteadyTelemetry => {
            let mut rng = SplitMix64::new(0x1111_2222_3333_4444);
            let mut level: i64 = 80; // represents 20.0 in 0.25 steps
            for i in 0..sample_count {
                if i > 0 {
                    ts += 1000;
                }
                if i % 4 == 0 {
                    let step = match rng.next_u64() % 5 {
                        0 => -1,
                        1 => 1,
                        _ => 0,
                    };
                    level = (level + step).clamp(64, 112);
                }
                let val = (level as f64) * 0.25;
                out.push(SampleBits {
                    ts: Timestamp::I64(ts),
                    value_bits: val.to_bits(),
                });
            }
        }
        BenchDatasetKind::RandomWalkFinance => {
            let mut rng = SplitMix64::new(0x2222_3333_4444_5555);
            let mut cents: i64 = 15_000; // $150.00
            for i in 0..sample_count {
                if i > 0 {
                    let jitter = (rng.next_u64() % 11) as i64 - 5;
                    ts += 1000 + jitter;
                }
                let tick = ((rng.next_u64() % 7) as i64) - 3;
                cents = (cents + tick).max(100);
                let val = (cents as f64) / 100.0;
                out.push(SampleBits {
                    ts: Timestamp::I64(ts),
                    value_bits: val.to_bits(),
                });
            }
        }
        BenchDatasetKind::StepQuantizedSensor => {
            let mut rng = SplitMix64::new(0x3333_4444_5555_6666);
            let ladder: [f64; 16] = [
                0.0, 0.5, 1.0, 1.5, 2.0, 2.5, 3.0, 3.5, 4.0, 4.5, 5.0, 5.5, 6.0, 6.5, 7.0, 7.5,
            ];
            let mut cur_idx: usize = 4;
            let mut hold: usize = 0;
            for i in 0..sample_count {
                if i > 0 {
                    ts += 500;
                }
                if hold == 0 {
                    cur_idx = (rng.next_u64() as usize) % ladder.len();
                    hold = 3 + ((rng.next_u64() as usize) % 9);
                } else {
                    hold -= 1;
                }
                out.push(SampleBits {
                    ts: Timestamp::I64(ts),
                    value_bits: ladder[cur_idx].to_bits(),
                });
            }
        }
        BenchDatasetKind::BurstyIotJitter => {
            let mut rng = SplitMix64::new(0x4444_5555_6666_7777);
            for i in 0..sample_count {
                let in_burst = (i % 32) < 20;
                if i > 0 {
                    if i % 32 == 0 {
                        ts += 10_000 + (rng.next_u64() % 2_000) as i64;
                    } else if in_burst {
                        ts += 50 + (rng.next_u64() % 17) as i64;
                    } else {
                        ts += 1_000 + (rng.next_u64() % 120) as i64;
                    }
                }
                let bits = if in_burst {
                    let q = (rng.next_u64() % 64) as f64;
                    (12.0 + q * 0.125).to_bits()
                } else if (i & 1) == 0 {
                    0x0000_0000_0000_0000
                } else {
                    0x8000_0000_0000_0000
                };
                out.push(SampleBits {
                    ts: Timestamp::I64(ts),
                    value_bits: bits,
                });
            }
        }
        BenchDatasetKind::AdversarialSpecials => {
            let mut rng = SplitMix64::new(0x5555_6666_7777_8888);
            const SPECIALS: [u64; 10] = [
                0x0000_0000_0000_0000, // +0.0
                0x8000_0000_0000_0000, // -0.0
                0x0000_0000_0000_0001, // min +subnormal
                0x8000_0000_0000_0001, // min -subnormal
                0x000F_FFFF_FFFF_FFFF, // max +subnormal
                0x7FF0_0000_0000_0000, // +Inf
                0xFFF0_0000_0000_0000, // -Inf
                0x7FF8_0000_0000_0000, // canonical qNaN
                0xFFF8_0000_0000_1337, // payloaded -qNaN
                0x7FF0_0000_0000_0001, // signaling sNaN
            ];
            for i in 0..sample_count {
                if i > 0 {
                    let step = 1 + (rng.next_u64() % 100_000) as i64;
                    ts += step;
                }
                let bits = if i % 3 == 0 {
                    SPECIALS[(i / 3) % SPECIALS.len()]
                } else {
                    rng.next_u64()
                };
                out.push(SampleBits {
                    ts: Timestamp::I64(ts),
                    value_bits: bits,
                });
            }
        }
    }

    Ok(out)
}

/// Runs the deterministic offline comparative benchmark across `Gorilla`, `Chimp128`, and `Patas`.
///
/// Every codec round-trip is verified 100% bit-exact before reporting metrics.
pub fn run_comparative_benchmark(config: &BenchConfig) -> Result<BenchmarkReport, Error> {
    if config.datasets.is_empty() {
        return Err(Error::InvalidArgument {
            detail: "benchmark requires at least one dataset".to_string(),
        });
    }
    if config.sample_count == 0 {
        return Err(Error::InvalidArgument {
            detail: "benchmark sample_count must be >= 1".to_string(),
        });
    }
    if config.sample_count > MAX_BENCH_SAMPLES {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_BENCH_SAMPLES",
            actual: config.sample_count as u64,
            max: MAX_BENCH_SAMPLES as u64,
        });
    }
    if config.block_capacity == 0 {
        return Err(Error::InvalidArgument {
            detail: "benchmark block_capacity must be >= 1".to_string(),
        });
    }
    if config.block_capacity > MAX_BLOCK_SAMPLES {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_BLOCK_SAMPLES",
            actual: u64::from(config.block_capacity),
            max: u64::from(MAX_BLOCK_SAMPLES),
        });
    }
    if config.iterations == 0 {
        return Err(Error::InvalidArgument {
            detail: "benchmark iterations must be >= 1".to_string(),
        });
    }
    if config.iterations > MAX_BENCH_ITERATIONS {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_BENCH_ITERATIONS",
            actual: u64::from(config.iterations),
            max: u64::from(MAX_BENCH_ITERATIONS),
        });
    }

    let codecs = [
        StreamCodecId::Gorilla,
        StreamCodecId::Chimp128,
        StreamCodecId::Patas,
    ];
    let cap = config.block_capacity as usize;
    let mut results = Vec::with_capacity(config.datasets.len());

    for &ds in &config.datasets {
        let samples = generate_dataset(ds, config.sample_count)?;
        let ts_blocks: Vec<Vec<Timestamp>> = samples
            .chunks(cap)
            .map(|c| c.iter().map(|s| s.ts).collect())
            .collect();
        let val_blocks: Vec<Vec<u64>> = samples
            .chunks(cap)
            .map(|c| c.iter().map(|s| s.value_bits).collect())
            .collect();

        // Measure and verify DoD timestamps once per dataset.
        let mut dod_ts_bytes: u64 = 0;
        for tb in &ts_blocks {
            let enc = encode_dod(TsKind::I64, tb)?;
            let dec = decode_dod(TsKind::I64, &enc, tb.len() as u32)?;
            if dec != *tb {
                return Err(Error::NonCanonicalEncoding {
                    detail: "benchmark DoD round-trip mismatch",
                });
            }
            dod_ts_bytes += enc.len() as u64;
        }
        let dod_bits_per_sample = (dod_ts_bytes as f64) * 8.0 / (config.sample_count as f64);

        let mut metrics = Vec::with_capacity(codecs.len());
        for codec in codecs {
            // Build sealed CHIMPSF2 stream to record exact container byte size.
            let mut stream_enc =
                StreamEncoder::new(Vec::new(), TsKind::I64, codec, config.block_capacity)?;
            stream_enc.push_batch(&samples)?;
            let (_stream_buf, stream_stats) = stream_enc.finish()?;

            // Encode benchmark across iterations reusing SuffixIndexWorkspace, capturing blocks.
            let mut ws = SuffixIndexWorkspace::new();
            let mut encoded_blocks: Vec<Vec<u8>> = Vec::with_capacity(val_blocks.len());
            let t_enc = Instant::now();
            for iter_idx in 0..config.iterations {
                if iter_idx == 0 {
                    encoded_blocks.clear();
                }
                for vb in &val_blocks {
                    let bytes = codec.encode_values_with_workspace(black_box(vb), &mut ws)?;
                    let bytes = black_box(bytes);
                    if iter_idx == 0 {
                        encoded_blocks.push(bytes);
                    }
                }
            }
            let enc_elapsed = t_enc.elapsed().as_nanos().max(1) as u64;
            let encode_ns = (enc_elapsed / u64::from(config.iterations)).max(1);

            let compressed_val_bytes: u64 = encoded_blocks.iter().map(|b| b.len() as u64).sum();

            // Verify bit-exact round-trip before timing decode iterations.
            for (enc, orig) in encoded_blocks.iter().zip(val_blocks.iter()) {
                let dec = codec.decode_values_with_workspace(enc, orig.len() as u32, &mut ws)?;
                if dec != *orig {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "benchmark float64 codec round-trip mismatch",
                    });
                }
            }

            let t_dec = Instant::now();
            for _ in 0..config.iterations {
                for (enc, orig) in encoded_blocks.iter().zip(val_blocks.iter()) {
                    let dec = codec.decode_values_with_workspace(
                        black_box(enc),
                        orig.len() as u32,
                        &mut ws,
                    )?;
                    black_box(dec);
                }
            }
            let dec_elapsed = t_dec.elapsed().as_nanos().max(1) as u64;
            let decode_ns = (dec_elapsed / u64::from(config.iterations)).max(1);

            let raw_val_bytes = (config.sample_count as u64) * 8;
            let val_bits_per_sample =
                (compressed_val_bytes as f64) * 8.0 / (config.sample_count as f64);
            let total_bits_per_sample =
                (stream_stats.file_bytes as f64) * 8.0 / (config.sample_count as f64);
            let encode_m_samples_per_sec =
                (config.sample_count as f64) / (encode_ns as f64) * 1_000.0;
            let decode_m_samples_per_sec =
                (config.sample_count as f64) / (decode_ns as f64) * 1_000.0;

            metrics.push(CodecMetric {
                codec,
                raw_val_bytes,
                compressed_val_bytes,
                stream_bytes: stream_stats.file_bytes,
                val_bits_per_sample,
                total_bits_per_sample,
                encode_ns,
                decode_ns,
                encode_m_samples_per_sec,
                decode_m_samples_per_sec,
            });
        }

        results.push(DatasetBenchResult {
            dataset: ds,
            sample_count: config.sample_count,
            block_capacity: config.block_capacity,
            blocks: val_blocks.len() as u32,
            dod_ts_bytes,
            dod_bits_per_sample,
            metrics,
        });
    }

    // Measure scalar-vs-fast-path comparison on the first configured dataset.
    let fast_path = measure_fast_path_comparison(
        config.datasets[0],
        config.sample_count,
        config.block_capacity,
        config.iterations,
    )?;

    Ok(BenchmarkReport {
        sample_count: config.sample_count,
        block_capacity: config.block_capacity,
        iterations: config.iterations,
        results,
        fast_path,
    })
}

fn measure_fast_path_comparison(
    dataset: BenchDatasetKind,
    sample_count: usize,
    block_capacity: u32,
    iterations: u32,
) -> Result<Vec<FastPathComparison>, Error> {
    let samples = generate_dataset(dataset, sample_count)?;
    let cap = block_capacity as usize;
    let ts_blocks: Vec<Vec<Timestamp>> = samples
        .chunks(cap)
        .map(|c| c.iter().map(|s| s.ts).collect())
        .collect();
    let val_blocks: Vec<Vec<u64>> = samples
        .chunks(cap)
        .map(|c| c.iter().map(|s| s.value_bits).collect())
        .collect();

    let mut out = Vec::with_capacity(5);
    let iters = u64::from(iterations);

    // 1. DoD scalar vs fast path.
    let mut dod_encoded: Vec<Vec<u8>> = Vec::with_capacity(ts_blocks.len());
    let t = Instant::now();
    for iter_idx in 0..iterations {
        if iter_idx == 0 {
            dod_encoded.clear();
        }
        for tb in &ts_blocks {
            let b = black_box(encode_dod_scalar(TsKind::I64, black_box(tb))?);
            if iter_idx == 0 {
                dod_encoded.push(b);
            }
        }
    }
    let scalar_enc_ns = (t.elapsed().as_nanos().max(1) as u64 / iters).max(1);

    let t = Instant::now();
    for iter_idx in 0..iterations {
        for (bi, tb) in ts_blocks.iter().enumerate() {
            let b = black_box(encode_dod(TsKind::I64, black_box(tb))?);
            if iter_idx == 0 && b != dod_encoded[bi] {
                return Err(Error::NonCanonicalEncoding {
                    detail: "DoD fast path diverged from scalar reference",
                });
            }
        }
    }
    let fast_enc_ns = (t.elapsed().as_nanos().max(1) as u64 / iters).max(1);

    let t = Instant::now();
    for _ in 0..iterations {
        for (enc, orig) in dod_encoded.iter().zip(ts_blocks.iter()) {
            black_box(decode_dod_scalar(
                TsKind::I64,
                black_box(enc),
                orig.len() as u32,
            )?);
        }
    }
    let scalar_dec_ns = (t.elapsed().as_nanos().max(1) as u64 / iters).max(1);

    let t = Instant::now();
    for _ in 0..iterations {
        for (enc, orig) in dod_encoded.iter().zip(ts_blocks.iter()) {
            black_box(decode_dod(TsKind::I64, black_box(enc), orig.len() as u32)?);
        }
    }
    let fast_dec_ns = (t.elapsed().as_nanos().max(1) as u64 / iters).max(1);
    out.push(FastPathComparison {
        name: "dod",
        scalar_encode_ns: scalar_enc_ns,
        fast_encode_ns: fast_enc_ns,
        scalar_decode_ns: scalar_dec_ns,
        fast_decode_ns: fast_dec_ns,
        encode_speedup: (scalar_enc_ns as f64) / (fast_enc_ns as f64),
        decode_speedup: (scalar_dec_ns as f64) / (fast_dec_ns as f64),
    });

    // 2..4. Gorilla, Chimp128, Patas scalar vs fast path (reusable workspace).
    let mut ws = SuffixIndexWorkspace::new();
    for codec in [
        StreamCodecId::Gorilla,
        StreamCodecId::Chimp128,
        StreamCodecId::Patas,
    ] {
        let mut scalar_encoded: Vec<Vec<u8>> = Vec::with_capacity(val_blocks.len());
        let t = Instant::now();
        for iter_idx in 0..iterations {
            if iter_idx == 0 {
                scalar_encoded.clear();
            }
            for vb in &val_blocks {
                let b = match codec {
                    StreamCodecId::Gorilla => encode_gorilla_scalar(black_box(vb))?,
                    StreamCodecId::Chimp128 => encode_chimp128_scalar(black_box(vb))?,
                    StreamCodecId::Patas => encode_patas_scalar(black_box(vb))?,
                };
                let b = black_box(b);
                if iter_idx == 0 {
                    scalar_encoded.push(b);
                }
            }
        }
        let s_enc = (t.elapsed().as_nanos().max(1) as u64 / iters).max(1);

        let t = Instant::now();
        for iter_idx in 0..iterations {
            for (bi, vb) in val_blocks.iter().enumerate() {
                let b = black_box(codec.encode_values_with_workspace(black_box(vb), &mut ws)?);
                if iter_idx == 0 && b != scalar_encoded[bi] {
                    return Err(Error::NonCanonicalEncoding {
                        detail: "float64 codec fast path diverged from scalar reference",
                    });
                }
            }
        }
        let f_enc = (t.elapsed().as_nanos().max(1) as u64 / iters).max(1);

        let t = Instant::now();
        for _ in 0..iterations {
            for (enc, orig) in scalar_encoded.iter().zip(val_blocks.iter()) {
                let dec = match codec {
                    StreamCodecId::Gorilla => {
                        decode_gorilla_scalar(black_box(enc), orig.len() as u32)?
                    }
                    StreamCodecId::Chimp128 => {
                        decode_chimp128_scalar(black_box(enc), orig.len() as u32)?
                    }
                    StreamCodecId::Patas => decode_patas_scalar(black_box(enc), orig.len() as u32)?,
                };
                black_box(dec);
            }
        }
        let s_dec = (t.elapsed().as_nanos().max(1) as u64 / iters).max(1);

        let t = Instant::now();
        for _ in 0..iterations {
            for (enc, orig) in scalar_encoded.iter().zip(val_blocks.iter()) {
                black_box(codec.decode_values_with_workspace(
                    black_box(enc),
                    orig.len() as u32,
                    &mut ws,
                )?);
            }
        }
        let f_dec = (t.elapsed().as_nanos().max(1) as u64 / iters).max(1);

        out.push(FastPathComparison {
            name: codec.as_str(),
            scalar_encode_ns: s_enc,
            fast_encode_ns: f_enc,
            scalar_decode_ns: s_dec,
            fast_decode_ns: f_dec,
            encode_speedup: (s_enc as f64) / (f_enc as f64),
            decode_speedup: (s_dec as f64) / (f_dec as f64),
        });
    }

    // 5. CRC-32C scalar vs Slicing-by-8 over raw sample bytes.
    let mut raw_bytes = Vec::with_capacity(samples.len() * 8);
    for s in &samples {
        raw_bytes.extend_from_slice(&s.value_bits.to_le_bytes());
    }
    let t = Instant::now();
    let mut s_crc = 0u32;
    for _ in 0..iterations {
        s_crc = black_box(crc32c_scalar(black_box(&raw_bytes)));
    }
    let s_crc_ns = (t.elapsed().as_nanos().max(1) as u64 / iters).max(1);

    let t = Instant::now();
    let mut f_crc = 0u32;
    for _ in 0..iterations {
        f_crc = black_box(crc32c(black_box(&raw_bytes)));
    }
    let f_crc_ns = (t.elapsed().as_nanos().max(1) as u64 / iters).max(1);
    if s_crc != f_crc {
        return Err(Error::NonCanonicalEncoding {
            detail: "Slicing-by-8 CRC-32C diverged from scalar reference",
        });
    }
    let crc_speedup = (s_crc_ns as f64) / (f_crc_ns as f64);
    out.push(FastPathComparison {
        name: "crc32c",
        scalar_encode_ns: s_crc_ns,
        fast_encode_ns: f_crc_ns,
        scalar_decode_ns: s_crc_ns,
        fast_decode_ns: f_crc_ns,
        encode_speedup: crc_speedup,
        decode_speedup: crc_speedup,
    });

    Ok(out)
}
