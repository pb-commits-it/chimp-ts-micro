#![allow(dead_code)]

use chimp_ts_micro::{SampleBits, Timestamp};

/// Pinned SHA-256 of `tests/fixtures.json`.
pub const FIXTURES_JSON_SHA256: &str =
    "8bcd5faa1f8a294561bb95dfd96fca99487407365e602510c0b9fe7e7538ae45";

// --- V1: Gorilla Delta-of-Delta I64 all 6 tiers (T0..T5) ---
pub const V1_TIMESTAMPS: [i64; 9] = [-1000, -990, -980, -975, -907, -775, -343, 5089, 3000010521];
pub const V1_EXPECTED_HEX: &str = "fffffffffffffc180a5ee7f881c259e00001388f8000000059682f0000";

// --- V2: Gorilla Delta-of-Delta U64 above i64::MAX + negative tier boundaries ---
pub const V2_TIMESTAMPS: [u64; 7] = [
    9223372036854775808,
    9223372036854776808,
    9223372036854777744,
    9223372036854778615,
    9223372036854779230,
    9223372036854779588,
    9223372036854782042,
];
pub const V2_EXPECTED_HEX: &str = "8000000000000000e807a06dfe80777ff8000020c0";

// --- V3a: Chimp128 all four cases (11, 10, 00, 01) ---
pub const V3A_VALUES: [u64; 5] = [
    0x4024_0000_0000_0000,
    0x4024_3333_3333_3333,
    0x4024_1999_9999_999a,
    0x4024_0000_0000_0000,
    0x4024_4000_0000_0000,
];
pub const V3A_EXPECTED_HEX: &str = "4024000000000000e6666666666675555555555520041b09";

// --- V3b: IEEE-754 special bit patterns ---
pub const V3B_TIMESTAMPS: [i64; 10] = [100, 101, 102, 103, 104, 105, 106, 107, 108, 109];
pub const V3B_VALUES: [u64; 10] = [
    0x0000_0000_0000_0000, // +0.0
    0x8000_0000_0000_0000, // -0.0
    0x0000_0000_0000_0000, // +0.0
    0x0000_0000_0000_0001, // min +subnormal
    0x8000_0000_0000_0001, // min -subnormal
    0x7ff0_0000_0000_0000, // +Inf
    0xfff0_0000_0000_0000, // -Inf
    0x7ff8_0000_0000_0000, // canonical qNaN
    0xfff8_0000_0000_1337, // negative payload qNaN
    0x7ff0_0000_0000_0001, // signaling payload sNaN
];
pub const V3B_EXPECTED_VAL_HEX: &str =
    "0000000000000000400068100fe00000000028300d040c7ff428068606c0071000000000000266e84067ff80";

// --- V3c: single -0.0 block ---
pub const V3C_TS: i64 = 500;
pub const V3C_VAL: u64 = 0x8000_0000_0000_0000;
pub const V3C_EXPECTED_TS_HEX: &str = "00000000000001f4";
pub const V3C_EXPECTED_VAL_HEX: &str = "8000000000000000";

// --- V3d: ring window boundary (distance 128 vs 129; value-stream CRC only) ---
pub fn v3d_dist128_values() -> Vec<u64> {
    let mut v = Vec::with_capacity(129);
    v.push(0x4024_0000_0000_0000);
    for i in 1..=127u64 {
        v.push(0x4024_0000_0000_0001 + (i - 1));
    }
    v.push(0x4024_0000_0000_0000);
    v
}

pub fn v3d_dist129_values() -> Vec<u64> {
    let mut v = Vec::with_capacity(130);
    v.push(0x4024_0000_0000_0000);
    for i in 1..=128u64 {
        v.push(0x4024_0000_0000_0001 + (i - 1));
    }
    v.push(0x4024_0000_0000_0000);
    v
}

pub const V3D_DIST128_BYTE_LEN: usize = 677;
pub const V3D_DIST128_VAL_CRC32C: u32 = 0x303c_3747;
pub const V3D_DIST129_BYTE_LEN: usize = 686;
pub const V3D_DIST129_VAL_CRC32C: u32 = 0x741e_0e4c;

// --- V4: 355-byte 3-block store file ---
pub const V4_FILE_HEADER_HEX: &str =
    "4348494d505453310100000004000000000020000000000000000000bce65f8a";
pub const V4_FULL_FILE_HEX: &str = "4348494d505453310100000004000000000020000000000000000000bce65f8a424c4b31000000000400000000000000e80300000000000006040000000000000000000000002440333333333333244034333333331344400a000000160000008caba03ce59a080300000000000003e80a004024000000000000e666666666667555555555552000454e44315a5e9ce5424c4b31010000000400000004000000d007000000000000f807000000000000000000000000008000000000000035400000000000c044400b00000012000000ef267b0150c7211200000000000007d00a82808000000000000000400068108a01a5048518454e4431a1629f3a424c4b31020000000300000000000000b80b000000000000300c0000000000000000000000003e400000000000803e400000000000a056400a0000000c00000027100e41e18a95ca0000000000000bb83c00403e00000000000000205830454e44310d6a3da5";
pub const V4_TOTAL_BYTES: usize = 355;
pub const V4_FULL_FILE_CRC32C: u32 = 0x0a6c_577a;
pub const V4_FILE_HEADER_CRC32C: u32 = 0x8a5f_e6bc;

pub fn v4_block0_samples() -> Vec<SampleBits> {
    vec![
        SampleBits {
            ts: Timestamp::I64(1000),
            value_bits: 0x4024_0000_0000_0000,
        },
        SampleBits {
            ts: Timestamp::I64(1010),
            value_bits: 0x4024_3333_3333_3333,
        },
        SampleBits {
            ts: Timestamp::I64(1020),
            value_bits: 0x4024_1999_9999_999a,
        },
        SampleBits {
            ts: Timestamp::I64(1030),
            value_bits: 0x4024_0000_0000_0000,
        },
    ]
}

pub fn v4_block1_samples() -> Vec<SampleBits> {
    vec![
        SampleBits {
            ts: Timestamp::I64(2000),
            value_bits: 0x8000_0000_0000_0000,
        },
        SampleBits {
            ts: Timestamp::I64(2010),
            value_bits: 0x0000_0000_0000_0000,
        },
        SampleBits {
            ts: Timestamp::I64(2025),
            value_bits: 0x4034_8000_0000_0000,
        },
        SampleBits {
            ts: Timestamp::I64(2040),
            value_bits: 0x4035_0000_0000_0000,
        },
    ]
}

pub fn v4_block2_samples() -> Vec<SampleBits> {
    vec![
        SampleBits {
            ts: Timestamp::I64(3000),
            value_bits: 0x403e_0000_0000_0000,
        },
        SampleBits {
            ts: Timestamp::I64(3060),
            value_bits: 0x403e_0000_0000_0000,
        },
        SampleBits {
            ts: Timestamp::I64(3120),
            value_bits: 0x403e_8000_0000_0000,
        },
    ]
}

pub fn v4_all_samples() -> Vec<SampleBits> {
    let mut all = v4_block0_samples();
    all.extend(v4_block1_samples());
    all.extend(v4_block2_samples());
    all
}

// --- Negative & corruption hex vectors from fixtures.json ---
pub const C3_APPEND_HEX: &str = "424c4b31030000000100000000000000ff";
pub const C11A_RAW_HEX: &str = "00000000000003e80a8000";
pub const C11B_RAW_HEX: &str = "00000000000003e80a01";
pub const C12_RAW_HEX: &str = "40240000000000000280";
pub const C13_RAW_HEADER_HEX: &str = "424c4b31000000000100000000000000e803000000000000e80300000000000000000000000024400000000000002440000000000000244080841e000800000005e500ce00000000";
pub const C14_RAW_HEX: &str = "7ffffffffffffffa0a";

// --- V6: I64 blocks strictly below zero, straddling zero, and above zero ---
pub fn v6_i64_negative_and_straddling_samples() -> Vec<SampleBits> {
    vec![
        // Block 0: [-300, -250, -200]
        SampleBits {
            ts: Timestamp::I64(-300),
            value_bits: 1.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(-250),
            value_bits: (-2.5f64).to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(-200),
            value_bits: 0x8000_0000_0000_0000, // -0.0
        },
        // Block 1: [-100, -50, 5] (straddles zero)
        SampleBits {
            ts: Timestamp::I64(-100),
            value_bits: 3.25f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(-50),
            value_bits: 4.5f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(5),
            value_bits: 5.75f64.to_bits(),
        },
        // Block 2: [100, 200, 300]
        SampleBits {
            ts: Timestamp::I64(100),
            value_bits: 10.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(200),
            value_bits: 20.0f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::I64(300),
            value_bits: 30.0f64.to_bits(),
        },
    ]
}

// --- V7: U64 blocks straddling 2^63 ---
pub const U64_HALF: u64 = 1u64 << 63;

pub fn v7_u64_straddling_2_63_samples() -> Vec<SampleBits> {
    vec![
        // Block 0: strictly below 2^63
        SampleBits {
            ts: Timestamp::U64(U64_HALF - 300),
            value_bits: 1.5f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::U64(U64_HALF - 200),
            value_bits: 2.5f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::U64(U64_HALF - 100),
            value_bits: 3.5f64.to_bits(),
        },
        // Block 1: straddling 2^63
        SampleBits {
            ts: Timestamp::U64(U64_HALF - 10),
            value_bits: 4.5f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::U64(U64_HALF),
            value_bits: 0x8000_0000_0000_0000, // -0.0
        },
        SampleBits {
            ts: Timestamp::U64(U64_HALF + 10),
            value_bits: 6.5f64.to_bits(),
        },
        // Block 2: strictly above 2^63
        SampleBits {
            ts: Timestamp::U64(U64_HALF + 100),
            value_bits: 7.5f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::U64(U64_HALF + 200),
            value_bits: 8.5f64.to_bits(),
        },
        SampleBits {
            ts: Timestamp::U64(U64_HALF + 300),
            value_bits: 9.5f64.to_bits(),
        },
    ]
}
