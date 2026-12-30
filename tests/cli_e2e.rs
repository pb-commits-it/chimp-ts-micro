mod support;

use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;

use chimp_ts_micro::{MAX_CLI_INPUT_BYTES, MAX_CLI_LINES};

use support::vectors::*;
use support::{hex_decode, TempDir};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_chimp-ts-micro")
}

// Golden V4 CLI JSON outputs pinned verbatim.
const GOLDEN_V4_INIT_JSON: &str = "{\"command\":\"init\",\"ts_kind\":\"i64\",\"format_version\":1,\"block_capacity\":4,\"max_block_payload_bytes\":2097152,\"file_bytes\":32,\"header_crc32c\":\"0x8a5fe6bc\"}\n";
const GOLDEN_V4_APPEND_JSON: &str = "{\"command\":\"append\",\"blocks_appended\":3,\"samples_appended\":11,\"total_blocks\":3,\"file_bytes\":355}\n";
const GOLDEN_V4_INSPECT_JSON: &str = "{\"command\":\"inspect\",\"file_header\":{\"format_version\":1,\"ts_kind\":\"i64\",\"flags\":0,\"block_capacity\":4,\"max_block_payload_bytes\":2097152,\"header_crc32c\":\"0x8a5fe6bc\"},\"file_bytes\":355,\"block_count\":3,\"blocks\":[{\"block_seq\":0,\"file_offset\":32,\"frame_bytes\":112,\"count\":4,\"block_flags\":0,\"min_ts\":1000,\"max_ts\":1030,\"min_val_bits\":\"0x4024000000000000\",\"max_val_bits\":\"0x4024333333333333\",\"sum_bits\":\"0x4044133333333334\",\"ts_byte_len\":10,\"val_byte_len\":22,\"header_crc32c\":\"0x3ca0ab8c\",\"payload_crc32c\":\"0x03089ae5\",\"block_crc32c\":\"0xe59c5e5a\"},{\"block_seq\":1,\"file_offset\":144,\"frame_bytes\":109,\"count\":4,\"block_flags\":4,\"min_ts\":2000,\"max_ts\":2040,\"min_val_bits\":\"0x8000000000000000\",\"max_val_bits\":\"0x4035000000000000\",\"sum_bits\":\"0x4044c00000000000\",\"ts_byte_len\":11,\"val_byte_len\":18,\"header_crc32c\":\"0x017b26ef\",\"payload_crc32c\":\"0x1221c750\",\"block_crc32c\":\"0x3a9f62a1\"},{\"block_seq\":2,\"file_offset\":253,\"frame_bytes\":102,\"count\":3,\"block_flags\":0,\"min_ts\":3000,\"max_ts\":3120,\"min_val_bits\":\"0x403e000000000000\",\"max_val_bits\":\"0x403e800000000000\",\"sum_bits\":\"0x4056a00000000000\",\"ts_byte_len\":10,\"val_byte_len\":12,\"header_crc32c\":\"0x410e1027\",\"payload_crc32c\":\"0xca958ae1\",\"block_crc32c\":\"0xa53d6a0d\"}]}\n";
const GOLDEN_V4_Q1_JSON: &str = "{\"command\":\"query\",\"ts_kind\":\"i64\",\"start\":2000,\"end\":2040,\"stats\":{\"blocks_total\":3,\"blocks_scanned\":1,\"blocks_pruned\":2,\"payload_bytes_read\":29,\"payload_bytes_skipped\":54,\"samples_decoded\":4,\"samples_returned\":4},\"samples\":[{\"ts\":2000,\"value_bits\":\"0x8000000000000000\",\"value_display\":\"-0.0\"},{\"ts\":2010,\"value_bits\":\"0x0000000000000000\",\"value_display\":\"0.0\"},{\"ts\":2025,\"value_bits\":\"0x4034800000000000\",\"value_display\":\"20.5\"},{\"ts\":2040,\"value_bits\":\"0x4035000000000000\",\"value_display\":\"21\"}]}\n";
const GOLDEN_V4_Q1_TSV: &str = "2000\t0x8000000000000000\t-0.0\n2010\t0x0000000000000000\t0.0\n2025\t0x4034800000000000\t20.5\n2040\t0x4035000000000000\t21\n";
const GOLDEN_V4_Q4_JSON: &str = "{\"command\":\"query\",\"ts_kind\":\"i64\",\"start\":1031,\"end\":1999,\"stats\":{\"blocks_total\":3,\"blocks_scanned\":0,\"blocks_pruned\":3,\"payload_bytes_read\":0,\"payload_bytes_skipped\":83,\"samples_decoded\":0,\"samples_returned\":0},\"samples\":[]}\n";
const GOLDEN_V4_VERIFY_JSON: &str = "{\"command\":\"verify\",\"status\":\"ok\",\"ts_kind\":\"i64\",\"file_bytes\":355,\"blocks_verified\":3,\"samples_verified\":11,\"payload_bytes_verified\":83}\n";

#[test]
fn cli_v4_golden_json_and_determinism() {
    let dir = TempDir::new("cli_v4");
    let store = dir.file("v4.chimpts");
    let input = dir.file("v4.txt");

    // Mix decimal floats and 0x hex bit patterns to build exact V4.
    let input_text = "\
1000 10.0
1010 0x4024333333333333
1020 0x402419999999999a
1030 10.0
2000 -0.0
2010 0.0
2025 20.5
2040 21.0
3000 30.0
3060 30.0
3120 30.5
";
    fs::write(&input, input_text).expect("write input");

    let out_init = Command::new(bin())
        .args(["init", "--file"])
        .arg(&store)
        .args(["--ts-kind", "i64", "--block-capacity", "4"])
        .output()
        .expect("run init");
    assert_eq!(out_init.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out_init.stdout).unwrap(),
        GOLDEN_V4_INIT_JSON
    );

    // Second init on existing file must fail with exit code 2 (O_EXCL).
    let out_init_dup = Command::new(bin())
        .args(["init", "--file"])
        .arg(&store)
        .args(["--ts-kind", "i64", "--block-capacity", "4"])
        .output()
        .expect("run dup init");
    assert_eq!(out_init_dup.status.code(), Some(2));

    let out_append = Command::new(bin())
        .args(["append", "--file"])
        .arg(&store)
        .arg("--input")
        .arg(&input)
        .output()
        .expect("run append");
    assert_eq!(out_append.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out_append.stdout).unwrap(),
        GOLDEN_V4_APPEND_JSON
    );

    // File produced by CLI must equal V4_FULL_FILE_HEX byte-for-byte.
    assert_eq!(fs::read(&store).unwrap(), hex_decode(V4_FULL_FILE_HEX));

    // Golden inspect (run twice to prove byte-for-byte determinism).
    let out_inspect_1 = Command::new(bin())
        .args(["inspect", "--file"])
        .arg(&store)
        .output()
        .expect("run inspect 1");
    let out_inspect_2 = Command::new(bin())
        .args(["inspect", "--file"])
        .arg(&store)
        .output()
        .expect("run inspect 2");
    assert_eq!(out_inspect_1.status.code(), Some(0));
    assert_eq!(out_inspect_1.stdout, out_inspect_2.stdout);
    assert_eq!(
        String::from_utf8(out_inspect_1.stdout).unwrap(),
        GOLDEN_V4_INSPECT_JSON
    );

    // Golden query Q1 JSON & TSV, Q4 JSON.
    let out_q1 = Command::new(bin())
        .args(["query", "--file"])
        .arg(&store)
        .args(["--start", "2000", "--end", "2040"])
        .output()
        .expect("run query Q1");
    assert_eq!(out_q1.status.code(), Some(0));
    assert_eq!(String::from_utf8(out_q1.stdout).unwrap(), GOLDEN_V4_Q1_JSON);

    let out_q1_tsv = Command::new(bin())
        .args(["query", "--file"])
        .arg(&store)
        .args(["--start", "2000", "--end", "2040", "--format", "tsv"])
        .output()
        .expect("run query Q1 tsv");
    assert_eq!(out_q1_tsv.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out_q1_tsv.stdout).unwrap(),
        GOLDEN_V4_Q1_TSV
    );

    let out_q4 = Command::new(bin())
        .args(["query", "--file"])
        .arg(&store)
        .args(["--start", "1031", "--end", "1999"])
        .output()
        .expect("run query Q4");
    assert_eq!(out_q4.status.code(), Some(0));
    assert_eq!(String::from_utf8(out_q4.stdout).unwrap(), GOLDEN_V4_Q4_JSON);

    // Golden verify JSON.
    let out_verify = Command::new(bin())
        .args(["verify", "--file"])
        .arg(&store)
        .output()
        .expect("run verify");
    assert_eq!(out_verify.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out_verify.stdout).unwrap(),
        GOLDEN_V4_VERIFY_JSON
    );
}

#[test]
fn cli_never_emits_nan_or_inf_as_json_numbers() {
    let dir = TempDir::new("cli_specials");
    let store = dir.file("v3b.chimpts");

    let out_init = Command::new(bin())
        .args(["init", "--file"])
        .arg(&store)
        .args(["--ts-kind", "i64", "--block-capacity", "16"])
        .output()
        .expect("init");
    assert_eq!(out_init.status.code(), Some(0));

    let mut stdin_buf = String::new();
    for (&ts, &bits) in V3B_TIMESTAMPS.iter().zip(V3B_VALUES.iter()) {
        stdin_buf.push_str(&format!("{ts} 0x{bits:016x}\n"));
    }

    let mut child = Command::new(bin())
        .args(["append", "--file"])
        .arg(&store)
        .args(["--input", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn append stdin");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin_buf.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));

    let q_out = Command::new(bin())
        .args(["query", "--file"])
        .arg(&store)
        .args(["--start", "100", "--end", "109"])
        .output()
        .expect("query specials");
    assert_eq!(q_out.status.code(), Some(0));
    let json = String::from_utf8(q_out.stdout).unwrap();
    assert!(json.contains("\"value_bits\":\"0x8000000000000000\",\"value_display\":\"-0.0\""));
    assert!(json.contains("\"value_bits\":\"0x7ff0000000000000\",\"value_display\":\"+Inf\""));
    assert!(json.contains("\"value_bits\":\"0xfff0000000000000\",\"value_display\":\"-Inf\""));
    assert!(json.contains("\"value_bits\":\"0x7ff8000000000000\",\"value_display\":\"NaN\""));
    assert!(json.contains("\"value_bits\":\"0xfff8000000001337\",\"value_display\":\"NaN\""));
    assert!(json.contains("\"value_bits\":\"0x7ff0000000000001\",\"value_display\":\"NaN\""));
    // Ensure bare NaN/Infinity never appear unquoted as JSON numbers.
    assert!(!json.contains(":NaN"));
    assert!(!json.contains(":Infinity"));
    assert!(!json.contains(":-Infinity"));
    assert!(!json.contains(":+Inf"));
    assert!(!json.contains(":-Inf"));
}

#[test]
fn cli_exit_codes_0_1_2_and_input_caps() {
    let dir = TempDir::new("cli_exits");
    let v4 = hex_decode(V4_FULL_FILE_HEX);

    // Exit 1: C1 torn tail
    let c1 = dir.file("c1.chimpts");
    fs::write(&c1, &v4[..352]).unwrap();
    let r = Command::new(bin())
        .args(["inspect", "--file"])
        .arg(&c1)
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&r.stderr).contains("committed_offset=253"));

    // Exit 1: C4 header bit-flip
    let c4 = dir.file("c4.chimpts");
    let mut c4_bytes = v4.clone();
    c4_bytes[168] ^= 0x01;
    fs::write(&c4, &c4_bytes).unwrap();
    let r = Command::new(bin())
        .args(["verify", "--file"])
        .arg(&c4)
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(1));

    // Exit 1: C5 payload bit-flip on verify and overlapping query; exit 0 on pruned query!
    let c5 = dir.file("c5.chimpts");
    let mut c5_bytes = v4.clone();
    c5_bytes[227] ^= 0x01;
    fs::write(&c5, &c5_bytes).unwrap();
    assert_eq!(
        Command::new(bin())
            .args(["verify", "--file"])
            .arg(&c5)
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        Command::new(bin())
            .args(["query", "--file"])
            .arg(&c5)
            .args(["--start", "2000", "--end", "2040"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    assert_eq!(
        Command::new(bin())
            .args(["query", "--file"])
            .arg(&c5)
            .args(["--start", "3000", "--end", "3120"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );

    // Exit 2: Q6 inverted query range
    let v4_path = dir.file("v4.chimpts");
    fs::write(&v4_path, &v4).unwrap();
    assert_eq!(
        Command::new(bin())
            .args(["query", "--file"])
            .arg(&v4_path)
            .args(["--start", "5000", "--end", "4000"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );

    // Exit 2: unknown subcommand & missing flags
    assert_eq!(
        Command::new(bin())
            .arg("nope")
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );
    assert_eq!(Command::new(bin()).output().unwrap().status.code(), Some(2));

    // Exit 2: non-monotonic append
    let mut child = Command::new(bin())
        .args(["append", "--file"])
        .arg(&v4_path)
        .args(["--input", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"3120 1.0\n")
        .unwrap();
    assert_eq!(child.wait_with_output().unwrap().status.code(), Some(2));

    // Exit 2: MAX_CLI_INPUT_BYTES exceeded (> 16 MiB via stdin)
    let cap_store = dir.file("cap_bytes.chimpts");
    let cap_init = Command::new(bin())
        .args(["init", "--file"])
        .arg(&cap_store)
        .args(["--ts-kind", "i64"])
        .output()
        .unwrap();
    assert_eq!(cap_init.status.code(), Some(0));
    let mut child = Command::new(bin())
        .args(["append", "--file"])
        .arg(&cap_store)
        .args(["--input", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        let chunk = vec![b' '; 65_536];
        let mut remaining = (MAX_CLI_INPUT_BYTES as usize) + 1;
        while remaining > 0 {
            let take = remaining.min(chunk.len());
            if stdin.write_all(&chunk[..take]).is_err() {
                break;
            }
            remaining -= take;
        }
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("MAX_CLI_INPUT_BYTES"));

    // Exit 2: MAX_CLI_LINES exceeded (1,048,577 lines under 16 MiB)
    let mut child = Command::new(bin())
        .args(["append", "--file"])
        .arg(&cap_store)
        .args(["--input", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        let block = "1 0\n".repeat(4096);
        let mut lines_left = MAX_CLI_LINES + 1;
        while lines_left > 0 {
            let n = lines_left.min(4096);
            let slice = &block[..n * 4];
            if stdin.write_all(slice.as_bytes()).is_err() {
                break;
            }
            lines_left -= n;
        }
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("MAX_CLI_LINES"));
}

#[cfg(unix)]
#[test]
fn cli_handles_non_utf8_argv_paths_and_invalid_args_without_panic() {
    let dir = TempDir::new("non_utf8");

    // 1. Valid non-UTF-8 file path works end-to-end across init/append/inspect/query/verify.
    let mut raw_path = dir.path().as_os_str().as_bytes().to_vec();
    raw_path.extend_from_slice(b"/store-\xff-nonutf8.chimpts");
    let non_utf8_path = OsStr::from_bytes(&raw_path);

    assert_eq!(
        Command::new(bin())
            .arg("init")
            .arg("--file")
            .arg(non_utf8_path)
            .args(["--ts-kind", "i64", "--block-capacity", "4"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );

    let mut child = Command::new(bin())
        .arg("append")
        .arg("--file")
        .arg(non_utf8_path)
        .args(["--input", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"-10 -0.0\n20 42.5\n")
        .unwrap();
    assert_eq!(child.wait_with_output().unwrap().status.code(), Some(0));

    let inspect_out = Command::new(bin())
        .arg("inspect")
        .arg("--file")
        .arg(non_utf8_path)
        .output()
        .unwrap();
    assert_eq!(inspect_out.status.code(), Some(0));
    assert!(std::str::from_utf8(&inspect_out.stdout).is_ok());

    let verify_out = Command::new(bin())
        .arg("verify")
        .arg("--file")
        .arg(non_utf8_path)
        .output()
        .unwrap();
    assert_eq!(verify_out.status.code(), Some(0));
    assert!(std::str::from_utf8(&verify_out.stdout).is_ok());

    // Negative --start / --end on non-UTF-8 path works cleanly.
    let q_neg = Command::new(bin())
        .arg("query")
        .arg("--file")
        .arg(non_utf8_path)
        .args(["--start", "-10", "--end", "20"])
        .output()
        .unwrap();
    assert_eq!(q_neg.status.code(), Some(0));
    let q_neg_str = String::from_utf8(q_neg.stdout).unwrap();
    assert!(q_neg_str.contains("\"ts\":-10,\"value_bits\":\"0x8000000000000000\""));

    // 2. Non-UTF-8 subcommand or flag exits cleanly with code 2 (zero panic!).
    let bad_subcmd = OsStr::from_bytes(b"\xffbad");
    let out = Command::new(bin()).arg(bad_subcmd).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(!out.stderr.is_empty());

    // 3. U64 CLI round-trip straddling 2^63.
    let u64_store = dir.file("u64.chimpts");
    assert_eq!(
        Command::new(bin())
            .args(["init", "--file"])
            .arg(&u64_store)
            .args(["--ts-kind", "u64", "--block-capacity", "3"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    let mut u64_in = String::new();
    for s in v7_u64_straddling_2_63_samples() {
        u64_in.push_str(&format!("{} 0x{:016x}\n", s.ts, s.value_bits));
    }
    let mut child = Command::new(bin())
        .args(["append", "--file"])
        .arg(&u64_store)
        .args(["--input", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(u64_in.as_bytes())
        .unwrap();
    assert_eq!(child.wait_with_output().unwrap().status.code(), Some(0));
    let u64_q = Command::new(bin())
        .args(["query", "--file"])
        .arg(&u64_store)
        .args([
            "--start",
            &(U64_HALF - 200).to_string(),
            "--end",
            &(U64_HALF + 10).to_string(),
        ])
        .output()
        .unwrap();
    assert_eq!(u64_q.status.code(), Some(0));
    let u64_q_str = String::from_utf8(u64_q.stdout).unwrap();
    assert!(u64_q_str.contains("\"samples_returned\":5"));
    assert!(u64_q_str.contains("\"ts\":9223372036854775808,\"value_bits\":\"0x8000000000000000\""));
}
