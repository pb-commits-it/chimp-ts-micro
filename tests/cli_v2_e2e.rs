#![forbid(unsafe_code)]

mod support;

use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::process::{Command, Stdio};

#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;

use chimp_ts_micro::{MAX_STREAM_BYTES, MIN_STREAM_BYTES};

use support::vectors::*;
use support::{hex_decode, TempDir};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_chimp-ts-micro")
}

fn sample_text_lines() -> String {
    let mut s = String::new();
    for (&ts, &bits) in V3B_TIMESTAMPS.iter().zip(V3B_VALUES.iter()) {
        s.push_str(&format!("{ts} 0x{bits:016x}\n"));
    }
    s
}

#[test]
fn cli_compress_inspect_verify_decompress_all_three_codecs() {
    let dir = TempDir::new("cli_v2_codecs");
    let in_file = dir.file("specials.txt");
    fs::write(&in_file, sample_text_lines()).unwrap();

    for codec in ["chimp128", "gorilla", "patas"] {
        let out_stream = dir.file(&format!("out_{codec}.chimpsf"));
        let dec_file = dir.file(&format!("dec_{codec}.tsv"));

        let c = Command::new(bin())
            .args(["compress", "--input"])
            .arg(&in_file)
            .arg("--output")
            .arg(&out_stream)
            .args([
                "--ts-kind",
                "i64",
                "--codec",
                codec,
                "--block-capacity",
                "4",
            ])
            .output()
            .unwrap();
        assert_eq!(c.status.code(), Some(0), "compress {codec}: {:?}", c.stderr);
        let c_json = String::from_utf8(c.stdout).unwrap();
        assert!(c_json.contains("\"command\":\"compress\""));
        assert!(c_json.contains(&format!("\"codec\":\"{codec}\"")));
        assert!(c_json.contains("\"samples_written\":10"));

        let ins = Command::new(bin())
            .args(["inspect", "--file"])
            .arg(&out_stream)
            .output()
            .unwrap();
        assert_eq!(ins.status.code(), Some(0));
        let ins_json = String::from_utf8(ins.stdout).unwrap();
        assert!(ins_json.contains("\"format\":\"chimpsf2\""));
        assert!(ins_json.contains(&format!("\"codec\":\"{codec}\"")));
        assert!(ins_json.contains("\"block_count\":3"));

        let ver = Command::new(bin())
            .args(["verify", "--file"])
            .arg(&out_stream)
            .output()
            .unwrap();
        assert_eq!(ver.status.code(), Some(0));
        let ver_json = String::from_utf8(ver.stdout).unwrap();
        assert!(ver_json.contains("\"status\":\"ok\""));
        assert!(ver_json.contains("\"samples_verified\":10"));

        let dec = Command::new(bin())
            .args(["decompress", "--input"])
            .arg(&out_stream)
            .arg("--output")
            .arg(&dec_file)
            .args(["--format", "tsv"])
            .output()
            .unwrap();
        assert_eq!(dec.status.code(), Some(0));
        let tsv = fs::read_to_string(&dec_file).unwrap();
        let lines: Vec<&str> = tsv.lines().collect();
        assert_eq!(lines.len(), 10);
        assert!(lines[1].contains("0x8000000000000000\t-0.0"));
        assert!(lines[8].contains("0xfff8000000001337\tNaN"));
        assert!(lines[9].contains("0x7ff0000000000001\tNaN"));
    }
}

#[test]
fn cli_pipe_stdin_to_stdout_compress_and_decompress() {
    let text = sample_text_lines();

    // 1. compress --input - --output - produces pure binary CHIMPSF2 bytes on stdout.
    let mut c = Command::new(bin())
        .args([
            "compress",
            "--input",
            "-",
            "--output",
            "-",
            "--ts-kind",
            "i64",
            "--codec",
            "patas",
            "--block-capacity",
            "4",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
    let c_out = c.wait_with_output().unwrap();
    assert_eq!(c_out.status.code(), Some(0));
    assert!(c_out.stdout.starts_with(b"CHIMPSF2"));

    // 2. Pipe binary bytes into decompress --input - --output - --format json.
    let mut d = Command::new(bin())
        .args([
            "decompress",
            "--input",
            "-",
            "--output",
            "-",
            "--format",
            "json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    d.stdin.take().unwrap().write_all(&c_out.stdout).unwrap();
    let d_out = d.wait_with_output().unwrap();
    assert_eq!(d_out.status.code(), Some(0));
    let json = String::from_utf8(d_out.stdout).unwrap();
    assert!(json.contains("\"samples_returned\":10"));
    assert!(json.contains("\"value_bits\":\"0x8000000000000000\",\"value_display\":\"-0.0\""));
    assert!(!json.contains(":NaN"));
    assert!(!json.contains(":Infinity"));

    // 3. Truncated stdin pipe must exit with code 1 (TruncatedStream), NOT exit 2!
    let mut d_trunc = Command::new(bin())
        .args([
            "decompress",
            "--input",
            "-",
            "--output",
            "-",
            "--format",
            "json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let half = c_out.stdout.len() / 2;
    d_trunc
        .stdin
        .take()
        .unwrap()
        .write_all(&c_out.stdout[..half])
        .unwrap();
    let trunc_out = d_trunc.wait_with_output().unwrap();
    assert_eq!(trunc_out.status.code(), Some(1));
    assert!(
        trunc_out.stdout.is_empty(),
        "json format to stdout must emit zero partial output on truncated stream"
    );
}

#[test]
fn cli_decompress_and_query_range_pruned_and_formats() {
    let dir = TempDir::new("cli_v2_range");
    let in_file = dir.file("v4.txt");
    let stream_file = dir.file("v4.chimpsf");

    let mut raw_text = String::new();
    for s in v4_all_samples() {
        raw_text.push_str(&format!("{} 0x{:016x}\n", s.ts, s.value_bits));
    }
    fs::write(&in_file, &raw_text).unwrap();

    assert_eq!(
        Command::new(bin())
            .args(["compress", "--input"])
            .arg(&in_file)
            .arg("--output")
            .arg(&stream_file)
            .args([
                "--ts-kind",
                "i64",
                "--codec",
                "gorilla",
                "--block-capacity",
                "4"
            ])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );

    // query JSON includes stats + aggregate + samples with 2 blocks pruned!
    let q = Command::new(bin())
        .args(["query", "--file"])
        .arg(&stream_file)
        .args(["--start", "2000", "--end", "2040", "--format", "json"])
        .output()
        .unwrap();
    assert_eq!(q.status.code(), Some(0));
    let q_json = String::from_utf8(q.stdout).unwrap();
    assert!(q_json.contains("\"format\":\"chimpsf2\""));
    assert!(q_json.contains("\"blocks_pruned\":2"));
    assert!(q_json.contains("\"samples_returned\":4"));
    assert!(q_json.contains("\"blocks_metadata_only\":1"));

    // decompress --format jsonl with --start / --end range.
    let d_jsonl = Command::new(bin())
        .args(["decompress", "--input"])
        .arg(&stream_file)
        .args([
            "--output", "-", "--format", "jsonl", "--start", "2000", "--end", "2040",
        ])
        .output()
        .unwrap();
    assert_eq!(d_jsonl.status.code(), Some(0));
    let jsonl = String::from_utf8(d_jsonl.stdout).unwrap();
    assert_eq!(jsonl.lines().count(), 4);
    assert!(jsonl
        .contains("\"ts\":2000,\"value_bits\":\"0x8000000000000000\",\"value_display\":\"-0.0\""));

    // decompress --format tsv with --start / --end range.
    let d_tsv = Command::new(bin())
        .args(["decompress", "--input"])
        .arg(&stream_file)
        .args([
            "--output", "-", "--format", "tsv", "--start", "2000", "--end", "2040",
        ])
        .output()
        .unwrap();
    assert_eq!(d_tsv.status.code(), Some(0));
    let tsv = String::from_utf8(d_tsv.stdout).unwrap();
    assert_eq!(tsv.lines().count(), 4);
}

#[test]
fn cli_anti_dos_input_line_stream_and_output_sample_caps_exit_2() {
    let dir = TempDir::new("cli_v2_caps");
    let out_file = dir.file("should_not_exist.chimpsf");

    // 1. --max-input-bytes exceeded -> exit 2, zero output file left behind.
    let mut c = Command::new(bin())
        .args(["compress", "--input", "-", "--output"])
        .arg(&out_file)
        .args(["--ts-kind", "i64", "--max-input-bytes", "16"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin
        .take()
        .unwrap()
        .write_all(b"1000 1.0\n1001 2.0\n1002 3.0\n")
        .unwrap();
    let r = c.wait_with_output().unwrap();
    assert_eq!(r.status.code(), Some(2));
    assert!(!out_file.exists());

    // 2. --max-lines exceeded -> exit 2, zero output file left behind.
    let mut c = Command::new(bin())
        .args(["compress", "--input", "-", "--output"])
        .arg(&out_file)
        .args(["--ts-kind", "i64", "--max-lines", "2"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin
        .take()
        .unwrap()
        .write_all(b"1 1.0\n2 2.0\n3 3.0\n")
        .unwrap();
    let r = c.wait_with_output().unwrap();
    assert_eq!(r.status.code(), Some(2));
    assert!(!out_file.exists());

    // 3. MAX_CLI_LINE_BYTES (4096 B) exceeded -> exit 2.
    let mut c = Command::new(bin())
        .args(["compress", "--input", "-", "--output"])
        .arg(&out_file)
        .args(["--ts-kind", "i64"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let long_line = format!("1 {}\n", "0".repeat(5_000));
    c.stdin
        .take()
        .unwrap()
        .write_all(long_line.as_bytes())
        .unwrap();
    let r = c.wait_with_output().unwrap();
    assert_eq!(r.status.code(), Some(2));
    assert!(!out_file.exists());

    // Build a valid 10-sample stream to test decompress caps.
    let valid_stream = dir.file("valid.chimpsf");
    let in_file = dir.file("in.txt");
    fs::write(&in_file, sample_text_lines()).unwrap();
    assert_eq!(
        Command::new(bin())
            .args(["compress", "--input"])
            .arg(&in_file)
            .arg("--output")
            .arg(&valid_stream)
            .args(["--ts-kind", "i64", "--block-capacity", "4"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );

    // 4. --max-stream-bytes cap exceeded on valid stream -> exit 2, zero partial output file.
    let dec_out = dir.file("dec_never.tsv");
    let r = Command::new(bin())
        .args(["decompress", "--input"])
        .arg(&valid_stream)
        .arg("--output")
        .arg(&dec_out)
        .args(["--max-stream-bytes", "84"])
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(2));
    assert!(!dec_out.exists());

    // 5. --max-output-samples exceeded -> exit 2, zero partial output file.
    let r = Command::new(bin())
        .args(["decompress", "--input"])
        .arg(&valid_stream)
        .arg("--output")
        .arg(&dec_out)
        .args(["--max-output-samples", "5"])
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(2));
    assert!(!dec_out.exists());

    // 6. Ceiling and zero rejections (never silently clamped) -> exit 2.
    for bad_args in [
        vec![
            "decompress",
            "--input",
            "-",
            "--output",
            "-",
            "--max-stream-bytes",
            &(MAX_STREAM_BYTES + 1).to_string(),
        ],
        vec![
            "decompress",
            "--input",
            "-",
            "--output",
            "-",
            "--max-stream-bytes",
            &(MIN_STREAM_BYTES - 1).to_string(),
        ],
        vec![
            "decompress",
            "--input",
            "-",
            "--output",
            "-",
            "--max-output-samples",
            "0",
        ],
        vec![
            "compress",
            "--input",
            "-",
            "--output",
            "-",
            "--ts-kind",
            "i64",
            "--max-input-bytes",
            "0",
        ],
        vec![
            "compress",
            "--input",
            "-",
            "--output",
            "-",
            "--ts-kind",
            "i64",
            "--max-lines",
            "0",
        ],
    ] {
        let r = Command::new(bin()).args(&bad_args).output().unwrap();
        assert_eq!(r.status.code(), Some(2), "expected exit 2 for {bad_args:?}");
    }
}

#[test]
fn cli_corrupted_stream_header_payload_index_footer_exit_1() {
    let dir = TempDir::new("cli_v2_corrupt");
    let in_file = dir.file("in.txt");
    let good = dir.file("good.chimpsf");
    fs::write(&in_file, sample_text_lines()).unwrap();
    assert_eq!(
        Command::new(bin())
            .args(["compress", "--input"])
            .arg(&in_file)
            .arg("--output")
            .arg(&good)
            .args(["--ts-kind", "i64", "--block-capacity", "4"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    let raw = fs::read(&good).unwrap();
    let len = raw.len();

    // Flip header, block payload, index, and footer bytes and verify exit 1 + zero corrupt output file!
    for (label, pos) in [
        ("header", 12usize),
        ("payload", 32 + 72 + 2),
        ("index", len - 40),
        ("footer", len - 1),
    ] {
        let mut bad = raw.clone();
        bad[pos] ^= 0x01;
        let bad_path = dir.file(&format!("bad_{label}.chimpsf"));
        let dec_path = dir.file(&format!("dec_{label}.tsv"));
        fs::write(&bad_path, &bad).unwrap();

        let v = Command::new(bin())
            .args(["verify", "--file"])
            .arg(&bad_path)
            .output()
            .unwrap();
        assert_eq!(v.status.code(), Some(1), "verify {label} must exit 1");

        let d = Command::new(bin())
            .args(["decompress", "--input"])
            .arg(&bad_path)
            .arg("--output")
            .arg(&dec_path)
            .output()
            .unwrap();
        assert_eq!(d.status.code(), Some(1), "decompress {label} must exit 1");
        assert!(
            !dec_path.exists(),
            "decompress {label} must leave zero partial output file behind"
        );
    }
}

#[test]
fn cli_compress_no_clobber_hard_link_overwrite_and_non_utf8_paths() {
    let dir = TempDir::new("cli_v2_noclobber");
    let in_file = dir.file("in.txt");
    let out_file = dir.file("out.chimpsf");
    fs::write(&in_file, "1 10.0\n2 20.0\n").unwrap();

    // First compress succeeds.
    let r1 = Command::new(bin())
        .args(["compress", "--input"])
        .arg(&in_file)
        .arg("--output")
        .arg(&out_file)
        .args(["--ts-kind", "i64"])
        .output()
        .unwrap();
    assert_eq!(r1.status.code(), Some(0));
    let original_bytes = fs::read(&out_file).unwrap();

    // Second compress without --overwrite refuses to clobber (exit 2) and preserves original bytes.
    let r2 = Command::new(bin())
        .args(["compress", "--input"])
        .arg(&in_file)
        .arg("--output")
        .arg(&out_file)
        .args(["--ts-kind", "i64", "--codec", "gorilla"])
        .output()
        .unwrap();
    assert_eq!(r2.status.code(), Some(2));
    assert_eq!(fs::read(&out_file).unwrap(), original_bytes);

    // Third compress with --overwrite atomically replaces file.
    let r3 = Command::new(bin())
        .args(["compress", "--input"])
        .arg(&in_file)
        .arg("--output")
        .arg(&out_file)
        .args(["--ts-kind", "i64", "--codec", "gorilla", "--overwrite"])
        .output()
        .unwrap();
    assert_eq!(r3.status.code(), Some(0));
    assert_ne!(fs::read(&out_file).unwrap(), original_bytes);

    // No stray .chimp-tmp-* files left in directory.
    for entry in fs::read_dir(dir.path()).unwrap() {
        let name = entry.unwrap().file_name();
        assert!(
            !name.to_string_lossy().starts_with(".chimp-tmp-"),
            "temp file leaked: {name:?}"
        );
    }

    // Non-UTF-8 paths work end-to-end on Unix.
    #[cfg(unix)]
    {
        let mut raw_path = dir.path().as_os_str().as_bytes().to_vec();
        raw_path.extend_from_slice(b"/stream-\xff-v2.chimpsf");
        let non_utf8_stream = OsStr::from_bytes(&raw_path);

        assert_eq!(
            Command::new(bin())
                .args(["compress", "--input"])
                .arg(&in_file)
                .arg("--output")
                .arg(non_utf8_stream)
                .args(["--ts-kind", "i64", "--codec", "patas"])
                .output()
                .unwrap()
                .status
                .code(),
            Some(0)
        );
        assert_eq!(
            Command::new(bin())
                .args(["verify", "--file"])
                .arg(non_utf8_stream)
                .output()
                .unwrap()
                .status
                .code(),
            Some(0)
        );
    }
}

#[test]
fn cli_benchmark_json_and_table_deterministic_schema() {
    let out_json = Command::new(bin())
        .args([
            "benchmark",
            "--datasets",
            "steady_telemetry,step_quantized_sensor",
            "--samples",
            "512",
            "--block-capacity",
            "64",
            "--iterations",
            "1",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_json.status.code(), Some(0));
    let json = String::from_utf8(out_json.stdout).unwrap();
    assert!(json.contains("\"command\":\"benchmark\""));
    assert!(json.contains("\"dataset\":\"steady_telemetry\""));
    assert!(json.contains("\"dataset\":\"step_quantized_sensor\""));
    assert!(json.contains("\"codec\":\"gorilla\""));
    assert!(json.contains("\"codec\":\"chimp128\""));
    assert!(json.contains("\"codec\":\"patas\""));
    assert!(json.contains("\"fast_path\":["));
    assert!(json.contains("\"name\":\"crc32c\""));
    assert!(!json.contains(":NaN"));
    assert!(!json.contains(":Infinity"));

    let out_table = Command::new(bin())
        .args([
            "benchmark",
            "--datasets",
            "steady_telemetry",
            "--samples",
            "256",
            "--block-capacity",
            "64",
            "--iterations",
            "1",
            "--format",
            "table",
        ])
        .output()
        .unwrap();
    assert_eq!(out_table.status.code(), Some(0));
    let table = String::from_utf8(out_table.stdout).unwrap();
    assert!(table.contains("steady_telemetry"));
    assert!(table.contains("chimp128"));
    assert!(table.contains("Fast-Path vs Scalar Comparison"));
}

#[test]
fn cli_v1_and_v2_auto_detection_disambiguation() {
    let dir = TempDir::new("cli_v1_v2_detect");

    // 1. v1 CHIMPTS1 file detected cleanly with v0.1 JSON schema.
    let v1_path = dir.file("v4.chimpts");
    fs::write(&v1_path, hex_decode(V4_FULL_FILE_HEX)).unwrap();
    let v1_ins = Command::new(bin())
        .args(["inspect", "--file"])
        .arg(&v1_path)
        .output()
        .unwrap();
    assert_eq!(v1_ins.status.code(), Some(0));
    let v1_str = String::from_utf8(v1_ins.stdout).unwrap();
    assert!(v1_str.contains("\"file_header\":{"));
    assert!(!v1_str.contains("\"format\":\"chimpsf2\""));

    // 2. v2 CHIMPSF2 file detected cleanly with chimpsf2 schema.
    let in_file = dir.file("in.txt");
    let v2_path = dir.file("v2.chimpsf");
    fs::write(&in_file, "10 1.5\n20 2.5\n").unwrap();
    assert_eq!(
        Command::new(bin())
            .args(["compress", "--input"])
            .arg(&in_file)
            .arg("--output")
            .arg(&v2_path)
            .args(["--ts-kind", "i64"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    let v2_ins = Command::new(bin())
        .args(["inspect", "--file"])
        .arg(&v2_path)
        .output()
        .unwrap();
    assert_eq!(v2_ins.status.code(), Some(0));
    let v2_str = String::from_utf8(v2_ins.stdout).unwrap();
    assert!(v2_str.contains("\"format\":\"chimpsf2\""));

    // 3. Regular file shorter than 8 bytes returns exit 1 TruncatedHeader (matches v0.1!).
    for len in [0usize, 1, 4, 7] {
        let short = dir.file(&format!("short_{len}.bin"));
        fs::write(&short, vec![b'C'; len]).unwrap();
        for cmd in ["inspect", "verify"] {
            let r = Command::new(bin())
                .args([cmd, "--file"])
                .arg(&short)
                .output()
                .unwrap();
            assert_eq!(r.status.code(), Some(1), "{cmd} on {len}B file must exit 1");
            assert!(String::from_utf8_lossy(&r.stderr).contains("truncated file header"));
        }
    }
}

#[test]
fn cli_broken_pipe_no_panic_and_exact_exit_codes() {
    let dir = TempDir::new("cli_v2_epipe");
    let in_file = dir.file("big.txt");
    let stream_file = dir.file("big.chimpsf");

    // Create a large enough input (~400 KB) so stdout writes overflow the OS pipe buffer (~64 KiB).
    let mut big_text = String::with_capacity(600_000);
    for i in 0..25_000i64 {
        big_text.push_str(&format!(
            "{} 0x{:016x}\n",
            1_000 + i * 10,
            (i as f64 * 0.125).to_bits()
        ));
    }
    fs::write(&in_file, &big_text).unwrap();

    assert_eq!(
        Command::new(bin())
            .args(["compress", "--input"])
            .arg(&in_file)
            .arg("--output")
            .arg(&stream_file)
            .args([
                "--ts-kind",
                "i64",
                "--codec",
                "chimp128",
                "--block-capacity",
                "64"
            ])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );

    // 1. query -> closed read end => exit 0, zero panic!
    let mut q_child = Command::new(bin())
        .args(["query", "--file"])
        .arg(&stream_file)
        .args(["--start", "1000", "--end", "9999999", "--format", "tsv"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut out = q_child.stdout.take().unwrap();
        let mut one = [0u8; 16];
        let _ = out.read(&mut one);
        // Drop stdout immediately to trigger EPIPE!
    }
    let q_res = q_child.wait_with_output().unwrap();
    let q_err = String::from_utf8_lossy(&q_res.stderr);
    assert_ne!(q_res.status.code(), Some(101));
    assert!(!q_err.contains("panicked at"), "query panicked: {q_err}");
    assert_eq!(q_res.status.code(), Some(0));

    // 2. decompress --output - -> closed read end => exit 0, zero panic!
    let mut d_child = Command::new(bin())
        .args(["decompress", "--input"])
        .arg(&stream_file)
        .args(["--output", "-", "--format", "tsv"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut out = d_child.stdout.take().unwrap();
        let mut one = [0u8; 16];
        let _ = out.read(&mut one);
    }
    let d_res = d_child.wait_with_output().unwrap();
    let d_err = String::from_utf8_lossy(&d_res.stderr);
    assert_ne!(d_res.status.code(), Some(101));
    assert!(
        !d_err.contains("panicked at"),
        "decompress panicked: {d_err}"
    );
    assert_eq!(d_res.status.code(), Some(0));

    // 3. compress --output - -> closed read end => exit 2 (never report 0 for truncated binary!), zero panic!
    let big_high_entropy = dir.file("big_hi.txt");
    let mut hi_text = String::with_capacity(900_000);
    let mut st = 0x1234_5678_9ABC_DEF0u64;
    for i in 0..30_000i64 {
        st = st.wrapping_mul(6364136223846793005).wrapping_add(1);
        hi_text.push_str(&format!("{} 0x{st:016x}\n", 1_000 + i));
    }
    fs::write(&big_high_entropy, &hi_text).unwrap();

    let mut c_child = Command::new(bin())
        .args(["compress", "--input"])
        .arg(&big_high_entropy)
        .args([
            "--output",
            "-",
            "--ts-kind",
            "i64",
            "--codec",
            "patas",
            "--block-capacity",
            "64",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut out = c_child.stdout.take().unwrap();
        let mut hdr = [0u8; 8];
        let _ = out.read(&mut hdr);
        // Drop stdout immediately so subsequent block writes hit EPIPE!
    }
    let c_res = c_child.wait_with_output().unwrap();
    let c_err = String::from_utf8_lossy(&c_res.stderr);
    assert_ne!(c_res.status.code(), Some(101));
    assert!(!c_err.contains("panicked at"), "compress panicked: {c_err}");
    assert_eq!(
        c_res.status.code(),
        Some(2),
        "compress --output - on EPIPE must exit 2, stderr={c_err}"
    );
}

#[cfg(unix)]
#[test]
fn cli_fifo_and_non_regular_file_handling() {
    let dir = TempDir::new("cli_v2_fifo");
    let fifo_in = dir.file("in.fifo");
    let fifo_stream = dir.file("stream.fifo");
    let fifo_unopened = dir.file("unopened.fifo");

    for p in [&fifo_in, &fifo_stream, &fifo_unopened] {
        let st = Command::new("mkfifo").arg(p).status().expect("mkfifo");
        assert!(st.success());
    }

    // 1. Non-regular --file fails fast with exit 2 (including unwrited FIFO -> must NOT hang!).
    for non_reg in [
        dir.path().to_path_buf(),
        std::path::PathBuf::from("/dev/null"),
        fifo_unopened.clone(),
    ] {
        for subcmd in ["inspect", "verify"] {
            let r = Command::new(bin())
                .args([subcmd, "--file"])
                .arg(&non_reg)
                .output()
                .unwrap();
            assert_eq!(
                r.status.code(),
                Some(2),
                "{subcmd} --file {:?} must exit 2",
                non_reg
            );
        }
        let q = Command::new(bin())
            .args(["query", "--file"])
            .arg(&non_reg)
            .args(["--start", "0", "--end", "10"])
            .output()
            .unwrap();
        assert_eq!(q.status.code(), Some(2));
    }

    // 2. Non-regular --output (directory, /dev/null, FIFO) refused with exit 2.
    let valid_txt = dir.file("ok.txt");
    fs::write(&valid_txt, "1 1.0\n2 2.0\n").unwrap();
    for bad_out in [
        dir.path().to_path_buf(),
        std::path::PathBuf::from("/dev/null"),
        fifo_unopened,
    ] {
        let r = Command::new(bin())
            .args(["compress", "--input"])
            .arg(&valid_txt)
            .arg("--output")
            .arg(&bad_out)
            .args(["--ts-kind", "i64", "--overwrite"])
            .output()
            .unwrap();
        assert_eq!(
            r.status.code(),
            Some(2),
            "compress --output {:?} must refuse non-regular target",
            bad_out
        );
    }

    // 3. compress --input <fifo> with background writer succeeds cleanly!
    let compressed_path = dir.file("from_fifo.chimpsf");
    let writer_path = fifo_in.clone();
    let payload_text = sample_text_lines();
    let writer_handle = std::thread::spawn(move || {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(&writer_path)
            .unwrap();
        f.write_all(payload_text.as_bytes()).unwrap();
    });
    let comp = Command::new(bin())
        .args(["compress", "--input"])
        .arg(&fifo_in)
        .arg("--output")
        .arg(&compressed_path)
        .args([
            "--ts-kind",
            "i64",
            "--codec",
            "chimp128",
            "--block-capacity",
            "4",
        ])
        .output()
        .unwrap();
    writer_handle.join().unwrap();
    assert_eq!(comp.status.code(), Some(0));

    // 4. decompress --input <fifo> with background writer routes through forward StreamDecoder and succeeds!
    let stream_bytes = fs::read(&compressed_path).unwrap();
    let s_writer_path = fifo_stream.clone();
    let s_writer_handle = std::thread::spawn(move || {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .open(&s_writer_path)
            .unwrap();
        f.write_all(&stream_bytes).unwrap();
    });
    let dec = Command::new(bin())
        .args(["decompress", "--input"])
        .arg(&fifo_stream)
        .args(["--output", "-", "--format", "tsv"])
        .output()
        .unwrap();
    s_writer_handle.join().unwrap();
    assert_eq!(dec.status.code(), Some(0));
    let dec_text = String::from_utf8(dec.stdout).unwrap();
    assert_eq!(dec_text.lines().count(), 10);
}
