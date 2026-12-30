#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use chimp_ts_micro::{
    Error, SampleBits, StoreReader, StoreWriter, Timestamp, TsKind, DEFAULT_BLOCK_SAMPLES,
    MAX_CLI_INPUT_BYTES, MAX_CLI_LINES,
};

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();

    match run(&args, &mut stdout) {
        Ok(()) => {
            if let Err(err) = stdout.flush() {
                if err.kind() == io::ErrorKind::BrokenPipe {
                    return ExitCode::SUCCESS;
                }
                let _ = writeln!(stderr, "error: I/O error: {err}");
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }
        Err(Error::Io(ref err)) if err.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(err) => {
            let code = err.exit_code();
            let _ = writeln!(stderr, "error: {err}");
            ExitCode::from(code)
        }
    }
}

fn require_utf8(arg: &OsString, context: &str) -> Result<String, Error> {
    arg.to_str()
        .map(str::to_owned)
        .ok_or_else(|| Error::InvalidArgument {
            detail: format!("{context} must be valid UTF-8"),
        })
}

fn next_arg_os(args: &[OsString], idx: &mut usize, flag: &str) -> Result<OsString, Error> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| Error::InvalidArgument {
            detail: format!("missing value for {flag}"),
        })
}

fn parse_ts(ts_kind: TsKind, raw: &str, label: &str) -> Result<Timestamp, Error> {
    match ts_kind {
        TsKind::I64 => raw
            .parse::<i64>()
            .map(Timestamp::I64)
            .map_err(|_| Error::InvalidArgument {
                detail: format!("invalid i64 timestamp for {label}: '{raw}'"),
            }),
        TsKind::U64 => raw
            .parse::<u64>()
            .map(Timestamp::U64)
            .map_err(|_| Error::InvalidArgument {
                detail: format!("invalid u64 timestamp for {label}: '{raw}'"),
            }),
    }
}

fn parse_value_bits(raw: &str) -> Result<u64, Error> {
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        if hex.len() != 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(Error::InvalidArgument {
                detail: format!(
                    "hex float bit pattern must be 0x followed by 16 hex digits, got '{raw}'"
                ),
            });
        }
        return u64::from_str_radix(hex, 16).map_err(|_| Error::InvalidArgument {
            detail: format!("invalid hex float bit pattern: '{raw}'"),
        });
    }
    raw.parse::<f64>()
        .map(f64::to_bits)
        .map_err(|_| Error::InvalidArgument {
            detail: format!("invalid float value: '{raw}'"),
        })
}

/// Deterministic human-readable display string for IEEE-754 `u64` bits.
/// Always emitted inside JSON strings — never as bare JSON numbers.
fn format_value_display(bits: u64) -> String {
    let exp = (bits >> 52) & 0x7FF;
    let frac = bits & 0x000F_FFFF_FFFF_FFFF;
    if bits == 0x8000_0000_0000_0000 {
        "-0.0".to_string()
    } else if bits == 0x0000_0000_0000_0000 {
        "0.0".to_string()
    } else if exp == 0x7FF && frac != 0 {
        "NaN".to_string()
    } else if bits == 0x7FF0_0000_0000_0000 {
        "+Inf".to_string()
    } else if bits == 0xFFF0_0000_0000_0000 {
        "-Inf".to_string()
    } else {
        format!("{}", f64::from_bits(bits))
    }
}

fn run<W: Write>(args: &[OsString], out: &mut W) -> Result<(), Error> {
    if args.len() < 2 {
        return Err(Error::InvalidArgument {
            detail: "usage: chimp-ts-micro <init|append|query|inspect|verify> [options]"
                .to_string(),
        });
    }
    let subcmd = require_utf8(&args[1], "subcommand")?;
    match subcmd.as_str() {
        "init" => cmd_init(&args[2..], out),
        "append" => cmd_append(&args[2..], out),
        "query" => cmd_query(&args[2..], out),
        "inspect" => cmd_inspect(&args[2..], out),
        "verify" => cmd_verify(&args[2..], out),
        other => Err(Error::InvalidArgument {
            detail: format!("unknown subcommand '{other}'"),
        }),
    }
}

fn cmd_init<W: Write>(args: &[OsString], out: &mut W) -> Result<(), Error> {
    let mut file_path: Option<PathBuf> = None;
    let mut ts_kind: Option<TsKind> = None;
    let mut block_capacity: u32 = DEFAULT_BLOCK_SAMPLES;

    let mut i = 0usize;
    while i < args.len() {
        let flag = require_utf8(&args[i], "flag")?;
        match flag.as_str() {
            "--file" => {
                file_path = Some(PathBuf::from(next_arg_os(args, &mut i, "--file")?));
            }
            "--ts-kind" => {
                let raw = require_utf8(&next_arg_os(args, &mut i, "--ts-kind")?, "--ts-kind")?;
                ts_kind = Some(match raw.as_str() {
                    "i64" => TsKind::I64,
                    "u64" => TsKind::U64,
                    _ => {
                        return Err(Error::InvalidArgument {
                            detail: format!("--ts-kind must be 'i64' or 'u64', got '{raw}'"),
                        });
                    }
                });
            }
            "--block-capacity" => {
                let raw = require_utf8(
                    &next_arg_os(args, &mut i, "--block-capacity")?,
                    "--block-capacity",
                )?;
                block_capacity = raw.parse::<u32>().map_err(|_| Error::InvalidArgument {
                    detail: format!("invalid u32 for --block-capacity: '{raw}'"),
                })?;
            }
            other => {
                return Err(Error::InvalidArgument {
                    detail: format!("unknown flag '{other}' for init"),
                });
            }
        }
        i += 1;
    }

    let path = file_path.ok_or_else(|| Error::InvalidArgument {
        detail: "init requires --file <path>".to_string(),
    })?;
    let kind = ts_kind.ok_or_else(|| Error::InvalidArgument {
        detail: "init requires --ts-kind <i64|u64>".to_string(),
    })?;

    let writer = StoreWriter::create(&path, kind, block_capacity)?;
    let hdr = writer.file_header();
    writeln!(
        out,
        "{{\"command\":\"init\",\"ts_kind\":\"{}\",\"format_version\":{},\"block_capacity\":{},\"max_block_payload_bytes\":{},\"file_bytes\":{},\"header_crc32c\":\"0x{:08x}\"}}",
        hdr.ts_kind.as_str(),
        hdr.format_version,
        hdr.block_capacity,
        hdr.max_block_payload_bytes,
        writer.committed_offset(),
        hdr.header_crc32c
    )?;
    Ok(())
}

fn read_bounded_input<R: Read>(reader: R) -> Result<String, Error> {
    let mut limited = reader.take(MAX_CLI_INPUT_BYTES + 1);
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes)?;
    if (bytes.len() as u64) > MAX_CLI_INPUT_BYTES {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_CLI_INPUT_BYTES",
            actual: bytes.len() as u64,
            max: MAX_CLI_INPUT_BYTES,
        });
    }
    String::from_utf8(bytes).map_err(|_| Error::InvalidArgument {
        detail: "append input must be valid UTF-8".to_string(),
    })
}

fn cmd_append<W: Write>(args: &[OsString], out: &mut W) -> Result<(), Error> {
    let mut file_path: Option<PathBuf> = None;
    let mut input_arg: Option<OsString> = None;

    let mut i = 0usize;
    while i < args.len() {
        let flag = require_utf8(&args[i], "flag")?;
        match flag.as_str() {
            "--file" => {
                file_path = Some(PathBuf::from(next_arg_os(args, &mut i, "--file")?));
            }
            "--input" => {
                input_arg = Some(next_arg_os(args, &mut i, "--input")?);
            }
            other => {
                return Err(Error::InvalidArgument {
                    detail: format!("unknown flag '{other}' for append"),
                });
            }
        }
        i += 1;
    }

    let path = file_path.ok_or_else(|| Error::InvalidArgument {
        detail: "append requires --file <path>".to_string(),
    })?;
    let input_os = input_arg.ok_or_else(|| Error::InvalidArgument {
        detail: "append requires --input <path|->".to_string(),
    })?;

    let mut writer = StoreWriter::open_append(&path)?;
    let ts_kind = writer.file_header().ts_kind;

    let text = if input_os == "-" {
        let stdin = io::stdin();
        read_bounded_input(stdin.lock())?
    } else {
        let f = File::open(PathBuf::from(input_os))?;
        read_bounded_input(f)?
    };

    let mut samples: Vec<SampleBits> = Vec::new();
    let mut line_count: usize = 0;

    for (line_idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        line_count += 1;
        if line_count > MAX_CLI_LINES {
            return Err(Error::ResourceLimitExceeded {
                limit: "MAX_CLI_LINES",
                actual: line_count as u64,
                max: MAX_CLI_LINES as u64,
            });
        }
        let mut parts = line.split_ascii_whitespace();
        let ts_str = parts.next().ok_or_else(|| Error::InvalidArgument {
            detail: format!("line {}: missing timestamp", line_idx + 1),
        })?;
        let val_str = parts.next().ok_or_else(|| Error::InvalidArgument {
            detail: format!("line {}: missing value", line_idx + 1),
        })?;
        if parts.next().is_some() {
            return Err(Error::InvalidArgument {
                detail: format!(
                    "line {}: expected exactly 2 tokens (<ts> <value>)",
                    line_idx + 1
                ),
            });
        }
        let ts = parse_ts(ts_kind, ts_str, "sample timestamp")?;
        let value_bits = parse_value_bits(val_str)?;
        samples.push(SampleBits { ts, value_bits });
    }

    let appended = writer.append_bits(&samples)?;
    writeln!(
        out,
        "{{\"command\":\"append\",\"blocks_appended\":{},\"samples_appended\":{},\"total_blocks\":{},\"file_bytes\":{}}}",
        appended.len(),
        samples.len(),
        writer.blocks_written(),
        writer.committed_offset()
    )?;
    Ok(())
}

enum QueryFormat {
    Json,
    Tsv,
}

fn cmd_query<W: Write>(args: &[OsString], out: &mut W) -> Result<(), Error> {
    let mut file_path: Option<PathBuf> = None;
    let mut start_str: Option<String> = None;
    let mut end_str: Option<String> = None;
    let mut format = QueryFormat::Json;

    let mut i = 0usize;
    while i < args.len() {
        let flag = require_utf8(&args[i], "flag")?;
        match flag.as_str() {
            "--file" => {
                file_path = Some(PathBuf::from(next_arg_os(args, &mut i, "--file")?));
            }
            "--start" => {
                start_str = Some(require_utf8(
                    &next_arg_os(args, &mut i, "--start")?,
                    "--start",
                )?);
            }
            "--end" => {
                end_str = Some(require_utf8(&next_arg_os(args, &mut i, "--end")?, "--end")?);
            }
            "--format" => {
                let raw = require_utf8(&next_arg_os(args, &mut i, "--format")?, "--format")?;
                format = match raw.as_str() {
                    "json" => QueryFormat::Json,
                    "tsv" => QueryFormat::Tsv,
                    _ => {
                        return Err(Error::InvalidArgument {
                            detail: format!("--format must be 'json' or 'tsv', got '{raw}'"),
                        });
                    }
                };
            }
            other => {
                return Err(Error::InvalidArgument {
                    detail: format!("unknown flag '{other}' for query"),
                });
            }
        }
        i += 1;
    }

    let path = file_path.ok_or_else(|| Error::InvalidArgument {
        detail: "query requires --file <path>".to_string(),
    })?;
    let start_raw = start_str.ok_or_else(|| Error::InvalidArgument {
        detail: "query requires --start <ts>".to_string(),
    })?;
    let end_raw = end_str.ok_or_else(|| Error::InvalidArgument {
        detail: "query requires --end <ts>".to_string(),
    })?;

    let f = File::open(&path)?;
    let mut reader = StoreReader::open(f)?;
    let ts_kind = reader.file_header().ts_kind;
    let start = parse_ts(ts_kind, &start_raw, "--start")?;
    let end = parse_ts(ts_kind, &end_raw, "--end")?;

    let (samples, stats) = reader.query_bits(start, end)?;

    match format {
        QueryFormat::Tsv => {
            for s in &samples {
                writeln!(
                    out,
                    "{}\t0x{:016x}\t{}",
                    s.ts,
                    s.value_bits,
                    format_value_display(s.value_bits)
                )?;
            }
        }
        QueryFormat::Json => {
            write!(
                out,
                "{{\"command\":\"query\",\"ts_kind\":\"{}\",\"start\":{},\"end\":{},\"stats\":{{\"blocks_total\":{},\"blocks_scanned\":{},\"blocks_pruned\":{},\"payload_bytes_read\":{},\"payload_bytes_skipped\":{},\"samples_decoded\":{},\"samples_returned\":{}}},\"samples\":[",
                ts_kind.as_str(),
                start,
                end,
                stats.blocks_total,
                stats.blocks_scanned,
                stats.blocks_pruned,
                stats.payload_bytes_read,
                stats.payload_bytes_skipped,
                stats.samples_decoded,
                stats.samples_returned
            )?;
            for (idx, s) in samples.iter().enumerate() {
                if idx > 0 {
                    write!(out, ",")?;
                }
                write!(
                    out,
                    "{{\"ts\":{},\"value_bits\":\"0x{:016x}\",\"value_display\":\"{}\"}}",
                    s.ts,
                    s.value_bits,
                    format_value_display(s.value_bits)
                )?;
            }
            writeln!(out, "]}}")?;
        }
    }
    Ok(())
}

fn cmd_inspect<W: Write>(args: &[OsString], out: &mut W) -> Result<(), Error> {
    let mut file_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let flag = require_utf8(&args[i], "flag")?;
        match flag.as_str() {
            "--file" => {
                file_path = Some(PathBuf::from(next_arg_os(args, &mut i, "--file")?));
            }
            other => {
                return Err(Error::InvalidArgument {
                    detail: format!("unknown flag '{other}' for inspect"),
                });
            }
        }
        i += 1;
    }

    let path = file_path.ok_or_else(|| Error::InvalidArgument {
        detail: "inspect requires --file <path>".to_string(),
    })?;

    let f = File::open(&path)?;
    let reader = StoreReader::open(f)?;
    let fh = reader.file_header();

    write!(
        out,
        "{{\"command\":\"inspect\",\"file_header\":{{\"format_version\":{},\"ts_kind\":\"{}\",\"flags\":{},\"block_capacity\":{},\"max_block_payload_bytes\":{},\"header_crc32c\":\"0x{:08x}\"}},\"file_bytes\":{},\"block_count\":{},\"blocks\":[",
        fh.format_version,
        fh.ts_kind.as_str(),
        fh.flags,
        fh.block_capacity,
        fh.max_block_payload_bytes,
        fh.header_crc32c,
        reader.file_len(),
        reader.block_entries().len()
    )?;
    for (idx, entry) in reader.block_entries().iter().enumerate() {
        if idx > 0 {
            write!(out, ",")?;
        }
        let h = &entry.header;
        write!(
            out,
            "{{\"block_seq\":{},\"file_offset\":{},\"frame_bytes\":{},\"count\":{},\"block_flags\":{},\"min_ts\":{},\"max_ts\":{},\"min_val_bits\":\"0x{:016x}\",\"max_val_bits\":\"0x{:016x}\",\"sum_bits\":\"0x{:016x}\",\"ts_byte_len\":{},\"val_byte_len\":{},\"header_crc32c\":\"0x{:08x}\",\"payload_crc32c\":\"0x{:08x}\",\"block_crc32c\":\"0x{:08x}\"}}",
            h.block_seq,
            entry.file_offset,
            entry.frame_bytes,
            h.count,
            h.block_flags,
            h.min_ts,
            h.max_ts,
            h.min_val_bits,
            h.max_val_bits,
            h.sum_bits,
            h.ts_byte_len,
            h.val_byte_len,
            h.header_crc32c,
            h.payload_crc32c,
            entry.block_crc32c
        )?;
    }
    writeln!(out, "]}}")?;
    Ok(())
}

fn cmd_verify<W: Write>(args: &[OsString], out: &mut W) -> Result<(), Error> {
    let mut file_path: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let flag = require_utf8(&args[i], "flag")?;
        match flag.as_str() {
            "--file" => {
                file_path = Some(PathBuf::from(next_arg_os(args, &mut i, "--file")?));
            }
            other => {
                return Err(Error::InvalidArgument {
                    detail: format!("unknown flag '{other}' for verify"),
                });
            }
        }
        i += 1;
    }

    let path = file_path.ok_or_else(|| Error::InvalidArgument {
        detail: "verify requires --file <path>".to_string(),
    })?;

    let f = File::open(&path)?;
    let mut reader = StoreReader::open(f)?;
    let ts_kind = reader.file_header().ts_kind;
    let report = reader.verify_all()?;

    writeln!(
        out,
        "{{\"command\":\"verify\",\"status\":\"ok\",\"ts_kind\":\"{}\",\"file_bytes\":{},\"blocks_verified\":{},\"samples_verified\":{},\"payload_bytes_verified\":{}}}",
        ts_kind.as_str(),
        report.file_bytes,
        report.blocks_verified,
        report.samples_verified,
        report.payload_bytes_verified
    )?;
    Ok(())
}
