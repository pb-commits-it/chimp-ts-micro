#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

use chimp_ts_micro::{
    run_comparative_benchmark, BenchConfig, BenchDatasetKind, Error, SampleBits, StoreReader,
    StoreWriter, StreamCodecId, StreamDecoder, StreamEncoder, StreamReader, Timestamp, TsKind,
    DEFAULT_BLOCK_SAMPLES, MAX_CLI_INPUT_BYTES, MAX_CLI_LINES, MAX_FILE_BYTES,
    MAX_QUERY_RESULT_SAMPLES, MAX_STREAM_BYTES, MIN_STREAM_BYTES, STREAM_MAGIC,
};

const MAX_CLI_LINE_BYTES: usize = 4_096;
const MAX_CLI_LINES_CEILING: usize = 16_777_216;
const MAX_OUTPUT_SAMPLES_CEILING: usize = 16_777_216;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn is_compress_binary_stdout(args: &[OsString]) -> bool {
    if args.len() < 2 || args[1].to_str() != Some("compress") {
        return false;
    }
    let mut i = 2usize;
    while i < args.len() {
        if args[i].to_str() == Some("--output") {
            if let Some(val) = args.get(i + 1) {
                if val == "-" {
                    return true;
                }
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    false
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    let binary_stdout = is_compress_binary_stdout(&args);
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();

    match run(&args, &mut stdout) {
        Ok(()) => {
            if let Err(err) = stdout.flush() {
                if err.kind() == io::ErrorKind::BrokenPipe {
                    if binary_stdout {
                        let _ = writeln!(
                            stderr,
                            "error: broken pipe while flushing binary CHIMPSF2 output"
                        );
                        return ExitCode::from(2);
                    }
                    return ExitCode::SUCCESS;
                }
                let _ = writeln!(stderr, "error: I/O error: {err}");
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }
        Err(Error::Io(ref err)) if err.kind() == io::ErrorKind::BrokenPipe => {
            if binary_stdout {
                let _ = writeln!(
                    stderr,
                    "error: broken pipe while writing binary CHIMPSF2 output"
                );
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            }
        }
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

fn format_finite_f64(v: f64, decimals: usize) -> String {
    if v.is_finite() {
        format!("{v:.decimals$}")
    } else {
        "0.0".to_string()
    }
}

fn format_opt_hex(opt: Option<u64>) -> String {
    match opt {
        Some(bits) => format!("\"0x{bits:016x}\""),
        None => "null".to_string(),
    }
}

fn parse_codec_arg(raw: &str) -> Result<StreamCodecId, Error> {
    match raw {
        "chimp128" => Ok(StreamCodecId::Chimp128),
        "gorilla" => Ok(StreamCodecId::Gorilla),
        "patas" => Ok(StreamCodecId::Patas),
        _ => Err(Error::InvalidArgument {
            detail: format!("--codec must be 'chimp128', 'gorilla', or 'patas', got '{raw}'"),
        }),
    }
}

fn parse_bounded_u64(raw: &str, flag: &str, min: u64, max: u64) -> Result<u64, Error> {
    let val = raw.parse::<u64>().map_err(|_| Error::InvalidArgument {
        detail: format!("invalid u64 for {flag}: '{raw}'"),
    })?;
    if val < min {
        return Err(Error::InvalidArgument {
            detail: format!("{flag} must be >= {min}, got {val}"),
        });
    }
    if val > max {
        return Err(Error::ResourceLimitExceeded {
            limit: match flag {
                "--max-input-bytes" => "MAX_FILE_BYTES",
                "--max-stream-bytes" => "MAX_STREAM_BYTES",
                _ => "CLI_CAP_CEILING",
            },
            actual: val,
            max,
        });
    }
    Ok(val)
}

fn parse_bounded_usize(raw: &str, flag: &str, min: usize, max: usize) -> Result<usize, Error> {
    let val = raw.parse::<usize>().map_err(|_| Error::InvalidArgument {
        detail: format!("invalid integer for {flag}: '{raw}'"),
    })?;
    if val < min {
        return Err(Error::InvalidArgument {
            detail: format!("{flag} must be >= {min}, got {val}"),
        });
    }
    if val > max {
        return Err(Error::ResourceLimitExceeded {
            limit: match flag {
                "--max-lines" => "MAX_CLI_LINES",
                "--max-output-samples" => "MAX_OUTPUT_SAMPLES",
                _ => "CLI_CAP_CEILING",
            },
            actual: val as u64,
            max: max as u64,
        });
    }
    Ok(val)
}

/// RAII drop guard that removes an unpublished sibling temp file on any error path.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            let _ = fs::remove_file(p);
        }
    }
}

struct StagedOutput {
    dst: PathBuf,
    tmp_path: PathBuf,
    guard: TempFileGuard,
    overwrite: bool,
}

fn parent_dir_for(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

fn validate_output_target(dst: &Path, overwrite: bool) -> Result<(), Error> {
    match fs::symlink_metadata(dst) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(Error::InvalidArgument {
                    detail: "output path exists and is not a regular file".to_string(),
                });
            }
            if !overwrite {
                return Err(Error::InvalidArgument {
                    detail: "output file already exists (pass --overwrite to replace)".to_string(),
                });
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::Io(e)),
    }
}

fn create_staged_output(dst: &Path, overwrite: bool) -> Result<(File, StagedOutput), Error> {
    validate_output_target(dst, overwrite)?;
    let parent = parent_dir_for(dst);
    let pid = std::process::id();
    for _ in 0..32 {
        let seq = TEMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
        let mut name = OsString::from(format!(".chimp-tmp-{pid}-{seq}-"));
        if let Some(fname) = dst.file_name() {
            name.push(fname);
        } else {
            name.push(OsStr::new("out"));
        }
        let tmp_path = parent.join(name);
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
        {
            Ok(file) => {
                let guard = TempFileGuard::new(tmp_path.clone());
                return Ok((
                    file,
                    StagedOutput {
                        dst: dst.to_path_buf(),
                        tmp_path,
                        guard,
                        overwrite,
                    },
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Err(Error::InvalidArgument {
        detail: "failed to allocate unique sibling temporary file".to_string(),
    })
}

fn is_hard_link_unsupported(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::Unsupported {
        return true;
    }
    // POSIX errno values: EPERM=1, EXDEV=18, ENOSYS=38, EOPNOTSUPP=95 (Linux)
    matches!(err.raw_os_error(), Some(1 | 18 | 38 | 95))
}

impl StagedOutput {
    fn publish(mut self, file: File) -> Result<(), Error> {
        file.sync_all()?;
        drop(file);

        if self.overwrite {
            // Re-check right before rename so we never rename over a directory/FIFO/device.
            if let Ok(meta) = fs::symlink_metadata(&self.dst) {
                if !meta.file_type().is_file() {
                    return Err(Error::InvalidArgument {
                        detail: "output path is not a regular file".to_string(),
                    });
                }
            }
            fs::rename(&self.tmp_path, &self.dst)?;
            self.guard.disarm();
        } else {
            match fs::hard_link(&self.tmp_path, &self.dst) {
                Ok(()) => {
                    fs::remove_file(&self.tmp_path)?;
                    self.guard.disarm();
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    return Err(Error::InvalidArgument {
                        detail: "output file already exists (pass --overwrite to replace)"
                            .to_string(),
                    });
                }
                Err(e) if is_hard_link_unsupported(&e) => {
                    return Err(Error::InvalidArgument {
                        detail: format!(
                            "atomic no-clobber publish via hard_link is unsupported on this filesystem ({e}); re-run with --overwrite"
                        ),
                    });
                }
                Err(e) => return Err(Error::Io(e)),
            }
        }

        let parent = parent_dir_for(&self.dst);
        let dir = File::open(parent)?;
        dir.sync_all()?;
        Ok(())
    }
}

enum DetectedFormat {
    V1Store,
    V2Stream,
}

/// Opens a regular file for seekable `inspect`/`verify`/`query`, pre-checking `fs::metadata`
/// so non-regular paths (such as an unwrited FIFO) fail fast without blocking, then re-checks
/// `file_type()` on the opened descriptor before reading the 8-byte container magic.
fn open_regular_and_detect(path: &Path) -> Result<(File, DetectedFormat), Error> {
    let pre_meta = fs::metadata(path)?;
    if !pre_meta.file_type().is_file() {
        return Err(Error::InvalidArgument {
            detail: "input --file must be a regular seekable file".to_string(),
        });
    }
    let mut f = File::open(path)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(Error::InvalidArgument {
            detail: "input --file must be a regular seekable file".to_string(),
        });
    }
    let file_len = f.seek(SeekFrom::End(0))?;
    if file_len < 8 {
        return Err(Error::TruncatedHeader { file_len });
    }
    f.seek(SeekFrom::Start(0))?;
    let mut magic = [0u8; 8];
    f.read_exact(&mut magic)?;
    f.seek(SeekFrom::Start(0))?;

    if magic == STREAM_MAGIC {
        Ok((f, DetectedFormat::V2Stream))
    } else {
        Ok((f, DetectedFormat::V1Store))
    }
}

fn run<W: Write>(args: &[OsString], out: &mut W) -> Result<(), Error> {
    if args.len() < 2 {
        return Err(Error::InvalidArgument {
            detail: "usage: chimp-ts-micro <init|append|query|inspect|verify|compress|decompress|benchmark> [options]"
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
        "compress" => cmd_compress(&args[2..], out),
        "decompress" => cmd_decompress(&args[2..], out),
        "benchmark" => cmd_benchmark(&args[2..], out),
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

    let (f, detected) = open_regular_and_detect(&path)?;
    match detected {
        DetectedFormat::V1Store => {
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
        }
        DetectedFormat::V2Stream => {
            let mut reader = StreamReader::open(f)?;
            let ts_kind = reader.header().ts_kind;
            let codec = reader.header().codec;
            let start = parse_ts(ts_kind, &start_raw, "--start")?;
            let end = parse_ts(ts_kind, &end_raw, "--end")?;
            let (samples, stats) = reader.query_bits(start, end)?;
            let agg = reader.aggregate(start, end)?;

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
                        "{{\"command\":\"query\",\"format\":\"chimpsf2\",\"ts_kind\":\"{}\",\"codec\":\"{}\",\"start\":{},\"end\":{},\"stats\":{{\"blocks_total\":{},\"blocks_scanned\":{},\"blocks_pruned\":{},\"payload_bytes_read\":{},\"payload_bytes_skipped\":{},\"samples_decoded\":{},\"samples_returned\":{}}},\"aggregate\":{{\"count\":{},\"block_flags\":{},\"min_val_bits\":{},\"max_val_bits\":{},\"sum_bits\":{},\"blocks_metadata_only\":{}}},\"samples\":[",
                        ts_kind.as_str(),
                        codec.as_str(),
                        start,
                        end,
                        stats.blocks_total,
                        stats.blocks_scanned,
                        stats.blocks_pruned,
                        stats.payload_bytes_read,
                        stats.payload_bytes_skipped,
                        stats.samples_decoded,
                        stats.samples_returned,
                        agg.count,
                        agg.block_flags,
                        format_opt_hex(agg.min_val_bits),
                        format_opt_hex(agg.max_val_bits),
                        format_opt_hex(agg.sum_bits),
                        agg.blocks_metadata_only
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

    let (f, detected) = open_regular_and_detect(&path)?;
    match detected {
        DetectedFormat::V1Store => {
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
        }
        DetectedFormat::V2Stream => {
            let reader = StreamReader::open(f)?;
            let sh = reader.header();
            let sf = reader.footer();

            write!(
                out,
                "{{\"command\":\"inspect\",\"format\":\"chimpsf2\",\"stream_header\":{{\"format_version\":{},\"ts_kind\":\"{}\",\"codec\":\"{}\",\"block_capacity\":{},\"max_block_payload_bytes\":{},\"flags\":{},\"header_crc32c\":\"0x{:08x}\"}},\"stream_footer\":{{\"block_count\":{},\"index_offset\":{},\"index_byte_len\":{},\"index_crc32c\":\"0x{:08x}\",\"stream_header_crc32c\":\"0x{:08x}\",\"footer_crc32c\":\"0x{:08x}\"}},\"file_bytes\":{},\"block_count\":{},\"blocks\":[",
                sh.format_version,
                sh.ts_kind.as_str(),
                sh.codec.as_str(),
                sh.block_capacity,
                sh.max_block_payload_bytes,
                sh.flags,
                sh.header_crc32c,
                sf.block_count,
                sf.index_offset,
                sf.index_byte_len,
                sf.index_crc32c,
                sf.stream_header_crc32c,
                sf.footer_crc32c,
                reader.file_len(),
                reader.entries().len()
            )?;
            for (idx, e) in reader.entries().iter().enumerate() {
                if idx > 0 {
                    write!(out, ",")?;
                }
                write!(
                    out,
                    "{{\"block_seq\":{},\"file_offset\":{},\"count\":{},\"block_flags\":{},\"min_ts\":{},\"max_ts\":{},\"min_val_bits\":\"0x{:016x}\",\"max_val_bits\":\"0x{:016x}\",\"sum_bits\":\"0x{:016x}\",\"ts_byte_len\":{},\"val_byte_len\":{},\"block_crc32c\":\"0x{:08x}\"}}",
                    e.block_seq,
                    e.file_offset,
                    e.count,
                    e.block_flags,
                    e.min_ts,
                    e.max_ts,
                    e.min_val_bits,
                    e.max_val_bits,
                    e.sum_bits,
                    e.ts_byte_len,
                    e.val_byte_len,
                    e.block_crc32c
                )?;
            }
            writeln!(out, "]}}")?;
        }
    }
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

    let (f, detected) = open_regular_and_detect(&path)?;
    match detected {
        DetectedFormat::V1Store => {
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
        }
        DetectedFormat::V2Stream => {
            let mut reader = StreamReader::open(f)?;
            let report = reader.verify_all()?;
            writeln!(
                out,
                "{{\"command\":\"verify\",\"format\":\"chimpsf2\",\"status\":\"ok\",\"ts_kind\":\"{}\",\"codec\":\"{}\",\"file_bytes\":{},\"blocks_verified\":{},\"samples_verified\":{},\"payload_bytes_verified\":{}}}",
                report.ts_kind.as_str(),
                report.codec.as_str(),
                report.file_bytes,
                report.blocks_verified,
                report.samples_verified,
                report.payload_bytes_verified
            )?;
        }
    }
    Ok(())
}

/// Reads one `\n`-terminated line with strict caps on total input bytes and per-line byte length.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    line_buf: &mut Vec<u8>,
    total_bytes: &mut u64,
    max_input_bytes: u64,
) -> Result<bool, Error> {
    line_buf.clear();
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return Ok(!line_buf.is_empty());
        }
        let (take, found_nl) = match avail.iter().position(|&b| b == b'\n') {
            Some(pos) => (pos + 1, true),
            None => (avail.len(), false),
        };
        let next_total = total_bytes.saturating_add(take as u64);
        if next_total > max_input_bytes {
            return Err(Error::ResourceLimitExceeded {
                limit: "MAX_CLI_INPUT_BYTES",
                actual: next_total,
                max: max_input_bytes,
            });
        }
        let next_line_len = line_buf.len().saturating_add(take);
        if next_line_len > MAX_CLI_LINE_BYTES {
            return Err(Error::ResourceLimitExceeded {
                limit: "MAX_CLI_LINE_BYTES",
                actual: next_line_len as u64,
                max: MAX_CLI_LINE_BYTES as u64,
            });
        }
        line_buf.extend_from_slice(&avail[..take]);
        reader.consume(take);
        *total_bytes = next_total;
        if found_nl {
            return Ok(true);
        }
    }
}

fn stream_lines_into_encoder<R: Read, W: Write>(
    reader: R,
    enc: &mut StreamEncoder<W>,
    ts_kind: TsKind,
    max_input_bytes: u64,
    max_lines: usize,
) -> Result<(), Error> {
    let mut br = BufReader::new(reader.take(max_input_bytes.saturating_add(1)));
    let mut line_buf = Vec::with_capacity(256);
    let mut total_bytes: u64 = 0;
    let mut raw_line_num: usize = 0;
    let mut non_empty_lines: usize = 0;

    while read_bounded_line(&mut br, &mut line_buf, &mut total_bytes, max_input_bytes)? {
        raw_line_num += 1;
        let text = std::str::from_utf8(&line_buf).map_err(|_| Error::InvalidArgument {
            detail: format!("line {raw_line_num}: compress input must be valid UTF-8"),
        })?;
        let line = text.trim();
        if line.is_empty() {
            continue;
        }
        non_empty_lines += 1;
        if non_empty_lines > max_lines {
            return Err(Error::ResourceLimitExceeded {
                limit: "MAX_CLI_LINES",
                actual: non_empty_lines as u64,
                max: max_lines as u64,
            });
        }
        let mut parts = line.split_ascii_whitespace();
        let ts_str = parts.next().ok_or_else(|| Error::InvalidArgument {
            detail: format!("line {raw_line_num}: missing timestamp"),
        })?;
        let val_str = parts.next().ok_or_else(|| Error::InvalidArgument {
            detail: format!("line {raw_line_num}: missing value"),
        })?;
        if parts.next().is_some() {
            return Err(Error::InvalidArgument {
                detail: format!("line {raw_line_num}: expected exactly 2 tokens (<ts> <value>)"),
            });
        }
        let ts = parse_ts(ts_kind, ts_str, "sample timestamp")?;
        let value_bits = parse_value_bits(val_str)?;
        enc.push(SampleBits { ts, value_bits })?;
    }
    Ok(())
}

fn cmd_compress<W: Write>(args: &[OsString], out: &mut W) -> Result<(), Error> {
    let mut input_arg: Option<OsString> = None;
    let mut output_arg: Option<OsString> = None;
    let mut ts_kind: Option<TsKind> = None;
    let mut codec = StreamCodecId::Chimp128;
    let mut block_capacity: u32 = DEFAULT_BLOCK_SAMPLES;
    let mut max_input_bytes: u64 = MAX_CLI_INPUT_BYTES;
    let mut max_lines: usize = MAX_CLI_LINES;
    let mut overwrite = false;

    let mut i = 0usize;
    while i < args.len() {
        let flag = require_utf8(&args[i], "flag")?;
        match flag.as_str() {
            "--input" => input_arg = Some(next_arg_os(args, &mut i, "--input")?),
            "--output" => output_arg = Some(next_arg_os(args, &mut i, "--output")?),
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
            "--codec" => {
                let raw = require_utf8(&next_arg_os(args, &mut i, "--codec")?, "--codec")?;
                codec = parse_codec_arg(&raw)?;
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
            "--max-input-bytes" => {
                let raw = require_utf8(
                    &next_arg_os(args, &mut i, "--max-input-bytes")?,
                    "--max-input-bytes",
                )?;
                max_input_bytes = parse_bounded_u64(&raw, "--max-input-bytes", 1, MAX_FILE_BYTES)?;
            }
            "--max-lines" => {
                let raw = require_utf8(&next_arg_os(args, &mut i, "--max-lines")?, "--max-lines")?;
                max_lines = parse_bounded_usize(&raw, "--max-lines", 1, MAX_CLI_LINES_CEILING)?;
            }
            "--overwrite" => overwrite = true,
            other => {
                return Err(Error::InvalidArgument {
                    detail: format!("unknown flag '{other}' for compress"),
                });
            }
        }
        i += 1;
    }

    let input_os = input_arg.ok_or_else(|| Error::InvalidArgument {
        detail: "compress requires --input <path|->".to_string(),
    })?;
    let output_os = output_arg.ok_or_else(|| Error::InvalidArgument {
        detail: "compress requires --output <path|->".to_string(),
    })?;
    let kind = ts_kind.ok_or_else(|| Error::InvalidArgument {
        detail: "compress requires --ts-kind <i64|u64>".to_string(),
    })?;

    if output_os == "-" {
        let mut enc = StreamEncoder::new(out, kind, codec, block_capacity)?;
        if input_os == "-" {
            let stdin = io::stdin();
            stream_lines_into_encoder(stdin.lock(), &mut enc, kind, max_input_bytes, max_lines)?;
        } else {
            let in_path = PathBuf::from(&input_os);
            if fs::metadata(&in_path)?.file_type().is_dir() {
                return Err(Error::InvalidArgument {
                    detail: "compress --input path cannot be a directory".to_string(),
                });
            }
            let f = File::open(&in_path)?;
            if f.metadata()?.file_type().is_dir() {
                return Err(Error::InvalidArgument {
                    detail: "compress --input path cannot be a directory".to_string(),
                });
            }
            stream_lines_into_encoder(f, &mut enc, kind, max_input_bytes, max_lines)?;
        }
        let (_out_ref, _stats) = enc.finish()?;
        Ok(())
    } else {
        let dst = PathBuf::from(&output_os);
        let (tmp_file, staged) = create_staged_output(&dst, overwrite)?;
        let mut enc = StreamEncoder::new(BufWriter::new(tmp_file), kind, codec, block_capacity)?;
        if input_os == "-" {
            let stdin = io::stdin();
            stream_lines_into_encoder(stdin.lock(), &mut enc, kind, max_input_bytes, max_lines)?;
        } else {
            let in_path = PathBuf::from(&input_os);
            if fs::metadata(&in_path)?.file_type().is_dir() {
                return Err(Error::InvalidArgument {
                    detail: "compress --input path cannot be a directory".to_string(),
                });
            }
            let f = File::open(&in_path)?;
            if f.metadata()?.file_type().is_dir() {
                return Err(Error::InvalidArgument {
                    detail: "compress --input path cannot be a directory".to_string(),
                });
            }
            stream_lines_into_encoder(f, &mut enc, kind, max_input_bytes, max_lines)?;
        }
        let (buf_writer, stats) = enc.finish()?;
        let tmp_file = buf_writer
            .into_inner()
            .map_err(|e| Error::Io(e.into_error()))?;
        staged.publish(tmp_file)?;

        writeln!(
            out,
            "{{\"command\":\"compress\",\"format\":\"chimpsf2\",\"ts_kind\":\"{}\",\"codec\":\"{}\",\"block_capacity\":{},\"blocks_written\":{},\"samples_written\":{},\"payload_bytes_written\":{},\"file_bytes\":{}}}",
            stats.ts_kind.as_str(),
            stats.codec.as_str(),
            block_capacity,
            stats.blocks_written,
            stats.samples_written,
            stats.payload_bytes_written,
            stats.file_bytes
        )?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum DecompressFormat {
    Tsv,
    Jsonl,
    Json,
}

fn write_sample_record<W: Write>(
    w: &mut W,
    fmt: DecompressFormat,
    sample: SampleBits,
) -> Result<(), Error> {
    match fmt {
        DecompressFormat::Tsv => {
            writeln!(
                w,
                "{}\t0x{:016x}\t{}",
                sample.ts,
                sample.value_bits,
                format_value_display(sample.value_bits)
            )?;
        }
        DecompressFormat::Jsonl => {
            writeln!(
                w,
                "{{\"ts\":{},\"value_bits\":\"0x{:016x}\",\"value_display\":\"{}\"}}",
                sample.ts,
                sample.value_bits,
                format_value_display(sample.value_bits)
            )?;
        }
        DecompressFormat::Json => {}
    }
    Ok(())
}

fn write_decompress_json<W: Write>(
    w: &mut W,
    ts_kind: TsKind,
    codec: StreamCodecId,
    samples: &[SampleBits],
) -> Result<(), Error> {
    write!(
        w,
        "{{\"command\":\"decompress\",\"format\":\"chimpsf2\",\"ts_kind\":\"{}\",\"codec\":\"{}\",\"samples_returned\":{},\"samples\":[",
        ts_kind.as_str(),
        codec.as_str(),
        samples.len()
    )?;
    for (idx, s) in samples.iter().enumerate() {
        if idx > 0 {
            write!(w, ",")?;
        }
        write!(
            w,
            "{{\"ts\":{},\"value_bits\":\"0x{:016x}\",\"value_display\":\"{}\"}}",
            s.ts,
            s.value_bits,
            format_value_display(s.value_bits)
        )?;
    }
    writeln!(w, "]}}")?;
    Ok(())
}

fn parse_optional_range(
    ts_kind: TsKind,
    start_str: Option<&str>,
    end_str: Option<&str>,
) -> Result<Option<(Timestamp, Timestamp)>, Error> {
    match (start_str, end_str) {
        (None, None) => Ok(None),
        (Some(s), Some(e)) => {
            let start = parse_ts(ts_kind, s, "--start")?;
            let end = parse_ts(ts_kind, e, "--end")?;
            if start.cmp_same_kind(end)? == Ordering::Greater {
                return Err(Error::InvalidQueryRange { start, end });
            }
            Ok(Some((start, end)))
        }
        _ => Err(Error::InvalidArgument {
            detail: "decompress requires both --start and --end when filtering by range"
                .to_string(),
        }),
    }
}

fn decompress_forward<R: Read, W: Write>(
    reader: R,
    dst: &mut W,
    fmt: DecompressFormat,
    start_str: Option<&str>,
    end_str: Option<&str>,
    max_stream_bytes: u64,
    max_output_samples: usize,
) -> Result<(TsKind, StreamCodecId, usize), Error> {
    let mut dec = StreamDecoder::with_max_stream_bytes(reader, max_stream_bytes)?;
    let ts_kind = dec.header().ts_kind;
    let codec = dec.header().codec;
    let range = parse_optional_range(ts_kind, start_str, end_str)?;

    let mut returned: usize = 0;
    // For `--format json`, buffer validated samples (bounded by `--max-output-samples`) so
    // stdout never emits a partial JSON document if trailing SFI1/SFE1 verification fails.
    let mut json_buf: Vec<SampleBits> = Vec::new();

    while let Some((_hdr, block_samples)) = dec.next_block()? {
        for s in block_samples {
            let keep = match range {
                None => true,
                Some((start, end)) => {
                    s.ts.cmp_same_kind(start)? != Ordering::Less
                        && s.ts.cmp_same_kind(end)? != Ordering::Greater
                }
            };
            if !keep {
                continue;
            }
            returned += 1;
            if returned > max_output_samples {
                return Err(Error::ResourceLimitExceeded {
                    limit: "MAX_OUTPUT_SAMPLES",
                    actual: returned as u64,
                    max: max_output_samples as u64,
                });
            }
            match fmt {
                DecompressFormat::Json => json_buf.push(s),
                DecompressFormat::Tsv | DecompressFormat::Jsonl => {
                    write_sample_record(dst, fmt, s)?;
                }
            }
        }
    }

    if matches!(fmt, DecompressFormat::Json) {
        write_decompress_json(dst, ts_kind, codec, &json_buf)?;
    }

    Ok((ts_kind, codec, returned))
}

fn decompress_seekable<R: Read + Seek, W: Write>(
    mut reader: R,
    dst: &mut W,
    fmt: DecompressFormat,
    start_str: Option<&str>,
    end_str: Option<&str>,
    max_stream_bytes: u64,
    max_output_samples: usize,
) -> Result<(TsKind, StreamCodecId, usize), Error> {
    let file_len = reader.seek(SeekFrom::End(0))?;
    if file_len > max_stream_bytes {
        return Err(Error::ResourceLimitExceeded {
            limit: "MAX_STREAM_BYTES",
            actual: file_len,
            max: max_stream_bytes,
        });
    }
    reader.seek(SeekFrom::Start(0))?;

    let mut sr = StreamReader::open(reader)?;
    let ts_kind = sr.header().ts_kind;
    let codec = sr.header().codec;
    let range = parse_optional_range(ts_kind, start_str, end_str)?;

    let (start, end) = match range {
        Some(pair) => pair,
        None => match ts_kind {
            TsKind::I64 => (Timestamp::I64(i64::MIN), Timestamp::I64(i64::MAX)),
            TsKind::U64 => (Timestamp::U64(0), Timestamp::U64(u64::MAX)),
        },
    };

    let mut returned: usize = 0;
    let mut json_buf: Vec<SampleBits> = Vec::new();
    let iter = sr.query_iter(start, end)?;

    for item in iter {
        let s = item?;
        returned += 1;
        if returned > max_output_samples {
            return Err(Error::ResourceLimitExceeded {
                limit: "MAX_OUTPUT_SAMPLES",
                actual: returned as u64,
                max: max_output_samples as u64,
            });
        }
        match fmt {
            DecompressFormat::Json => json_buf.push(s),
            DecompressFormat::Tsv | DecompressFormat::Jsonl => {
                write_sample_record(dst, fmt, s)?;
            }
        }
    }

    if matches!(fmt, DecompressFormat::Json) {
        write_decompress_json(dst, ts_kind, codec, &json_buf)?;
    }

    Ok((ts_kind, codec, returned))
}

fn cmd_decompress<W: Write>(args: &[OsString], out: &mut W) -> Result<(), Error> {
    let mut input_arg: Option<OsString> = None;
    let mut output_arg: Option<OsString> = None;
    let mut format = DecompressFormat::Tsv;
    let mut start_str: Option<String> = None;
    let mut end_str: Option<String> = None;
    let mut max_stream_bytes: u64 = MAX_STREAM_BYTES;
    let mut max_output_samples: usize = MAX_QUERY_RESULT_SAMPLES;
    let mut overwrite = false;

    let mut i = 0usize;
    while i < args.len() {
        let flag = require_utf8(&args[i], "flag")?;
        match flag.as_str() {
            "--input" => input_arg = Some(next_arg_os(args, &mut i, "--input")?),
            "--output" => output_arg = Some(next_arg_os(args, &mut i, "--output")?),
            "--format" => {
                let raw = require_utf8(&next_arg_os(args, &mut i, "--format")?, "--format")?;
                format = match raw.as_str() {
                    "tsv" => DecompressFormat::Tsv,
                    "jsonl" => DecompressFormat::Jsonl,
                    "json" => DecompressFormat::Json,
                    _ => {
                        return Err(Error::InvalidArgument {
                            detail: format!(
                                "--format must be 'tsv', 'jsonl', or 'json', got '{raw}'"
                            ),
                        });
                    }
                };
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
            "--max-stream-bytes" => {
                let raw = require_utf8(
                    &next_arg_os(args, &mut i, "--max-stream-bytes")?,
                    "--max-stream-bytes",
                )?;
                max_stream_bytes = parse_bounded_u64(
                    &raw,
                    "--max-stream-bytes",
                    MIN_STREAM_BYTES,
                    MAX_STREAM_BYTES,
                )?;
            }
            "--max-output-samples" => {
                let raw = require_utf8(
                    &next_arg_os(args, &mut i, "--max-output-samples")?,
                    "--max-output-samples",
                )?;
                max_output_samples = parse_bounded_usize(
                    &raw,
                    "--max-output-samples",
                    1,
                    MAX_OUTPUT_SAMPLES_CEILING,
                )?;
            }
            "--overwrite" => overwrite = true,
            other => {
                return Err(Error::InvalidArgument {
                    detail: format!("unknown flag '{other}' for decompress"),
                });
            }
        }
        i += 1;
    }

    let input_os = input_arg.ok_or_else(|| Error::InvalidArgument {
        detail: "decompress requires --input <path|->".to_string(),
    })?;
    let output_os = output_arg.ok_or_else(|| Error::InvalidArgument {
        detail: "decompress requires --output <path|->".to_string(),
    })?;
    if start_str.is_some() != end_str.is_some() {
        return Err(Error::InvalidArgument {
            detail: "decompress requires both --start and --end when filtering by range"
                .to_string(),
        });
    }

    if output_os == "-" {
        if input_os == "-" {
            let stdin = io::stdin();
            let _ = decompress_forward(
                stdin.lock(),
                out,
                format,
                start_str.as_deref(),
                end_str.as_deref(),
                max_stream_bytes,
                max_output_samples,
            )?;
        } else {
            let in_path = PathBuf::from(&input_os);
            if fs::metadata(&in_path)?.file_type().is_dir() {
                return Err(Error::InvalidArgument {
                    detail: "decompress --input path cannot be a directory".to_string(),
                });
            }
            let f = File::open(&in_path)?;
            let ft = f.metadata()?.file_type();
            if ft.is_dir() {
                return Err(Error::InvalidArgument {
                    detail: "decompress --input path cannot be a directory".to_string(),
                });
            }
            if ft.is_file() {
                let _ = decompress_seekable(
                    f,
                    out,
                    format,
                    start_str.as_deref(),
                    end_str.as_deref(),
                    max_stream_bytes,
                    max_output_samples,
                )?;
            } else {
                let _ = decompress_forward(
                    f,
                    out,
                    format,
                    start_str.as_deref(),
                    end_str.as_deref(),
                    max_stream_bytes,
                    max_output_samples,
                )?;
            }
        }
        Ok(())
    } else {
        let dst = PathBuf::from(&output_os);
        let (tmp_file, staged) = create_staged_output(&dst, overwrite)?;
        let mut bw = BufWriter::new(tmp_file);
        let (ts_kind, codec, returned) = if input_os == "-" {
            let stdin = io::stdin();
            decompress_forward(
                stdin.lock(),
                &mut bw,
                format,
                start_str.as_deref(),
                end_str.as_deref(),
                max_stream_bytes,
                max_output_samples,
            )?
        } else {
            let in_path = PathBuf::from(&input_os);
            if fs::metadata(&in_path)?.file_type().is_dir() {
                return Err(Error::InvalidArgument {
                    detail: "decompress --input path cannot be a directory".to_string(),
                });
            }
            let f = File::open(&in_path)?;
            let ft = f.metadata()?.file_type();
            if ft.is_dir() {
                return Err(Error::InvalidArgument {
                    detail: "decompress --input path cannot be a directory".to_string(),
                });
            }
            if ft.is_file() {
                decompress_seekable(
                    f,
                    &mut bw,
                    format,
                    start_str.as_deref(),
                    end_str.as_deref(),
                    max_stream_bytes,
                    max_output_samples,
                )?
            } else {
                decompress_forward(
                    f,
                    &mut bw,
                    format,
                    start_str.as_deref(),
                    end_str.as_deref(),
                    max_stream_bytes,
                    max_output_samples,
                )?
            }
        };
        bw.flush()?;
        let tmp_file = bw.into_inner().map_err(|e| Error::Io(e.into_error()))?;
        staged.publish(tmp_file)?;

        writeln!(
            out,
            "{{\"command\":\"decompress\",\"format\":\"chimpsf2\",\"ts_kind\":\"{}\",\"codec\":\"{}\",\"samples_returned\":{}}}",
            ts_kind.as_str(),
            codec.as_str(),
            returned
        )?;
        Ok(())
    }
}

enum BenchFormat {
    Json,
    Table,
}

fn cmd_benchmark<W: Write>(args: &[OsString], out: &mut W) -> Result<(), Error> {
    let mut cfg = BenchConfig::default();
    let mut format = BenchFormat::Json;

    let mut i = 0usize;
    while i < args.len() {
        let flag = require_utf8(&args[i], "flag")?;
        match flag.as_str() {
            "--datasets" => {
                let raw = require_utf8(&next_arg_os(args, &mut i, "--datasets")?, "--datasets")?;
                if raw == "all" {
                    cfg.datasets = BenchDatasetKind::ALL.to_vec();
                } else {
                    let mut parsed = Vec::new();
                    for part in raw.split(',') {
                        let name = part.trim();
                        if name.is_empty() {
                            return Err(Error::InvalidArgument {
                                detail: "--datasets contains empty entry".to_string(),
                            });
                        }
                        parsed.push(BenchDatasetKind::from_name(name)?);
                    }
                    cfg.datasets = parsed;
                }
            }
            "--samples" => {
                let raw = require_utf8(&next_arg_os(args, &mut i, "--samples")?, "--samples")?;
                cfg.sample_count = raw.parse::<usize>().map_err(|_| Error::InvalidArgument {
                    detail: format!("invalid usize for --samples: '{raw}'"),
                })?;
            }
            "--block-capacity" => {
                let raw = require_utf8(
                    &next_arg_os(args, &mut i, "--block-capacity")?,
                    "--block-capacity",
                )?;
                cfg.block_capacity = raw.parse::<u32>().map_err(|_| Error::InvalidArgument {
                    detail: format!("invalid u32 for --block-capacity: '{raw}'"),
                })?;
            }
            "--iterations" => {
                let raw =
                    require_utf8(&next_arg_os(args, &mut i, "--iterations")?, "--iterations")?;
                cfg.iterations = raw.parse::<u32>().map_err(|_| Error::InvalidArgument {
                    detail: format!("invalid u32 for --iterations: '{raw}'"),
                })?;
            }
            "--format" => {
                let raw = require_utf8(&next_arg_os(args, &mut i, "--format")?, "--format")?;
                format = match raw.as_str() {
                    "json" => BenchFormat::Json,
                    "table" => BenchFormat::Table,
                    _ => {
                        return Err(Error::InvalidArgument {
                            detail: format!("--format must be 'json' or 'table', got '{raw}'"),
                        });
                    }
                };
            }
            other => {
                return Err(Error::InvalidArgument {
                    detail: format!("unknown flag '{other}' for benchmark"),
                });
            }
        }
        i += 1;
    }

    let report = run_comparative_benchmark(&cfg)?;

    match format {
        BenchFormat::Json => {
            write!(
                out,
                "{{\"command\":\"benchmark\",\"sample_count\":{},\"block_capacity\":{},\"iterations\":{},\"datasets\":[",
                report.sample_count, report.block_capacity, report.iterations
            )?;
            for (di, res) in report.results.iter().enumerate() {
                if di > 0 {
                    write!(out, ",")?;
                }
                write!(
                    out,
                    "{{\"dataset\":\"{}\",\"sample_count\":{},\"block_capacity\":{},\"blocks\":{},\"dod_ts_bytes\":{},\"dod_bits_per_sample\":{},\"codecs\":[",
                    res.dataset.as_str(),
                    res.sample_count,
                    res.block_capacity,
                    res.blocks,
                    res.dod_ts_bytes,
                    format_finite_f64(res.dod_bits_per_sample, 4)
                )?;
                for (mi, m) in res.metrics.iter().enumerate() {
                    if mi > 0 {
                        write!(out, ",")?;
                    }
                    write!(
                        out,
                        "{{\"codec\":\"{}\",\"raw_val_bytes\":{},\"compressed_val_bytes\":{},\"stream_bytes\":{},\"val_bits_per_sample\":{},\"total_bits_per_sample\":{},\"encode_ns\":{},\"decode_ns\":{},\"encode_m_samples_per_sec\":{},\"decode_m_samples_per_sec\":{}}}",
                        m.codec.as_str(),
                        m.raw_val_bytes,
                        m.compressed_val_bytes,
                        m.stream_bytes,
                        format_finite_f64(m.val_bits_per_sample, 4),
                        format_finite_f64(m.total_bits_per_sample, 4),
                        m.encode_ns,
                        m.decode_ns,
                        format_finite_f64(m.encode_m_samples_per_sec, 4),
                        format_finite_f64(m.decode_m_samples_per_sec, 4)
                    )?;
                }
                write!(out, "]}}")?;
            }
            write!(out, "],\"fast_path\":[")?;
            for (fi, fp) in report.fast_path.iter().enumerate() {
                if fi > 0 {
                    write!(out, ",")?;
                }
                write!(
                    out,
                    "{{\"name\":\"{}\",\"scalar_encode_ns\":{},\"fast_encode_ns\":{},\"scalar_decode_ns\":{},\"fast_decode_ns\":{},\"encode_speedup\":{},\"decode_speedup\":{}}}",
                    fp.name,
                    fp.scalar_encode_ns,
                    fp.fast_encode_ns,
                    fp.scalar_decode_ns,
                    fp.fast_decode_ns,
                    format_finite_f64(fp.encode_speedup, 4),
                    format_finite_f64(fp.decode_speedup, 4)
                )?;
            }
            writeln!(out, "]}}")?;
        }
        BenchFormat::Table => {
            writeln!(
                out,
                "Benchmark: samples={} block_capacity={} iterations={}",
                report.sample_count, report.block_capacity, report.iterations
            )?;
            writeln!(
                out,
                "{:<22} {:<10} {:>8} {:>9} {:>10} {:>11} {:>11}",
                "Dataset", "Codec", "DoD b/s", "Val b/s", "Total b/s", "Enc Ms/s", "Dec Ms/s"
            )?;
            for res in &report.results {
                for m in &res.metrics {
                    writeln!(
                        out,
                        "{:<22} {:<10} {:>8.2} {:>9.2} {:>10.2} {:>11.2} {:>11.2}",
                        res.dataset.as_str(),
                        m.codec.as_str(),
                        res.dod_bits_per_sample,
                        m.val_bits_per_sample,
                        m.total_bits_per_sample,
                        m.encode_m_samples_per_sec,
                        m.decode_m_samples_per_sec
                    )?;
                }
            }
            writeln!(out, "\nFast-Path vs Scalar Comparison:")?;
            writeln!(
                out,
                "{:<10} {:>12} {:>12}",
                "Primitive", "Enc Speedup", "Dec Speedup"
            )?;
            for fp in &report.fast_path {
                writeln!(
                    out,
                    "{:<10} {:>11.2}x {:>11.2}x",
                    fp.name, fp.encode_speedup, fp.decode_speedup
                )?;
            }
        }
    }

    Ok(())
}
