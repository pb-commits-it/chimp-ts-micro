#!/usr/bin/env python3
"""Offline stdlib-only SVG benchmark plate generator and verifier for chimp-ts-micro.

Generates:
  - assets/compression_ratio_plate.svg (100% deterministic; zero host or timing fields)
  - assets/throughput_plate.svg (measured --release throughput + scalar-vs-fast-path speedups
    with pinned provenance: CPU model, logical CPU count, rustc -V, OS/arch, and repro command)

Strict rules: stdlib-only, zero assert statements, lowercase 6-digit hex colors,
zero external links, zero hostname/username/home/absolute-path provenance leakage.
"""

from __future__ import annotations

import argparse
import getpass
import html
import json
import os
import pathlib
import platform
import re
import socket
import subprocess
import sys
from typing import Any


DEFAULT_SAMPLES = 32768
DEFAULT_BLOCK_CAPACITY = 256
DEFAULT_ITERATIONS = 5

RATIO_SVG_NAME = "compression_ratio_plate.svg"
THROUGHPUT_SVG_NAME = "throughput_plate.svg"

SVG_NS = "http://www.w3.org/2000/svg"

DATASET_LABELS = {
    "steady_telemetry": "Steady Telemetry",
    "random_walk_finance": "Random-Walk Finance",
    "step_quantized_sensor": "Step-Quantized Sensor",
    "bursty_iot_jitter": "Bursty IoT Jitter",
    "adversarial_specials": "Adversarial Specials",
}

CODEC_COLORS = {
    "gorilla": "#d97706",
    "chimp128": "#2563eb",
    "patas": "#16a34a",
}

CODEC_LABELS = {
    "gorilla": "Gorilla",
    "chimp128": "Chimp128",
    "patas": "Patas",
}

FAST_LABELS = {
    "dod": "DoD",
    "gorilla": "Gorilla",
    "chimp128": "Chimp128",
    "patas": "Patas",
    "crc32c": "CRC-32C",
}


def fail(msg: str) -> None:
    raise SystemExit(f"FAIL: {msg}")


def run_benchmark_json(
    bin_path: pathlib.Path,
    samples: int,
    block_capacity: int,
    iterations: int,
) -> dict[str, Any]:
    if not bin_path.is_file():
        fail(f"benchmark binary not found: {bin_path}")
    cmd = [
        str(bin_path),
        "benchmark",
        "--datasets",
        "all",
        "--samples",
        str(samples),
        "--block-capacity",
        str(block_capacity),
        "--iterations",
        str(iterations),
        "--format",
        "json",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        fail(f"benchmark command failed (rc={proc.returncode}): {proc.stderr.strip()}")
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        fail(f"invalid JSON from benchmark command: {exc}")
    if data.get("command") != "benchmark" or not data.get("datasets"):
        fail("unexpected benchmark JSON schema")
    return data


def detect_cpu_model() -> str:
    cpuinfo = pathlib.Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.lower().startswith("model name"):
                parts = line.split(":", 1)
                if len(parts) == 2 and parts[1].strip():
                    return " ".join(parts[1].strip().split())
    proc = platform.processor().strip()
    if proc:
        return " ".join(proc.split())
    return platform.machine() or "unknown-cpu"


def detect_rustc_version() -> str:
    env = dict(os.environ)
    env["RUSTUP_AUTO_INSTALL"] = "0"
    proc = subprocess.run(
        ["rustc", "-V"],
        capture_output=True,
        text=True,
        check=False,
        env=env,
    )
    if proc.returncode != 0:
        fail(f"rustc -V failed: {proc.stderr.strip()}")
    return " ".join(proc.stdout.strip().split())


def esc(text: str) -> str:
    return html.escape(text, quote=True)


def render_compression_ratio_svg(report: dict[str, Any]) -> str:
    datasets = report["datasets"]
    sample_count = int(report["sample_count"])
    block_cap = int(report["block_capacity"])

    width = 960
    height = 560
    margin_left = 195
    margin_right = 70
    chart_top = 112
    plot_width = width - margin_left - margin_right
    max_bits = 80.0
    group_height = 76
    bar_height = 16
    bar_gap = 4

    lines: list[str] = [
        f'<svg xmlns="{SVG_NS}" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" aria-label="Compression ratio comparison across float64 codecs">',
        f'  <rect x="0" y="0" width="{width}" height="{height}" fill="#f8fafc" rx="10" ry="10" />',
        '  <g font-family="ui-sans-serif, system-ui, -apple-system, sans-serif">',
        '    <text x="28" y="38" font-size="20" font-weight="700" fill="#0f172a">chimp-ts-micro v0.2.0 · Float64 Value Compression (Bits / Sample)</text>',
        f'    <text x="28" y="60" font-size="12" fill="#475569">Deterministic bit-exact value payload size across 5 synthetic workloads (samples={sample_count}, block_capacity={block_cap}, lower is better; raw IEEE-754 = 64.0 bits/sample)</text>',
    ]

    # Legend
    legend_x = 28
    legend_y = 78
    for codec_key in ("gorilla", "chimp128", "patas"):
        color = CODEC_COLORS[codec_key]
        label = CODEC_LABELS[codec_key]
        lines.append(
            f'    <rect x="{legend_x}" y="{legend_y}" width="14" height="14" fill="{color}" rx="2" ry="2" />'
        )
        lines.append(
            f'    <text x="{legend_x + 20}" y="{legend_y + 11}" font-size="12" font-weight="600" fill="#1e293b">{esc(label)}</text>'
        )
        legend_x += 118
    lines.append(
        f'    <line x1="{legend_x}" y1="{legend_y + 7}" x2="{legend_x + 18}" y2="{legend_y + 7}" stroke="#dc2626" stroke-width="2" stroke-dasharray="4 3" />'
    )
    lines.append(
        f'    <text x="{legend_x + 24}" y="{legend_y + 11}" font-size="12" fill="#991b1b">Uncompressed 64.0 b/s</text>'
    )

    chart_bottom = chart_top + len(datasets) * group_height - 10

    # Vertical gridlines
    for tick in (0, 16, 32, 48, 64, 80):
        tx = margin_left + (tick / max_bits) * plot_width
        stroke = "#dc2626" if tick == 64 else "#e2e8f0"
        dash = ' stroke-dasharray="4 3"' if tick == 64 else ""
        sw = "1.5" if tick == 64 else "1"
        lines.append(
            f'    <line x1="{tx:.1f}" y1="{chart_top - 6}" x2="{tx:.1f}" y2="{chart_bottom}" stroke="{stroke}" stroke-width="{sw}"{dash} />'
        )
        lines.append(
            f'    <text x="{tx:.1f}" y="{chart_bottom + 18}" text-anchor="middle" font-size="11" fill="#475569">{tick} b/s</text>'
        )

    # Dataset grouped horizontal bars
    for d_idx, ds in enumerate(datasets):
        ds_key = ds["dataset"]
        ds_label = DATASET_LABELS.get(ds_key, ds_key)
        dod_bps = float(ds["dod_bits_per_sample"])
        gy = chart_top + d_idx * group_height

        lines.append(
            f'    <text x="{margin_left - 12}" y="{gy + 22}" text-anchor="end" font-size="13" font-weight="600" fill="#0f172a">{esc(ds_label)}</text>'
        )
        lines.append(
            f'    <text x="{margin_left - 12}" y="{gy + 40}" text-anchor="end" font-size="11" fill="#64748b">DoD ts: {dod_bps:.2f} b/s</text>'
        )

        codec_map = {m["codec"]: m for m in ds["codecs"]}
        for c_idx, codec_key in enumerate(("gorilla", "chimp128", "patas")):
            metric = codec_map.get(codec_key)
            if metric is None:
                fail(f"missing codec '{codec_key}' in dataset '{ds_key}'")
            val_bps = float(metric["val_bits_per_sample"])
            clamped = min(val_bps, max_bits)
            bw = max(2.0, (clamped / max_bits) * plot_width)
            by = gy + c_idx * (bar_height + bar_gap)
            color = CODEC_COLORS[codec_key]
            lines.append(
                f'    <rect x="{margin_left}" y="{by}" width="{bw:.1f}" height="{bar_height}" fill="{color}" rx="2" ry="2" />'
            )
            lines.append(
                f'    <text x="{margin_left + bw + 6:.1f}" y="{by + 12}" font-size="11" font-weight="600" fill="#1e293b">{val_bps:.2f} b/s</text>'
            )

    lines.append(
        f'    <text x="28" y="{height - 16}" font-size="11" fill="#64748b">Repro: cargo run --offline --locked --release -- benchmark --samples {sample_count} --block-capacity {block_cap} --iterations 1 --format json</text>'
    )
    lines.append("  </g>")
    lines.append("</svg>")
    return "\n".join(lines) + "\n"


def render_throughput_svg(
    report: dict[str, Any],
    cpu_model: str,
    logical_cpus: int,
    rustc_ver: str,
    os_arch: str,
) -> str:
    datasets = report["datasets"]
    fast_path = report.get("fast_path", [])
    sample_count = int(report["sample_count"])
    block_cap = int(report["block_capacity"])
    iterations = int(report["iterations"])

    # Aggregate mean encode/decode throughput across all 5 datasets per codec.
    codec_totals: dict[str, tuple[float, float, int]] = {
        "gorilla": (0.0, 0.0, 0),
        "chimp128": (0.0, 0.0, 0),
        "patas": (0.0, 0.0, 0),
    }
    for ds in datasets:
        for m in ds["codecs"]:
            key = m["codec"]
            if key in codec_totals:
                enc_sum, dec_sum, cnt = codec_totals[key]
                codec_totals[key] = (
                    enc_sum + float(m["encode_m_samples_per_sec"]),
                    dec_sum + float(m["decode_m_samples_per_sec"]),
                    cnt + 1,
                )

    codec_means: list[tuple[str, float, float]] = []
    max_msps = 10.0
    for key in ("gorilla", "chimp128", "patas"):
        enc_sum, dec_sum, cnt = codec_totals[key]
        if cnt == 0:
            fail(f"missing throughput samples for codec '{key}'")
        enc_avg = enc_sum / cnt
        dec_avg = dec_sum / cnt
        max_msps = max(max_msps, enc_avg, dec_avg)
        codec_means.append((key, enc_avg, dec_avg))

    axis_max = float(int((max_msps * 1.15 + 49) // 50) * 50)
    if axis_max < 50.0:
        axis_max = 50.0

    width = 960
    height = 540
    lines: list[str] = [
        f'<svg xmlns="{SVG_NS}" viewBox="0 0 {width} {height}" width="{width}" height="{height}" role="img" aria-label="Measured release throughput and fast-path speedup comparison">',
        f'  <rect x="0" y="0" width="{width}" height="{height}" fill="#f8fafc" rx="10" ry="10" />',
        '  <g font-family="ui-sans-serif, system-ui, -apple-system, sans-serif">',
        '    <text x="28" y="38" font-size="20" font-weight="700" fill="#0f172a">chimp-ts-micro v0.2.0 · Measured Release Throughput &amp; Safe Fast-Path Speedup</text>',
        f'    <text x="28" y="59" font-size="11.5" fill="#475569">Provenance: {esc(cpu_model)} ({logical_cpus} logical CPUs) · {esc(os_arch)} · {esc(rustc_ver)} · samples={sample_count}, block_capacity={block_cap}, iterations={iterations}</text>',
    ]

    # Left panel: Mean Encode / Decode Throughput across 5 workloads (M samples/s)
    lp_x = 128
    lp_top = 112
    lp_w = 340
    lines.append(
        '    <text x="28" y="92" font-size="14" font-weight="700" fill="#0f172a">Mean Codec Throughput (5 Workloads, M samples/s)</text>'
    )
    lines.append('    <rect x="28" y="102" width="12" height="10" fill="#2563eb" rx="2" ry="2" />')
    lines.append('    <text x="45" y="111" font-size="11" fill="#334155">Encode</text>')
    lines.append('    <rect x="108" y="102" width="12" height="10" fill="#0d9488" rx="2" ry="2" />')
    lines.append('    <text x="125" y="111" font-size="11" fill="#334155">Decode</text>')

    bar_top = lp_top + 20
    row_h = 84
    bar_h = 22
    lp_bottom = bar_top + len(codec_means) * row_h - 14

    for step in range(5):
        val = axis_max * (step / 4.0)
        tx = lp_x + (val / axis_max) * lp_w
        lines.append(
            f'    <line x1="{tx:.1f}" y1="{bar_top - 6}" x2="{tx:.1f}" y2="{lp_bottom}" stroke="#e2e8f0" stroke-width="1" />'
        )
        lines.append(
            f'    <text x="{tx:.1f}" y="{lp_bottom + 18}" text-anchor="middle" font-size="10.5" fill="#475569">{val:.0f}</text>'
        )

    for idx, (key, enc_avg, dec_avg) in enumerate(codec_means):
        ry = bar_top + idx * row_h
        label = CODEC_LABELS[key]
        lines.append(
            f'    <text x="{lp_x - 10}" y="{ry + 28}" text-anchor="end" font-size="13" font-weight="600" fill="#0f172a">{esc(label)}</text>'
        )
        enc_w = max(2.0, (enc_avg / axis_max) * lp_w)
        dec_w = max(2.0, (dec_avg / axis_max) * lp_w)
        lines.append(
            f'    <rect x="{lp_x}" y="{ry}" width="{enc_w:.1f}" height="{bar_h}" fill="#2563eb" rx="2" ry="2" />'
        )
        lines.append(
            f'    <text x="{lp_x + enc_w + 6:.1f}" y="{ry + 15}" font-size="11" font-weight="600" fill="#1e293b">{enc_avg:.1f} Ms/s</text>'
        )
        lines.append(
            f'    <rect x="{lp_x}" y="{ry + bar_h + 6}" width="{dec_w:.1f}" height="{bar_h}" fill="#0d9488" rx="2" ry="2" />'
        )
        lines.append(
            f'    <text x="{lp_x + dec_w + 6:.1f}" y="{ry + bar_h + 21}" font-size="11" font-weight="600" fill="#1e293b">{dec_avg:.1f} Ms/s</text>'
        )

    # Right panel: Safe Fast-Path Speedup vs Byte-Loop Scalar Reference (steady_telemetry)
    rp_x = 615
    rp_w = 270
    lines.append(
        '    <text x="530" y="92" font-size="14" font-weight="700" fill="#0f172a">Safe Fast-Path Speedup vs Scalar (x)</text>'
    )
    lines.append('    <rect x="530" y="102" width="12" height="10" fill="#7c3aed" rx="2" ry="2" />')
    lines.append('    <text x="547" y="111" font-size="11" fill="#334155">Encode / Hash</text>')
    lines.append('    <rect x="648" y="102" width="12" height="10" fill="#059669" rx="2" ry="2" />')
    lines.append('    <text x="665" y="111" font-size="11" fill="#334155">Decode</text>')

    max_sp = 2.0
    for fp in fast_path:
        max_sp = max(max_sp, float(fp["encode_speedup"]), float(fp["decode_speedup"]))
    sp_axis = float(int(max_sp * 1.15) + 1)
    if sp_axis < 4.0:
        sp_axis = 4.0

    fp_row_h = 56
    fp_bar_h = 16
    rp_bottom = bar_top + len(fast_path) * fp_row_h - 10

    for step in range(5):
        val = sp_axis * (step / 4.0)
        tx = rp_x + (val / sp_axis) * rp_w
        lines.append(
            f'    <line x1="{tx:.1f}" y1="{bar_top - 6}" x2="{tx:.1f}" y2="{rp_bottom}" stroke="#e2e8f0" stroke-width="1" />'
        )
        lines.append(
            f'    <text x="{tx:.1f}" y="{rp_bottom + 18}" text-anchor="middle" font-size="10.5" fill="#475569">{val:.1f}x</text>'
        )
    # 1.0x baseline marker
    one_x = rp_x + (1.0 / sp_axis) * rp_w
    lines.append(
        f'    <line x1="{one_x:.1f}" y1="{bar_top - 6}" x2="{one_x:.1f}" y2="{rp_bottom}" stroke="#64748b" stroke-width="1.2" stroke-dasharray="3 3" />'
    )

    for idx, fp in enumerate(fast_path):
        name = fp["name"]
        label = FAST_LABELS.get(name, name)
        enc_sp = float(fp["encode_speedup"])
        dec_sp = float(fp["decode_speedup"])
        ry = bar_top + idx * fp_row_h
        lines.append(
            f'    <text x="{rp_x - 10}" y="{ry + 22}" text-anchor="end" font-size="12.5" font-weight="600" fill="#0f172a">{esc(label)}</text>'
        )
        ew = max(2.0, (min(enc_sp, sp_axis) / sp_axis) * rp_w)
        dw = max(2.0, (min(dec_sp, sp_axis) / sp_axis) * rp_w)
        lines.append(
            f'    <rect x="{rp_x}" y="{ry}" width="{ew:.1f}" height="{fp_bar_h}" fill="#7c3aed" rx="2" ry="2" />'
        )
        lines.append(
            f'    <text x="{rp_x + ew + 5:.1f}" y="{ry + 12}" font-size="10.5" font-weight="600" fill="#1e293b">{enc_sp:.2f}x</text>'
        )
        lines.append(
            f'    <rect x="{rp_x}" y="{ry + fp_bar_h + 4}" width="{dw:.1f}" height="{fp_bar_h}" fill="#059669" rx="2" ry="2" />'
        )
        lines.append(
            f'    <text x="{rp_x + dw + 5:.1f}" y="{ry + fp_bar_h + 16}" font-size="10.5" font-weight="600" fill="#1e293b">{dec_sp:.2f}x</text>'
        )

    lines.append(
        '    <text x="28" y="492" font-size="11" fill="#475569">Safe Rust (#![forbid(unsafe_code)], zero SIMD intrinsics): u128 shift-register BitWriter/BitReader, Slicing-by-8 CRC-32C, QLZ_LUT, O(1)-reset workspace.</text>'
    )
    lines.append(
        f'    <text x="28" y="514" font-size="11" fill="#64748b">Repro: python3 -I -B scripts/gen_plates.py --generate --bin target/release/chimp-ts-micro --samples {sample_count} --block-capacity {block_cap} --iterations {iterations}</text>'
    )
    lines.append("  </g>")
    lines.append("</svg>")
    return "\n".join(lines) + "\n"


def verify_svg_hygiene(assets_dir: pathlib.Path) -> None:
    expected_files = [assets_dir / RATIO_SVG_NAME, assets_dir / THROUGHPUT_SVG_NAME]
    for p in expected_files:
        if not p.is_file():
            fail(f"expected SVG asset missing: {p}")

    svg_files = sorted(assets_dir.glob("*.svg"))
    if not svg_files:
        fail(f"no SVG files found in {assets_dir}")

    hostname = socket.gethostname().strip()
    username = getpass.getuser().strip()
    home_dir = os.environ.get("HOME", "").strip()

    event_handler_re = re.compile(r"<[^>]*\bon[a-z]+\s*=", re.IGNORECASE)
    ext_link_re = re.compile(
        r"""(?:xlink:href|href)\s*=\s*["']\s*https?://|url\(\s*["']?\s*https?://""",
        re.IGNORECASE,
    )
    any_http_re = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
    short_hex_re = re.compile(r"#[0-9A-F]{3}\b")

    for svg_path in svg_files:
        text = svg_path.read_text(encoding="utf-8")
        stripped = text.strip()
        if not stripped.startswith("<svg") or not stripped.endswith("</svg>"):
            fail(f"{svg_path.name} must start with <svg and end with </svg>")
        low = text.lower()
        if "<script" in low or "javascript:" in low:
            fail(f"{svg_path.name} contains forbidden script content")
        if event_handler_re.search(text):
            fail(f"{svg_path.name} contains inline event handler")
        if ext_link_re.search(text):
            fail(f"{svg_path.name} contains external href/url link")
        for match in any_http_re.findall(text):
            if match != SVG_NS:
                fail(f"{svg_path.name} contains non-namespace URL: {match}")
        if short_hex_re.search(text):
            fail(f"{svg_path.name} contains uppercase 3-digit hex color")
        for bad_path in ("/home/", "/Users/", "/root/", "/tmp/", "C:\\"):
            if bad_path in text:
                fail(f"{svg_path.name} contains absolute host path token '{bad_path}'")
        if home_dir and len(home_dir) >= 4 and home_dir in text:
            fail(f"{svg_path.name} leaks HOME directory path")
        if hostname and len(hostname) >= 3 and re.search(rf"\b{re.escape(hostname)}\b", text):
            fail(f"{svg_path.name} leaks host machine name")
        if username and len(username) >= 3 and re.search(rf"\b{re.escape(username)}\b", text):
            fail(f"{svg_path.name} leaks local username")

    print(f"OK: SVG hygiene verified across {len(svg_files)} plate(s)")


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate or verify chimp-ts-micro SVG plates.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--generate", action="store_true", help="Generate both SVG plates")
    mode.add_argument(
        "--check-ratio-svg",
        action="store_true",
        help="Recompute compression_ratio_plate.svg and verify byte-exact equality",
    )
    mode.add_argument(
        "--verify-svg-hygiene",
        action="store_true",
        help="Verify self-contained SVG structure and provenance hygiene",
    )
    parser.add_argument("--bin", type=pathlib.Path, help="Path to release chimp-ts-micro binary")
    parser.add_argument(
        "--assets-dir",
        type=pathlib.Path,
        default=pathlib.Path("assets"),
        help="Directory holding SVG plates (default: assets)",
    )
    parser.add_argument("--samples", type=int, default=DEFAULT_SAMPLES)
    parser.add_argument("--block-capacity", type=int, default=DEFAULT_BLOCK_CAPACITY)
    parser.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS)
    parser.add_argument("--json-out", type=pathlib.Path, default=None)

    args = parser.parse_args()

    if args.verify_svg_hygiene:
        verify_svg_hygiene(args.assets_dir)
        return 0

    if args.bin is None:
        fail("--bin <path> is required for --generate and --check-ratio-svg")

    if args.check_ratio_svg:
        report = run_benchmark_json(args.bin, args.samples, args.block_capacity, 1)
        expected_svg = render_compression_ratio_svg(report)
        ratio_path = args.assets_dir / RATIO_SVG_NAME
        if not ratio_path.is_file():
            fail(f"ratio SVG missing: {ratio_path}")
        actual_svg = ratio_path.read_text(encoding="utf-8")
        if actual_svg != expected_svg:
            fail(f"{ratio_path} is out of date with deterministic benchmark ratios")
        print(f"OK: {RATIO_SVG_NAME} matches deterministic benchmark output byte-for-byte")
        return 0

    report = run_benchmark_json(args.bin, args.samples, args.block_capacity, args.iterations)
    args.assets_dir.mkdir(parents=True, exist_ok=True)

    ratio_svg = render_compression_ratio_svg(report)
    (args.assets_dir / RATIO_SVG_NAME).write_text(ratio_svg, encoding="utf-8")

    cpu_model = detect_cpu_model()
    logical_cpus = os.cpu_count() or 1
    rustc_ver = detect_rustc_version()
    os_arch = f"{platform.system()} {platform.machine()}"

    throughput_svg = render_throughput_svg(report, cpu_model, logical_cpus, rustc_ver, os_arch)
    (args.assets_dir / THROUGHPUT_SVG_NAME).write_text(throughput_svg, encoding="utf-8")

    if args.json_out is not None:
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    verify_svg_hygiene(args.assets_dir)
    print(f"OK: generated {RATIO_SVG_NAME} and {THROUGHPUT_SVG_NAME} in {args.assets_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
