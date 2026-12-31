#!/usr/bin/env bash
set -euo pipefail

export RUSTUP_AUTO_INSTALL=0
export CARGO_NET_OFFLINE=true

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

CURRENT_STEP_TMP=""
cleanup_on_exit() {
    if [ -n "${CURRENT_STEP_TMP:-}" ] && [ -d "$CURRENT_STEP_TMP" ]; then
        rm -rf "$CURRENT_STEP_TMP"
    fi
}
trap cleanup_on_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

preflight_offline_env() {
    python3 -I -B - <<'PY'
import sys
if sys.version_info < (3, 11):
    raise SystemExit(f"FAIL: Python >= 3.11 required for stdlib tomllib, found {sys.version}")
PY

    local toolchains
    toolchains="$(rustup toolchain list)"

    python3 -I -B - "$toolchains" <<'PY'
import sys

toolchains = sys.argv[1]
tc_lines = [line.strip() for line in toolchains.splitlines() if line.strip()]
if not any("(default)" in line or "(active" in line for line in tc_lines):
    raise SystemExit(f"FAIL: no active/default rustup toolchain installed offline:\n{toolchains}")
if not any(line == "1.85.0" or line.startswith("1.85.0-") for line in tc_lines):
    raise SystemExit(f"FAIL: required offline MSRV toolchain 1.85.0 is not installed:\n{toolchains}")
PY

    local default_comps msrv_comps
    default_comps="$(rustup component list --installed)"
    msrv_comps="$(rustup component list --toolchain 1.85.0 --installed)"

    python3 -I -B - "$default_comps" "$msrv_comps" <<'PY'
import sys

default_comps, msrv_comps = sys.argv[1], sys.argv[2]
for label, comps, req in [
    ("default", default_comps, ("clippy", "rustfmt")),
    ("1.85.0", msrv_comps, ("clippy",)),
]:
    lines = [line.strip() for line in comps.splitlines() if line.strip()]
    for name in req:
        if not any(line == name or line.startswith(f"{name}-") for line in lines):
            raise SystemExit(f"FAIL: missing offline component '{name}' on toolchain {label}")
print("OK: offline preflight passed (Python >= 3.11, default + 1.85.0 toolchains & components)")
PY
}

verify_lockfile_in_dir() {
    local dir="$1"
    python3 -I -B - "$dir" <<'PY'
import pathlib, sys, tomllib

root = pathlib.Path(sys.argv[1])
manifest = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
pkg = manifest.get("package", {})
if pkg.get("publish") is not False:
    raise SystemExit("FAIL: Cargo.toml must set publish = false")
if manifest.get("dependencies"):
    raise SystemExit(f"FAIL: unexpected [dependencies]: {manifest['dependencies']}")
if manifest.get("dev-dependencies"):
    raise SystemExit(f"FAIL: unexpected [dev-dependencies]: {manifest['dev-dependencies']}")

lock = tomllib.loads((root / "Cargo.lock").read_text(encoding="utf-8"))
lock_ver = lock.get("version")
if lock_ver not in (3, 4):
    raise SystemExit(f"FAIL: unexpected Cargo.lock version {lock_ver} (expected 3 or 4)")
packages = lock.get("package", [])
external = [
    p for p in packages
    if p.get("name") != "chimp-ts-micro" or "source" in p or "checksum" in p or "dependencies" in p
]
if external:
    raise SystemExit(f"FAIL: external packages or sources found in Cargo.lock: {external}")
if len(packages) != 1 or packages[0].get("version") != pkg.get("version"):
    raise SystemExit(f"FAIL: Cargo.lock root package mismatch: {packages}")
print(f"OK: Cargo.toml & Cargo.lock verified (0 external deps, lock v{lock_ver}, version={pkg['version']})")
PY
}

verify_scripts_in_dir() {
    local dir="$1"
    if [ -d "$dir/scripts" ]; then
        local sh_list
        sh_list="$(find "$dir/scripts" -type f -name '*.sh' | sort)"
        if [ -n "$sh_list" ]; then
            local -a sh_files=()
            mapfile -t sh_files <<< "$sh_list"
            local sh_file
            for sh_file in "${sh_files[@]}"; do
                bash -n "$sh_file" </dev/null
            done
        fi

        local py_list
        py_list="$(find "$dir/scripts" -type f -name '*.py' | sort)"
        if [ -n "$py_list" ]; then
            python3 -I -B - "$py_list" <<'PY'
import ast, pathlib, sys

for raw in sys.argv[1].splitlines():
    if not raw.strip():
        continue
    p = pathlib.Path(raw)
    tree = ast.parse(p.read_text(encoding="utf-8"), filename=str(p))
    for node in ast.walk(tree):
        if isinstance(node, ast.Assert):
            raise SystemExit(f"FAIL: forbidden assert statement in {p}:{node.lineno}")
PY
        fi
    fi
}

verify_top_level_tree_in_dir() {
    local dir="$1"
    local label="$2"
    python3 -I -B - "$dir" "$label" <<'PY'
import pathlib, sys

root = pathlib.Path(sys.argv[1])
label = sys.argv[2]
allowed = {"Cargo.toml", "Cargo.lock", "LICENSE", "README.md", ".gitignore", "src", "tests", "scripts", "assets"}
unexpected = sorted(p.name for p in root.iterdir() if p.name not in allowed)
if unexpected:
    raise SystemExit(f"FAIL: unexpected top-level entries at {label}: {unexpected}")
PY
}

run_bisect_range() {
    local range="$1"
    local expected_count="${2:-}"

    local rev_list_out
    rev_list_out="$(git rev-list --reverse "$range")"
    if [ -z "$rev_list_out" ]; then
        echo "FAIL: empty commit range: $range" >&2
        exit 1
    fi

    local -a commits=()
    mapfile -t commits <<< "$rev_list_out"

    if [ -n "$expected_count" ]; then
        if [[ "$expected_count" =~ ^[0-9]+$ ]]; then
            :
        else
            echo "FAIL: --expected-count must be a non-negative integer, got '$expected_count'" >&2
            exit 2
        fi
        if [ "${#commits[@]}" -ne "$expected_count" ]; then
            echo "FAIL: expected $expected_count commits in $range, found ${#commits[@]}" >&2
            exit 1
        fi
    fi

    local verified=0
    local sha
    for sha in "${commits[@]}"; do
        CURRENT_STEP_TMP="$(mktemp -d "${TMPDIR:-/tmp}/chimp-ts-micro-bisect-XXXXXX")"
        local work_dir="$CURRENT_STEP_TMP/src"
        local target_stable="$CURRENT_STEP_TMP/target-stable"
        local target_msrv="$CURRENT_STEP_TMP/target-msrv"
        local manifest="$work_dir/Cargo.toml"
        mkdir -p "$work_dir"

        git archive --format=tar -o "$CURRENT_STEP_TMP/commit.tar" "$sha" </dev/null
        tar -xf "$CURRENT_STEP_TMP/commit.tar" -C "$work_dir" </dev/null
        rm -f "$CURRENT_STEP_TMP/commit.tar"

        verify_top_level_tree_in_dir "$work_dir" "$sha"
        verify_lockfile_in_dir "$work_dir"
        verify_scripts_in_dir "$work_dir"

        echo "=== Bisect verifying $sha ($((verified + 1))/${#commits[@]}) ==="
        CARGO_TARGET_DIR="$target_stable" cargo fmt --check --manifest-path "$manifest" </dev/null
        CARGO_TARGET_DIR="$target_stable" cargo clippy --offline --locked --manifest-path "$manifest" --all-targets -- -D warnings </dev/null
        CARGO_TARGET_DIR="$target_stable" cargo clippy --offline --locked --manifest-path "$manifest" --all-targets --features mutants -- -D warnings </dev/null
        CHIMP_TS_STRICT_TREE=1 CARGO_TARGET_DIR="$target_stable" cargo test --offline --locked --manifest-path "$manifest" </dev/null
        CHIMP_TS_STRICT_TREE=1 CARGO_TARGET_DIR="$target_stable" cargo test --offline --locked --manifest-path "$manifest" --features mutants </dev/null

        CARGO_TARGET_DIR="$target_msrv" cargo +1.85.0 clippy --offline --locked --manifest-path "$manifest" --all-targets -- -D warnings </dev/null
        CARGO_TARGET_DIR="$target_msrv" cargo +1.85.0 clippy --offline --locked --manifest-path "$manifest" --all-targets --features mutants -- -D warnings </dev/null
        CHIMP_TS_STRICT_TREE=1 CARGO_TARGET_DIR="$target_msrv" cargo +1.85.0 test --offline --locked --manifest-path "$manifest" </dev/null
        CHIMP_TS_STRICT_TREE=1 CARGO_TARGET_DIR="$target_msrv" cargo +1.85.0 test --offline --locked --manifest-path "$manifest" --features mutants </dev/null

        rm -rf "$CURRENT_STEP_TMP"
        CURRENT_STEP_TMP=""
        verified=$((verified + 1))
    done

    if [ "$verified" -ne "${#commits[@]}" ]; then
        echo "FAIL: verified $verified commits, expected ${#commits[@]}" >&2
        exit 1
    fi
    echo "OK: bisect verified all $verified commits in fresh archives and fresh target dirs"
}

run_full_verification() {
    verify_lockfile_in_dir "$REPO_ROOT"
    verify_scripts_in_dir "$REPO_ROOT"

    CURRENT_STEP_TMP="$(mktemp -d "${TMPDIR:-/tmp}/chimp-ts-micro-verify-XXXXXX")"
    local work_dir="$CURRENT_STEP_TMP/src"
    local target_stable="$CURRENT_STEP_TMP/target-stable"
    local target_msrv="$CURRENT_STEP_TMP/target-msrv"
    local manifest="$work_dir/Cargo.toml"
    mkdir -p "$work_dir"

    git archive --format=tar -o "$CURRENT_STEP_TMP/head.tar" HEAD </dev/null
    tar -xf "$CURRENT_STEP_TMP/head.tar" -C "$work_dir" </dev/null
    rm -f "$CURRENT_STEP_TMP/head.tar"

    verify_top_level_tree_in_dir "$work_dir" "HEAD"
    verify_lockfile_in_dir "$work_dir"
    verify_scripts_in_dir "$work_dir"

    echo "=== Verifying clean archive HEAD on stable ==="
    CARGO_TARGET_DIR="$target_stable" cargo fmt --check --manifest-path "$manifest" </dev/null
    CARGO_TARGET_DIR="$target_stable" cargo clippy --offline --locked --manifest-path "$manifest" --all-targets -- -D warnings </dev/null
    CARGO_TARGET_DIR="$target_stable" cargo clippy --offline --locked --manifest-path "$manifest" --all-targets --features mutants -- -D warnings </dev/null
    CHIMP_TS_STRICT_TREE=1 CARGO_TARGET_DIR="$target_stable" cargo test --offline --locked --manifest-path "$manifest" </dev/null
    CHIMP_TS_STRICT_TREE=1 CARGO_TARGET_DIR="$target_stable" cargo test --offline --locked --manifest-path "$manifest" --features mutants </dev/null

    echo "=== Verifying clean archive HEAD on MSRV 1.85.0 ==="
    CARGO_TARGET_DIR="$target_msrv" cargo +1.85.0 clippy --offline --locked --manifest-path "$manifest" --all-targets -- -D warnings </dev/null
    CARGO_TARGET_DIR="$target_msrv" cargo +1.85.0 clippy --offline --locked --manifest-path "$manifest" --all-targets --features mutants -- -D warnings </dev/null
    CHIMP_TS_STRICT_TREE=1 CARGO_TARGET_DIR="$target_msrv" cargo +1.85.0 test --offline --locked --manifest-path "$manifest" </dev/null
    CHIMP_TS_STRICT_TREE=1 CARGO_TARGET_DIR="$target_msrv" cargo +1.85.0 test --offline --locked --manifest-path "$manifest" --features mutants </dev/null

    echo "=== Verifying release build, tests, and reproducible SVG plates ==="
    CHIMP_TS_STRICT_TREE=1 CARGO_TARGET_DIR="$target_stable" cargo test --offline --locked --release --manifest-path "$manifest" </dev/null
    CARGO_TARGET_DIR="$target_stable" cargo build --offline --locked --release --manifest-path "$manifest" </dev/null

    local release_bin="$target_stable/release/chimp-ts-micro"
    python3 -I -B "$work_dir/scripts/gen_plates.py" \
        --check-ratio-svg \
        --bin "$release_bin" \
        --assets-dir "$work_dir/assets" </dev/null
    python3 -I -B "$work_dir/scripts/gen_plates.py" \
        --verify-svg-hygiene \
        --assets-dir "$work_dir/assets" </dev/null

    rm -rf "$CURRENT_STEP_TMP"
    CURRENT_STEP_TMP=""
    echo "OK: full offline verification passed"
}

BISECT_RANGE=""
EXPECTED_COUNT=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --bisect-range)
            if [ "$#" -lt 2 ]; then
                echo "FAIL: --bisect-range requires a git revision range" >&2
                exit 2
            fi
            BISECT_RANGE="$2"
            shift 2
            ;;
        --expected-count)
            if [ "$#" -lt 2 ]; then
                echo "FAIL: --expected-count requires an integer" >&2
                exit 2
            fi
            EXPECTED_COUNT="$2"
            if [[ "$EXPECTED_COUNT" =~ ^[0-9]+$ ]]; then
                :
            else
                echo "FAIL: --expected-count must be a non-negative integer, got '$EXPECTED_COUNT'" >&2
                exit 2
            fi
            shift 2
            ;;
        *)
            echo "FAIL: unknown argument '$1'" >&2
            exit 2
            ;;
    esac
done

preflight_offline_env

if [ -n "$BISECT_RANGE" ]; then
    run_bisect_range "$BISECT_RANGE" "$EXPECTED_COUNT"
else
    run_full_verification
fi
