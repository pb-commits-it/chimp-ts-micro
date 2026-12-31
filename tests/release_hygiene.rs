#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn collect_dir_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read directory {}: {e}", dir.display()))
        .map(|entry| entry.expect("read dir entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_dir_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn collect_scanned_files(exclude_self: bool) -> Vec<PathBuf> {
    let root = repo_root();
    let mut files = vec![root.join("Cargo.toml"), root.join("README.md")];
    collect_dir_files(&root.join("src"), &mut files);
    collect_dir_files(&root.join("tests"), &mut files);
    for extra_dir in ["scripts", "assets"] {
        let dir = root.join(extra_dir);
        if dir.is_dir() {
            collect_dir_files(&dir, &mut files);
        }
    }
    if exclude_self {
        let self_path = root.join("tests").join("release_hygiene.rs");
        files.retain(|p| p != &self_path);
    }
    files.sort();
    files
}

fn rel_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}

fn is_upper_ref_token(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'F' {
        return false;
    }
    let rest = &bytes[1..];
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits != 1 && digits != 2 {
        return false;
    }
    let tail = &rest[digits..];
    tail.is_empty() || (tail.len() == 1 && tail[0].is_ascii_lowercase())
}

fn is_lower_f_segment(part: &str) -> bool {
    if part == "f32" || part == "f64" {
        return false;
    }
    let bytes = part.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'f' {
        return false;
    }
    let rest = &bytes[1..];
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    if digits != 1 && digits != 2 {
        return false;
    }
    let tail = &rest[digits..];
    tail.is_empty() || (tail.len() == 1 && tail[0].is_ascii_lowercase())
}

fn is_lower_ac_segment(part: &str) -> bool {
    let bytes = part.as_bytes();
    bytes.len() == 4
        && bytes[0] == b'a'
        && bytes[1] == b'c'
        && bytes[2].is_ascii_digit()
        && bytes[3].is_ascii_digit()
}

fn has_ac_dash_digits(line: &str) -> bool {
    let needle = ["A", "C-"].concat();
    let bytes = line.as_bytes();
    let mut start = 0;
    while let Some(pos) = line[start..].find(&needle) {
        let abs = start + pos;
        let boundary_before =
            abs == 0 || !(bytes[abs - 1].is_ascii_alphanumeric() || bytes[abs - 1] == b'_');
        let after = abs + needle.len();
        let digit_after = after < bytes.len() && bytes[after].is_ascii_digit();
        if boundary_before && digit_after {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn find_planning_or_ref_hits(line: &str) -> Vec<String> {
    let mut hits = Vec::new();

    let banned_substrings = [
        ["plan", ".md"].concat(),
        ["research", ".md"].concat(),
        ["\"sli", "ce\": \"S", "1\""].concat(),
        ["design ", "packet"].concat(),
        ["frozen ", "packet"].concat(),
        ["PACKET", "_FIXTURES"].concat(),
        ["matches_", "packet"].concat(),
        ["HAND-", "DERIVED"].concat(),
    ];
    for pat in &banned_substrings {
        if line.contains(pat.as_str()) {
            hits.push(pat.clone());
        }
    }

    if has_ac_dash_digits(line) {
        hits.push(["A", "C-<digits>"].concat());
    }

    let standalone_slice_tag = ["S", "1"].concat();
    for tok in line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if tok.is_empty() || tok.starts_with("0x") || tok.starts_with("0X") {
            continue;
        }
        if tok == standalone_slice_tag {
            hits.push(tok.to_string());
            continue;
        }
        if is_upper_ref_token(tok) {
            hits.push(tok.to_string());
            continue;
        }
        if tok.contains('_') {
            let parts: Vec<&str> = tok.split('_').collect();
            for (idx, part) in parts.iter().enumerate() {
                if idx + 1 < parts.len() {
                    if is_lower_ac_segment(part) || is_lower_f_segment(part) {
                        hits.push(format!("{part}_"));
                    }
                    if (*part == "err" || *part == "diff") && is_lower_f_segment(parts[idx + 1]) {
                        hits.push(format!("{part}_{}", parts[idx + 1]));
                    }
                }
            }
        }
    }

    hits
}

#[test]
fn no_nonpublic_planning_references_or_plan_ids() {
    let root = repo_root();
    let mut violations = Vec::new();

    for path in collect_scanned_files(true) {
        let content = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let rel = rel_path(&root, &path);
        for (idx, line) in content.lines().enumerate() {
            let hits = find_planning_or_ref_hits(line);
            if !hits.is_empty() {
                violations.push(format!("{rel}:{}: [{}]", idx + 1, hits.join(", ")));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "found {} release-hygiene violation(s):\n{}",
        violations.len(),
        violations.join("\n")
    );
}

#[test]
fn no_github_workflows_or_ai_attribution_in_repo() {
    let root = repo_root();
    assert!(
        !root.join(".github").exists(),
        ".github directory must not exist in repository"
    );

    let banned_substrings = [
        ["co-auth", "ored-by:"].concat(),
        ["ai-gener", "ated"].concat(),
        ["generated by ", "ai"].concat(),
        ["generated with ", "clau", "de"].concat(),
    ];
    let banned_tokens = [
        ["clau", "de"].concat(),
        ["anthro", "pic"].concat(),
        ["open", "ai"].concat(),
        ["chat", "gpt"].concat(),
        ["copi", "lot"].concat(),
        ["gem", "ini"].concat(),
        ["co", "dex"].concat(),
        ["gr", "ok"].concat(),
        ["x", "ai"].concat(),
    ];

    let mut violations = Vec::new();
    for path in collect_scanned_files(false) {
        let content = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let rel = rel_path(&root, &path);
        for (idx, line) in content.lines().enumerate() {
            let lower = line.to_ascii_lowercase();
            let mut hits = Vec::new();
            for pat in &banned_substrings {
                if lower.contains(pat.as_str()) {
                    hits.push(pat.clone());
                }
            }
            for tok in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
                if tok.is_empty() {
                    continue;
                }
                for banned in &banned_tokens {
                    if tok == banned.as_str() {
                        hits.push(banned.clone());
                    }
                }
            }
            if !hits.is_empty() {
                violations.push(format!("{rel}:{}: [{}]", idx + 1, hits.join(", ")));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "found {} attribution violation(s):\n{}",
        violations.len(),
        violations.join("\n")
    );
}

#[test]
fn license_and_manifest_consistency() {
    let root = repo_root();
    let license_path = root.join("LICENSE");
    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    let manifest_has_mit = manifest
        .lines()
        .any(|line| line.trim() == r#"license = "MIT""#);

    assert!(
        license_path.exists(),
        "root LICENSE file must exist alongside Cargo.toml"
    );

    if license_path.exists() {
        let license_text = fs::read_to_string(&license_path).expect("LICENSE must be valid UTF-8");
        assert!(
            !license_text.trim().is_empty(),
            "root LICENSE file must not be empty"
        );
        assert!(
            license_text.contains("MIT License"),
            "root LICENSE file must contain \"MIT License\""
        );
        assert!(
            manifest_has_mit,
            "Cargo.toml must declare license = \"MIT\" when root LICENSE exists"
        );
    }

    if manifest_has_mit {
        assert!(
            license_path.exists(),
            "root LICENSE must exist when Cargo.toml declares license = \"MIT\""
        );
    }
}

#[test]
fn strict_top_level_tree_allowlist_when_enabled() {
    if std::env::var("CHIMP_TS_STRICT_TREE").as_deref() != Ok("1") {
        return;
    }

    const ALLOWED: [&str; 9] = [
        "Cargo.toml",
        "Cargo.lock",
        "LICENSE",
        "README.md",
        ".gitignore",
        "src",
        "tests",
        "scripts",
        "assets",
    ];

    let root = repo_root();
    let mut unexpected = Vec::new();
    for entry in fs::read_dir(&root).expect("read repo root") {
        let entry = entry.expect("dir entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == ".git" {
            // Skip .git whether it is a directory (normal clone) or file (git worktree).
            continue;
        }
        if !ALLOWED.contains(&name.as_str()) {
            unexpected.push(name);
        }
    }
    unexpected.sort();
    assert!(
        unexpected.is_empty(),
        "unexpected top-level entries under CHIMP_TS_STRICT_TREE=1: {unexpected:?}"
    );
}

#[test]
fn zero_external_dependencies_in_cargo_toml_and_lock() {
    let root = repo_root();
    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    let lock = fs::read_to_string(root.join("Cargo.lock")).expect("read Cargo.lock");

    let mut section = String::new();
    let mut publish_false = false;
    let mut manifest_version: Option<String> = None;
    let mut dep_entries = Vec::new();

    for raw_line in manifest.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        match section.as_str() {
            "package" => {
                if line == "publish = false" {
                    publish_false = true;
                } else if let Some(rest) = line.strip_prefix("version") {
                    let rest = rest.trim();
                    if let Some(val) = rest.strip_prefix('=') {
                        let val = val.trim().trim_matches('"');
                        manifest_version = Some(val.to_string());
                    }
                }
            }
            "dependencies" | "dev-dependencies" | "build-dependencies" => {
                dep_entries.push(format!("[{section}] {line}"));
            }
            _ => {}
        }
    }

    assert!(publish_false, "Cargo.toml must declare publish = false");
    let manifest_version = manifest_version.expect("Cargo.toml must declare package version");
    assert!(
        dep_entries.is_empty(),
        "Cargo.toml must declare zero external dependencies, found: {dep_entries:?}"
    );

    let mut lock_version: Option<u32> = None;
    let mut in_pkg = false;
    let mut pkg_count = 0usize;
    let mut cur_name: Option<String> = None;
    let mut cur_ver: Option<String> = None;

    for raw_line in lock.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[package]]" {
            in_pkg = true;
            pkg_count += 1;
            continue;
        }
        if !in_pkg {
            if let Some(rest) = line.strip_prefix("version") {
                if let Some(val) = rest.trim().strip_prefix('=') {
                    lock_version = val.trim().parse::<u32>().ok();
                }
            }
            continue;
        }
        assert!(
            !line.starts_with("source")
                && !line.starts_with("checksum")
                && !line.starts_with("dependencies"),
            "Cargo.lock must contain zero external sources, checksums, or dependencies: {line}"
        );
        if let Some(rest) = line.strip_prefix("name") {
            if let Some(val) = rest.trim().strip_prefix('=') {
                cur_name = Some(val.trim().trim_matches('"').to_string());
            }
        } else if let Some(rest) = line.strip_prefix("version") {
            if let Some(val) = rest.trim().strip_prefix('=') {
                cur_ver = Some(val.trim().trim_matches('"').to_string());
            }
        }
    }

    assert!(
        matches!(lock_version, Some(3 | 4)),
        "Cargo.lock version must be 3 or 4, got {lock_version:?}"
    );
    assert_eq!(pkg_count, 1, "Cargo.lock must contain only the root crate");
    assert_eq!(cur_name.as_deref(), Some("chimp-ts-micro"));
    assert_eq!(cur_ver.as_deref(), Some(manifest_version.as_str()));
}

fn strip_rust_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut in_line_comment = false;

    while i < bytes.len() {
        if in_line_comment {
            if bytes[i] == b'\n' {
                in_line_comment = false;
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
            } else {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn contains_ident_macro(line: &str, macro_name: &str) -> bool {
    let bytes = line.as_bytes();
    let mut start = 0usize;
    while let Some(pos) = line[start..].find(macro_name) {
        let abs = start + pos;
        let boundary_before =
            abs == 0 || !(bytes[abs - 1].is_ascii_alphanumeric() || bytes[abs - 1] == b'_');
        if boundary_before {
            return true;
        }
        start = abs + 1;
    }
    false
}

#[test]
fn no_unsafe_network_subprocess_or_raw_stdio_macros_in_src() {
    let root = repo_root();
    for entry in ["src/lib.rs", "src/main.rs"] {
        let content = fs::read_to_string(root.join(entry)).expect("read entry file");
        assert!(
            content.contains("#![forbid(unsafe_code)]"),
            "{entry} must declare #![forbid(unsafe_code)]"
        );
    }

    let mut src_files = Vec::new();
    collect_dir_files(&root.join("src"), &mut src_files);
    let mut violations = Vec::new();

    for path in src_files {
        if path.extension().and_then(|s| s.to_str()) != Some("rs") {
            continue;
        }
        let rel = rel_path(&root, &path);
        let raw = fs::read_to_string(&path).expect("read src rs");
        let code = strip_rust_comments(&raw);
        for (idx, line) in code.lines().enumerate() {
            for pat in ["std::net", "Command::new", "std::process::Command"] {
                if line.contains(pat) {
                    violations.push(format!("{rel}:{}: forbidden '{pat}'", idx + 1));
                }
            }
            for mac in ["print!", "println!", "eprintln!"] {
                if contains_ident_macro(line, mac) {
                    violations.push(format!("{rel}:{}: forbidden macro '{mac}'", idx + 1));
                }
            }
        }
    }

    assert!(
        violations.is_empty(),
        "found forbidden constructs in src/:\n{}",
        violations.join("\n")
    );
}

#[test]
fn svg_plates_are_self_contained_and_provenance_safe() {
    let root = repo_root();
    let assets_dir = root.join("assets");
    assert!(assets_dir.is_dir(), "assets/ directory must exist");

    for required in ["compression_ratio_plate.svg", "throughput_plate.svg"] {
        assert!(
            assets_dir.join(required).is_file(),
            "missing required SVG plate: assets/{required}"
        );
    }

    let mut files = Vec::new();
    collect_dir_files(&assets_dir, &mut files);
    let svg_files: Vec<PathBuf> = files
        .into_iter()
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("svg"))
        .collect();
    assert!(!svg_files.is_empty(), "expected at least one SVG plate");

    const ALLOWED_NS: &str = "http://www.w3.org/2000/svg";

    for path in svg_files {
        let rel = rel_path(&root, &path);
        let text = fs::read_to_string(&path).expect("read svg");
        let trimmed = text.trim();
        assert!(
            trimmed.starts_with("<svg") && trimmed.ends_with("</svg>"),
            "{rel} must have <svg root and </svg> close"
        );

        let low = text.to_ascii_lowercase();
        assert!(!low.contains("<script"), "{rel} must not contain <script");
        assert!(
            !low.contains("javascript:"),
            "{rel} must not contain javascript: URIs"
        );

        // Reject inline event handlers (whitespace followed by on<letters>= inside tags).
        for chunk in low.split('<').skip(1) {
            let tag = chunk.split('>').next().unwrap_or("");
            for tok in tag.split_ascii_whitespace().skip(1) {
                if let Some(attr) = tok.split('=').next() {
                    if tok.contains('=')
                        && attr.starts_with("on")
                        && attr.len() > 2
                        && attr[2..].bytes().all(|b| b.is_ascii_alphabetic())
                    {
                        panic!("{rel} contains inline event handler '{attr}='");
                    }
                }
            }
        }

        // Allow xmlns="http://www.w3.org/2000/svg", reject any external http(s):// href/url or other link.
        let mut cursor = 0usize;
        while let Some(pos) = match (
            low[cursor..].find("http://"),
            low[cursor..].find("https://"),
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        } {
            let abs = cursor + pos;
            let url_end = low[abs..]
                .find(|c: char| {
                    c.is_ascii_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')')
                })
                .map_or(low.len(), |off| abs + off);
            let url = &text[abs..url_end];
            assert_eq!(
                url, ALLOWED_NS,
                "{rel} contains disallowed external URL '{url}'"
            );
            let prefix = text[..abs].trim_end();
            assert!(
                prefix.ends_with("xmlns=\"") || prefix.ends_with("xmlns='"),
                "{rel} uses SVG namespace URL outside xmlns attribute"
            );
            cursor = url_end;
        }

        for bad_path in ["/home/", "/Users/", "/root/", "/tmp/", "C:\\"] {
            assert!(
                !text.contains(bad_path),
                "{rel} leaks absolute host path prefix '{bad_path}'"
            );
        }
    }
}
