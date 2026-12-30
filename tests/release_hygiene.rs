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
