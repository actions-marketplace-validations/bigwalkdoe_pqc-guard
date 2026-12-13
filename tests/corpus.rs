//! Detection corpus harness: precision/recall checks across supported languages.
//!
//! Positive fixtures (`vulnerable.*`, `sha1.*`, `tls.*`) must yield at least one
//! finding. Negative fixtures (`clean.*`, `decoys.*`) must yield none. This is a
//! reproducible precision/recall smoke test for the fixture corpus.

use pqc_guard::scanner::engine::{Language, scan_source};
use std::fs;
use std::path::Path;

fn scan(lang: Language, path: &Path) -> Vec<pqc_guard::scanner::rules::CryptoFinding> {
    let src = fs::read_to_string(path).unwrap();
    scan_source(lang, &path.display().to_string(), &src).unwrap()
}

fn expected_count(dir: &str, name: &str) -> usize {
    match (dir, name) {
        ("go", "vulnerable.go") => 9,
        ("go", "sha1.go") => 1,
        ("go", "tls.go") => 1,
        ("python", "vulnerable.py") => 8,
        ("python", "sha1.py") => 1,
        ("python", "tls.py") => 1,
        ("rust", "vulnerable.rs") => 10,
        ("rust", "sha1.rs") => 1,
        ("rust", "tls.rs") => 1,
        ("java", "vulnerable.java") => 4,
        ("cpp", "vulnerable.cpp") => 2,
        _ => 0,
    }
}

fn check(lang: Language, dir: &str) {
    let base = Path::new("tests/fixtures").join(dir);
    let mut tp = 0usize;
    let mut fn_count = 0usize;
    let mut fp = 0usize;
    let mut tn = 0usize;

    for entry in fs::read_dir(&base).unwrap().flatten() {
        let path = entry.path();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let findings = scan(lang, &path);
        let expected = expected_count(dir, &name);
        if expected > 0 {
            // Positive fixture: assert the exact labelled ground truth.
            if findings.len() < expected {
                fn_count += expected - findings.len();
            } else {
                tp += expected;
            }
            assert_eq!(
                findings.len(),
                expected,
                "recall/ground-truth mismatch for {dir}/{name}: expected {expected}, got {}",
                findings.len()
            );
        } else {
            if findings.is_empty() {
                tn += 1;
            } else {
                fp += findings.len();
            }
            assert!(
                findings.is_empty(),
                "precision failure: {dir}/{name} produced {} findings",
                findings.len()
            );
        }
    }
    let precision = if tp + fp == 0 {
        1.0
    } else {
        tp as f64 / (tp + fp) as f64
    };
    let recall = if tp + fn_count == 0 {
        1.0
    } else {
        tp as f64 / (tp + fn_count) as f64
    };
    eprintln!(
        "{dir}: TP={tp} FP={fp} TN={tn} FN={fn_count} precision={precision:.3} recall={recall:.3}"
    );
    assert!(tp > 0, "{dir} corpus has no positive fixtures");
    assert_eq!(fp, 0);
    assert_eq!(fn_count, 0);
}

#[test]
fn go_corpus_precision_recall() {
    check(Language::Go, "go");
}

#[test]
fn python_corpus_precision_recall() {
    check(Language::Python, "python");
}

#[test]
fn rust_corpus_precision_recall() {
    check(Language::Rust, "rust");
}

#[test]
fn java_corpus_precision_recall() {
    check(Language::Java, "java");
}

#[test]
fn cpp_corpus_precision_recall() {
    check(Language::Cpp, "cpp");
}
