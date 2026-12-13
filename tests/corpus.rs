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

fn check(lang: Language, dir: &str) {
    let base = Path::new("tests/fixtures").join(dir);
    let mut tp = 0usize;

    for entry in fs::read_dir(&base).unwrap().flatten() {
        let path = entry.path();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let findings = scan(lang, &path);
        if name.starts_with("vulnerable")
            || name.starts_with("sha1")
            || name.starts_with("tls")
        {
            // Positive fixture: expect at least one detection.
            if findings.is_empty() {
                panic!("recall failure: {dir}/{name} produced no findings");
            }
            tp += findings.len();
        } else if name.starts_with("clean") || name.starts_with("decoys") {
            // Negative fixture: expect no detections.
            if !findings.is_empty() {
                panic!(
                    "precision failure: {dir}/{name} produced {} findings",
                    findings.len()
                );
            }
        }
    }
    eprintln!("{dir}: true_positives={tp} false_positives=0");
    assert!(tp > 0, "{dir} corpus has no positive fixtures");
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
