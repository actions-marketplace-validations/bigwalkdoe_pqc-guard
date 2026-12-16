//! Labelled detection corpus: per-rule and aggregate precision/recall.
//!
//! Evaluation unit: each labelled finding occurrence in a positive fixture is one opportunity.
//! A detected opportunity is a true positive (TP); a missed one is a false negative (FN); every
//! finding not present in the ground truth is a false positive (FP). Negative fixtures are
//! counted as true negatives (TN) per fixture file because absence has no occurrence denominator.
//! Precision = TP / (TP + FP); recall = TP / (TP + FN); TN is reported separately.
//!
//! Corpus version and scanner version are printed with every result. The corpus is
//! deterministic: no network access, no generated data and no dependence on wall-clock time.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use pqc_guard::scanner::cert_file_findings;
use pqc_guard::scanner::deps::scan_dep_file;
use pqc_guard::scanner::engine::{Language, scan_source};
use pqc_guard::scanner::rules::CryptoFinding;
use pqc_guard::scanner::secrets::scan_secrets;

const CORPUS_VERSION: &str = "1";

/// How a fixture directory should be scanned.
enum ScanKind {
    /// AST scan with `scan_source` (source-language fixtures).
    Source(Language),
    /// Secret rules over file text (`scan_secrets`).
    Secrets,
    /// Certificate scan (`scan_cert_file`).
    Cert,
    /// Dependency-lockfile scan (`scan_dep_file`).
    Dep,
}

/// Scan a single fixture using the scanner appropriate to its directory.
/// Source and secret fixtures are read as text; certificate and dependency fixtures are read
/// by their own scanners (which handle binary DER certificates and lockfile text).
fn scan(kind: &ScanKind, root: &Path, path: &Path) -> Result<Vec<CryptoFinding>, String> {
    match kind {
        ScanKind::Source(language) => {
            let src = fs::read_to_string(path).map_err(|e| e.to_string())?;
            scan_source(*language, &path.display().to_string(), &src).map_err(|e| e.to_string())
        }
        ScanKind::Secrets => {
            let src = fs::read_to_string(path).map_err(|e| e.to_string())?;
            Ok(scan_secrets(path, &src))
        }
        ScanKind::Cert => Ok(cert_file_findings(root, path)),
        ScanKind::Dep => Ok(scan_dep_file(root, path)),
    }
}

/// Ground truth for one fixture: expected finding count per rule id.
fn expected_rules(dir: &str, name: &str) -> &'static [(&'static str, usize)] {
    match (dir, name) {
        // Source-language AST fixtures.
        ("go", "vulnerable.go") => &[
            ("pqc-dsa-keygen", 1),
            ("pqc-ecdh-keygen", 2),
            ("pqc-ecdsa-keygen", 1),
            ("pqc-ecdsa-sign", 1),
            ("pqc-eddsa-keygen", 1),
            ("pqc-rsa-encrypt", 1),
            ("pqc-rsa-keygen", 1),
            ("pqc-rsa-sign", 1),
        ],
        ("go", "sha1.go") => &[("pqc-sha1", 1)],
        ("go", "tls.go") => &[("pqc-tls-classical", 1)],
        ("python", "vulnerable.py") => &[
            ("pqc-dh-keygen", 1),
            ("pqc-dsa-keygen", 1),
            ("pqc-ecdh-exchange", 2),
            ("pqc-ecdh-keygen", 1),
            ("pqc-ecdsa-keygen", 1),
            ("pqc-eddsa-keygen", 1),
            ("pqc-rsa-keygen", 1),
        ],
        ("python", "sha1.py") => &[("pqc-sha1", 1)],
        ("python", "tls.py") => &[("pqc-tls-classical", 1)],
        ("rust", "vulnerable.rs") => &[
            ("pqc-ecdh-exchange", 2),
            ("pqc-ecdsa-keygen", 3),
            ("pqc-eddsa-keygen", 1),
            ("pqc-rsa-encrypt", 1),
            ("pqc-rsa-keygen", 2),
            ("pqc-rsa-sign", 1),
        ],
        ("rust", "sha1.rs") => &[("pqc-sha1", 1)],
        ("rust", "tls.rs") => &[("pqc-tls-classical", 1)],
        ("java", "vulnerable.java") => &[
            ("pqc-ecdsa-keygen", 1),
            ("pqc-rsa-encrypt", 1),
            ("pqc-rsa-keygen", 1),
            ("pqc-sha1", 1),
        ],
        ("cpp", "vulnerable.cpp") => &[("pqc-rsa-keygen", 1), ("pqc-sha1", 1)],
        // Secret-rule fixtures.
        ("secrets", "vulnerable.txt") => &[
            ("secret-aws-access-key", 1),
            ("secret-aws-secret-key", 1),
            ("secret-github-token", 1),
            ("secret-generic-api-key", 1),
            ("secret-private-key", 1),
            ("secret-jwt", 1),
            ("secret-password", 1),
            ("secret-slack-token", 1),
        ],
        // Certificate fixtures.
        ("certs", "rsa.pem") => &[("pqc-cert-classical", 1)],
        ("certs", "ec.pem") => &[("pqc-cert-classical", 1)],
        ("certs", "rsa.der") => &[("pqc-cert-classical", 1)],
        // Dependency-lockfile fixtures.
        ("deps", "Cargo.lock") => &[("pqc-dep-classical", 4)],
        _ => &[],
    }
}

fn kind_for(dir: &str) -> ScanKind {
    match dir {
        "go" => ScanKind::Source(Language::Go),
        "python" => ScanKind::Source(Language::Python),
        "rust" => ScanKind::Source(Language::Rust),
        "java" => ScanKind::Source(Language::Java),
        "cpp" => ScanKind::Source(Language::Cpp),
        "secrets" => ScanKind::Secrets,
        "certs" => ScanKind::Cert,
        "deps" => ScanKind::Dep,
        _ => ScanKind::Source(Language::Go), // unreachable for registered dirs
    }
}

#[derive(Default)]
struct RuleMetrics {
    tp: usize,
    fp: usize,
    func: usize,
}

#[derive(Default)]
struct Metrics {
    tp: usize,
    fp: usize,
    tn: usize,
    func: usize,
    rules: BTreeMap<String, RuleMetrics>,
}

impl Metrics {
    fn precision(&self) -> f64 {
        if self.tp + self.fp == 0 {
            1.0
        } else {
            self.tp as f64 / (self.tp + self.fp) as f64
        }
    }

    fn recall(&self) -> f64 {
        if self.tp + self.func == 0 {
            1.0
        } else {
            self.tp as f64 / (self.tp + self.func) as f64
        }
    }
}

fn check(dir: &str) -> Metrics {
    let base = Path::new("tests/fixtures").join(dir);
    let kind = kind_for(dir);
    let mut metrics = Metrics::default();

    for entry in fs::read_dir(&base).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let findings = scan(&kind, &base, &path)
            .unwrap_or_else(|error| panic!("scan failed for {dir}/{name}: {error}"));
        let expected = expected_rules(dir, &name);

        if expected.is_empty() {
            // Negative fixture: one TN opportunity for the file; any finding is FP.
            metrics.tn += 1;
            metrics.fp += findings.len();
            assert!(
                findings.is_empty(),
                "precision failure: {dir}/{name} produced {} findings",
                findings.len()
            );
            continue;
        }

        let expected_total: usize = expected.iter().map(|(_, count)| count).sum();
        assert_eq!(
            findings.len(),
            expected_total,
            "ground-truth count mismatch for {dir}/{name}: expected {expected_total}, got {}",
            findings.len()
        );

        let mut observed: BTreeMap<String, usize> = BTreeMap::new();
        for finding in &findings {
            *observed.entry(finding.rule_id.clone()).or_insert(0) += 1;
        }

        for (rule, expected_count) in expected {
            let got = observed.remove(*rule).unwrap_or(0);
            let tp = got.min(*expected_count);
            let fp = got.saturating_sub(*expected_count);
            let missed = expected_count.saturating_sub(got);
            metrics.tp += tp;
            metrics.fp += fp;
            metrics.func += missed;
            let rule_metrics = metrics.rules.entry((*rule).to_string()).or_default();
            rule_metrics.tp += tp;
            rule_metrics.fp += fp;
            rule_metrics.func += missed;
        }
        // Findings emitted by rules the fixture does not label are false positives.
        for (rule, count) in observed {
            metrics.fp += count;
            metrics.rules.entry(rule).or_default().fp += count;
        }
    }

    eprintln!(
        "{dir}: corpus=v{CORPUS_VERSION} scanner={} TP={} FP={} TN={} FN={} precision={:.3} recall={:.3}",
        env!("CARGO_PKG_VERSION"),
        metrics.tp,
        metrics.fp,
        metrics.tn,
        metrics.func,
        metrics.precision(),
        metrics.recall()
    );
    for (rule, rule_metrics) in &metrics.rules {
        eprintln!(
            "  {dir}/{rule}: TP={} FP={} FN={}",
            rule_metrics.tp, rule_metrics.fp, rule_metrics.func
        );
    }
    assert!(metrics.tp > 0, "{dir} corpus has no positive fixtures");
    assert_eq!(metrics.fp, 0, "{dir} corpus has false positives");
    assert_eq!(metrics.func, 0, "{dir} corpus has false negatives");
    metrics
}

#[test]
fn go_corpus_precision_recall() {
    check("go");
}

#[test]
fn python_corpus_precision_recall() {
    check("python");
}

#[test]
fn rust_corpus_precision_recall() {
    check("rust");
}

#[test]
fn java_corpus_precision_recall() {
    check("java");
}

#[test]
fn cpp_corpus_precision_recall() {
    check("cpp");
}

#[test]
fn secrets_corpus_precision_recall() {
    check("secrets");
}

#[test]
fn certs_corpus_precision_recall() {
    check("certs");
}

#[test]
fn deps_corpus_precision_recall() {
    check("deps");
}

#[test]
fn aggregate_corpus_precision_recall() {
    let mut total = Metrics::default();
    for dir in [
        "go", "python", "rust", "java", "cpp", "secrets", "certs", "deps",
    ] {
        let metrics = check(dir);
        total.tp += metrics.tp;
        total.fp += metrics.fp;
        total.tn += metrics.tn;
        total.func += metrics.func;
        for (rule, rule_metrics) in metrics.rules {
            let entry = total.rules.entry(rule).or_default();
            entry.tp += rule_metrics.tp;
            entry.fp += rule_metrics.fp;
            entry.func += rule_metrics.func;
        }
    }
    eprintln!(
        "ALL: corpus=v{CORPUS_VERSION} scanner={} TP={} FP={} TN={} FN={} precision={:.3} recall={:.3}",
        env!("CARGO_PKG_VERSION"),
        total.tp,
        total.fp,
        total.tn,
        total.func,
        total.precision(),
        total.recall()
    );
    for (rule, metrics) in &total.rules {
        eprintln!(
            "  ALL/{rule}: TP={} FP={} FN={}",
            metrics.tp, metrics.fp, metrics.func
        );
    }
    assert_eq!(total.fp, 0);
    assert_eq!(total.func, 0);
    assert!(total.tp > 0);
}
