use std::fs;

use pqc_guard::cbom::cyclonedx::{timestamp_now, to_cbom};
use pqc_guard::cbom::sarif::to_sarif;
use pqc_guard::scanner::secrets::scan_secrets;
use pqc_guard::scanner::{ScanLimits, scan_directory_with_limits};

const CANARY_AWS: &str = "AKIAIOSFODNN7EXAMPLE"; // matches AWS access key rule
const CANARY_GH: &str = "ghp_012345678901234567890123456789012345"; // matches GitHub token rule
const CANARY_PEM_KEY: &str = "CANARY_PRIVATE_KEY_MATERIAL_DO_NOT_LEAK";

fn private_key_pem() -> String {
    format!("-----BEGIN RSA PRIVATE KEY-----\n{CANARY_PEM_KEY}\n-----END RSA PRIVATE KEY-----\n")
}

fn assert_no_canary(haystack: &str, channel: &str) {
    assert!(
        !haystack.contains(CANARY_AWS),
        "canary AWS key leaked in {channel}"
    );
    assert!(
        !haystack.contains(CANARY_GH),
        "canary GitHub token leaked in {channel}"
    );
}

#[test]
fn secret_findings_redact_snippet_and_keep_distinct_occurrences() {
    let content =
        format!("aws1 = \"{CANARY_AWS}\"\naws2 = \"{CANARY_AWS}\"\ngh = \"{CANARY_GH}\"\n");
    let findings = scan_secrets(std::path::Path::new("app.py"), &content);
    assert_eq!(findings.len(), 3, "two AWS + one GH token expected");

    // Same-line/occurrence identity: same rule+line+offset makes distinct findings when offset differs.
    // Here AWS keys are on different lines, so fingerprints differ.
    assert_ne!(findings[0].fingerprint, findings[1].fingerprint);
    assert_ne!(findings[0].id, findings[1].id);

    for f in &findings {
        assert_eq!(f.code_snippet, "[REDACTED]");
        assert!(!f.code_snippet.contains("AKIA"));
        assert!(!f.code_snippet.contains("ghp_"));
    }
}

#[test]
fn same_line_multiple_secrets_get_distinct_stable_ids() {
    let content = format!("keys = [\"{CANARY_AWS}\", \"AKIAZZZZZZZZZZZZZZZZ\"]\n");
    let findings = scan_secrets(std::path::Path::new("same_line.py"), &content);
    assert_eq!(findings.len(), 2);
    assert_ne!(findings[0].fingerprint, findings[1].fingerprint);
    assert_ne!(findings[0].id, findings[1].id);
    // Stable across unchanged scan.
    let findings2 = scan_secrets(std::path::Path::new("same_line.py"), &content);
    assert_eq!(findings[0].fingerprint, findings2[0].fingerprint);
    assert_eq!(findings[1].fingerprint, findings2[1].fingerprint);
    assert_eq!(findings[0].id, findings2[0].id);
    assert_eq!(findings[1].id, findings2[1].id);
}

#[test]
fn canary_secret_never_appears_in_json_sarif_or_cbom() {
    let dir = std::env::temp_dir().join(format!("pqc-canary-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("leak.txt"),
        format!("aws={CANARY_AWS}\ngh={CANARY_GH}\n"),
    )
    .unwrap();

    let report = scan_directory_with_limits(&dir, ScanLimits::default()).unwrap();
    assert!(
        report.findings.iter().any(|f| f.language == "secrets"),
        "expected secret findings"
    );

    let json = serde_json::to_string_pretty(&report).unwrap();
    let sarif = serde_json::to_string_pretty(&to_sarif(&report, "0.0.0-test")).unwrap();
    let cbom = serde_json::to_string_pretty(&to_cbom(&report, timestamp_now())).unwrap();

    assert_no_canary(&json, "JSON report");
    assert_no_canary(&sarif, "SARIF");
    assert_no_canary(&cbom, "CycloneDX CBOM");

    // Also ensure the redaction marker is present where a snippet would be.
    assert!(json.contains("[REDACTED]"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn canary_secret_never_appears_in_mcp_scan_output() {
    use pqc_guard::mcp::tools::{ScanRepoRequest, scan_codebase_with_roots};

    let dir = std::env::temp_dir().join(format!("pqc-canary-mcp-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("leak.txt"), format!("token = \"{CANARY_GH}\"\n")).unwrap();

    let roots = vec![dir.canonicalize().unwrap()];
    let out = scan_codebase_with_roots(
        &ScanRepoRequest {
            path: dir.display().to_string(),
            severity: None,
        },
        &roots,
    )
    .unwrap();

    assert_no_canary(&out, "MCP scan_codebase output");
    assert!(out.contains("[REDACTED]"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stripe_secret_is_detected_and_redacted_in_memory() {
    // Committed files cannot carry a real stripe secret-key value (push protection), so build
    // the value at runtime without the contiguous prefix appearing in source.
    let secret = format!(
        "{}live_{}",
        "sk_", "51Nabcdefghijklmnopqrstuvwxyz1234567890"
    );
    let content = format!("stripe = \"{}\"\n", secret);
    let findings = scan_secrets(std::path::Path::new("stripe.py"), &content);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "secret-stripe-key");
    assert_eq!(findings[0].code_snippet, "[REDACTED]");
    assert!(!findings[0].code_snippet.contains(&secret));
}

#[test]
fn benign_lookalikes_do_not_create_secret_findings() {
    // Too short / not matching real patterns.
    let content = "key = \"AKIA123\"\nname = \"ghp_short\"\npassword = \"\"\n";
    let findings = scan_secrets(std::path::Path::new("clean.txt"), content);
    assert!(
        findings.is_empty(),
        "benign lookalikes should not match: {findings:?}"
    );
}

#[test]
fn canary_does_not_appear_in_report_warnings_or_metadata() {
    let dir = std::env::temp_dir().join(format!("pqc-canary-warn-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    // Put a secret in a normal source file too; scanner will detect secret rule on text files.
    fs::write(
        dir.join("config.txt"),
        format!("AWS_SECRET_ACCESS_KEY=\"{CANARY_AWS}\"\n"),
    )
    .unwrap();
    let report = scan_directory_with_limits(&dir, ScanLimits::default()).unwrap();
    let json = serde_json::to_string(&report).unwrap();
    assert_no_canary(&json, "JSON");
    for w in &report.warnings {
        assert!(!w.contains(CANARY_AWS));
        assert!(!w.contains(CANARY_GH));
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn suppression_is_occurrence_scoped_and_auditable() {
    let dir = std::env::temp_dir().join(format!("pqc-suppress-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("leak.txt"),
        format!("a={CANARY_AWS}\nb={CANARY_AWS}\n"),
    )
    .unwrap();

    let mut report = scan_directory_with_limits(&dir, ScanLimits::default()).unwrap();
    let secrets: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "secret-aws-access-key")
        .cloned()
        .collect();
    assert_eq!(secrets.len(), 2);
    let keep = secrets[1].fingerprint.clone();
    let suppress = vec![pqc_guard::scanner::Suppression {
        fingerprint: secrets[0].fingerprint.clone(),
        rule_id: Some("secret-aws-access-key".into()),
        reason: Some("accepted test canary".into()),
    }];
    pqc_guard::scanner::apply_suppressions(&mut report, &suppress);

    let remaining: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "secret-aws-access-key")
        .collect();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].fingerprint, keep);
    assert_eq!(report.suppressed.len(), 1);
    assert_eq!(
        report.suppressed[0].reason.as_deref(),
        Some("accepted test canary")
    );
    assert!(report.warnings.iter().any(|w| w.contains("suppressed 1")));

    let json = serde_json::to_string(&report).unwrap();
    assert_no_canary(&json, "suppressed JSON report");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn suppression_file_supports_versioned_and_legacy_formats() {
    let dir = std::env::temp_dir().join(format!("pqc-suppress-fmt-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let legacy = dir.join("legacy.json");
    fs::write(
        &legacy,
        r#"[{"fingerprint":"abc","rule_id":"secret-aws-access-key","reason":"ok"}]"#,
    )
    .unwrap();
    let loaded = pqc_guard::scanner::load_suppressions(&legacy).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].fingerprint, "abc");

    let v1 = dir.join("v1.json");
    fs::write(
        &v1,
        r#"{"version":1,"suppressions":[{"fingerprint":"def"}]}"#,
    )
    .unwrap();
    let loaded = pqc_guard::scanner::load_suppressions(&v1).unwrap();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].fingerprint, "def");

    let bad = dir.join("bad.json");
    fs::write(&bad, r#"{"version":2,"suppressions":[]}"#).unwrap();
    let err = pqc_guard::scanner::load_suppressions(&bad)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("unsupported suppression file version 2"),
        "{err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn private_key_pem_is_scanned_for_secrets_and_redacted() {
    let dir = std::env::temp_dir().join(format!("pqc-pem-key-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("private.pem"), private_key_pem()).unwrap();

    let report = scan_directory_with_limits(&dir, ScanLimits::default()).unwrap();
    let key_findings: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "secret-private-key")
        .collect();
    assert_eq!(key_findings.len(), 1, "expected a private-key finding");
    assert_eq!(key_findings[0].language, "secrets");
    assert_eq!(key_findings[0].code_snippet, "[REDACTED]");
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.file_path == "private.pem" && f.rule_id == "pqc-cert-classical"),
        "a private key is not a certificate"
    );

    let json = serde_json::to_string_pretty(&report).unwrap();
    let sarif = serde_json::to_string_pretty(&to_sarif(&report, "0.0.0-test")).unwrap();
    let cbom = serde_json::to_string_pretty(&to_cbom(&report, timestamp_now())).unwrap();
    for (name, output) in [("JSON", &json), ("SARIF", &sarif), ("CBOM", &cbom)] {
        assert!(
            !output.contains(CANARY_PEM_KEY),
            "private key material leaked in {name}"
        );
    }
    for warning in &report.warnings {
        assert!(!warning.contains(CANARY_PEM_KEY), "{warning}");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn certificate_and_private_key_bundle_reports_both_without_leaking_key() {
    let dir = std::env::temp_dir().join(format!("pqc-pem-bundle-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let cert = fs::read_to_string("tests/fixtures/certs/rsa.pem").unwrap();
    fs::write(
        dir.join("bundle.pem"),
        format!("{cert}\n{}", private_key_pem()),
    )
    .unwrap();

    let report = scan_directory_with_limits(&dir, ScanLimits::default()).unwrap();
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "pqc-cert-classical"),
        "expected the certificate finding"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "secret-private-key"),
        "expected the private-key finding"
    );

    let json = serde_json::to_string_pretty(&report).unwrap();
    let sarif = serde_json::to_string_pretty(&to_sarif(&report, "0.0.0-test")).unwrap();
    let cbom = serde_json::to_string_pretty(&to_cbom(&report, timestamp_now())).unwrap();
    for (name, output) in [("JSON", &json), ("SARIF", &sarif), ("CBOM", &cbom)] {
        assert!(
            !output.contains(CANARY_PEM_KEY),
            "private key material leaked in {name}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}
