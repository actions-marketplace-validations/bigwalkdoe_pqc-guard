#![cfg(feature = "dashboard")]

//! Compliance export tests: NIST / FedRAMP / DORA / NIS2 control mapping.

use pqc_guard::dashboard::ReportRow;
use pqc_guard::dashboard::compliance::{
    ControlStatus, Framework, assess_compliance, controls_for_framework,
};
use pqc_guard::scanner::ScanReport;
use pqc_guard::scanner::rules::{Counts, CryptoFinding, QuantumRisk};

fn report_row(repo: &str, primitives: &[&str]) -> ReportRow {
    let findings: Vec<CryptoFinding> = primitives
        .iter()
        .enumerate()
        .map(|(i, primitive)| CryptoFinding {
            id: format!("id-{repo}-{i}"),
            fingerprint: format!("fp-{repo}-{i}"),
            rule_id: "pqc-test-rule".into(),
            file_path: format!("{repo}/src/main.go"),
            line_start: 1,
            line_end: 1,
            language: "go".into(),
            primitive: (*primitive).into(),
            bits: None,
            curve: None,
            risk: QuantumRisk::Critical,
            code_snippet: "[REDACTED]".into(),
            nist_replacement: "ML-KEM-768".into(),
            recommended_crate_or_pkg: "test".into(),
        })
        .collect();

    ReportRow {
        id: 1,
        repo: repo.into(),
        commit: "abc123".into(),
        branch: Some("main".into()),
        scanned_at: "2026-01-01T00:00:00Z".into(),
        report: ScanReport {
            root: repo.into(),
            files_scanned: 1,
            files_skipped: 0,
            findings,
            warnings: vec![],
            counts: Counts {
                total: primitives.len(),
                critical: primitives.len(),
                moderate: 0,
                by_language: Default::default(),
            },
            partial: false,
            suppressed: vec![],
            dependency_graph: Vec::new(),
        },
    }
}

#[test]
fn framework_identity() {
    assert_eq!(Framework::Nist.as_str(), "nist");
    assert_eq!(Framework::Fedramp.as_str(), "fedramp");
    assert_eq!(Framework::Dora.as_str(), "dora");
    assert_eq!(Framework::Nis2.as_str(), "nis2");
    assert!(!Framework::Nist.title().is_empty());
    assert_eq!(Framework::all().len(), 4);
    assert_eq!(Framework::from_str("NIST"), Some(Framework::Nist));
    assert_eq!(Framework::from_str("fedramp"), Some(Framework::Fedramp));
    assert_eq!(Framework::from_str("dora"), Some(Framework::Dora));
    assert_eq!(Framework::from_str("NIS2"), Some(Framework::Nis2));
    assert_eq!(Framework::from_str("unknown"), None);
}

#[test]
fn every_framework_has_controls() {
    for framework in Framework::all() {
        let controls = controls_for_framework(*framework);
        assert!(
            !controls.is_empty(),
            "{} has no controls",
            framework.as_str()
        );
        assert!(
            controls.windows(2).all(|w| w[0].id <= w[1].id),
            "{} controls are not sorted",
            framework.as_str()
        );
        assert!(
            controls.iter().all(|c| c.framework == *framework),
            "{} control belongs to wrong framework",
            framework.as_str()
        );
    }
}

#[test]
fn pqc_only_findings_are_compliant() {
    let row = report_row("clean-repo", &["ML-KEM-768", "ML-DSA-65"]);
    let report = assess_compliance("org-a", Framework::Nist, &[row]);
    assert_eq!(report.at_risk_controls, 0);
    assert_eq!(report.framework, Framework::Nist);
    assert_eq!(report.org, "org-a");
    assert_eq!(
        report.total_controls,
        controls_for_framework(Framework::Nist).len()
    );
    assert_eq!(
        report.total_controls,
        report.compliant_controls + report.at_risk_controls + report.not_applicable_controls
    );
}

#[test]
fn classical_rsa_puts_nist_controls_at_risk() {
    let row = report_row("risky-repo", &["RSA-2048"]);
    let report = assess_compliance("org-a", Framework::Nist, &[row]);
    assert!(report.at_risk_controls > 0);
    let sc13 = report
        .controls
        .iter()
        .find(|c| c.control.id == "SC-13")
        .expect("SC-13 missing");
    assert_eq!(sc13.status, ControlStatus::AtRisk);
    assert_eq!(sc13.affected_repos, vec!["risky-repo".to_string()]);
    assert!(!sc13.finding_ids.is_empty());
}

#[test]
fn sha1_maps_to_integrity_control() {
    let row = report_row("legacy-repo", &["SHA-1"]);
    let report = assess_compliance("org-a", Framework::Nist, &[row]);
    let si7 = report
        .controls
        .iter()
        .find(|c| c.control.id == "SI-7")
        .expect("SI-7 missing");
    assert_eq!(si7.status, ControlStatus::AtRisk);
}

#[test]
fn ecdh_maps_to_transmission_control() {
    let row = report_row("ecdh-repo", &["ECDH"]);
    let report = assess_compliance("org-a", Framework::Nist, &[row]);
    let sc8 = report
        .controls
        .iter()
        .find(|c| c.control.id == "SC-8")
        .expect("SC-8 missing");
    assert_eq!(sc8.status, ControlStatus::AtRisk);
}

#[test]
fn no_scan_data_means_not_applicable() {
    let row = report_row("empty-repo", &[]);
    let report = assess_compliance("org-a", Framework::Nist, &[row]);
    assert_eq!(report.not_applicable_controls, report.total_controls);
    assert_eq!(report.at_risk_controls, 0);
}

#[test]
fn mixed_findings_produce_mixed_statuses() {
    let r1 = report_row("repo-a", &["RSA-2048"]);
    let r2 = report_row("repo-b", &[]);
    let report = assess_compliance("org-a", Framework::Nist, &[r1, r2]);
    assert!(report.at_risk_controls > 0);
    assert!(report.not_applicable_controls > 0);
    assert_eq!(
        report.total_controls,
        controls_for_framework(Framework::Nist).len()
    );
}

#[test]
fn signature_is_deterministic_and_framework_scoped() {
    let row = report_row("sig-repo", &["RSA-2048"]);
    let a = assess_compliance("org-a", Framework::Nist, std::slice::from_ref(&row));
    let b = assess_compliance("org-a", Framework::Nist, &[row]);
    assert_eq!(a.signature, b.signature);
    assert_eq!(a.signature_alg, "hmac-sha256");
    assert_eq!(a.signature.len(), 64);

    let row2 = report_row("sig-repo", &["RSA-2048"]);
    let fedramp = assess_compliance("org-a", Framework::Fedramp, &[row2]);
    assert_ne!(a.signature, fedramp.signature);
}

#[test]
fn report_is_json_serializable() {
    let row = report_row("json-repo", &["RSA-2048"]);
    let report = assess_compliance("org-a", Framework::Dora, &[row]);
    let json = serde_json::to_string(&report).expect("serialization failed");
    assert!(json.contains("ICT-01"));
    assert!(json.contains("hmac-sha256"));
    assert!(json.contains("\"framework\":\"dora\""));
}
