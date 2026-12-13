use serde_json::{Value, json};

use crate::scanner::ScanReport;
use crate::scanner::rules::{QuantumRisk, RULES};

/// Serialize a scan report as SARIF 2.1.0.
pub fn to_sarif(report: &ScanReport, version: &str) -> Value {
    let rules: Vec<Value> = RULES
        .iter()
        .map(|rule| {
            json!({
                "id": rule.rule_id,
                "shortDescription": {
                    "text": format!(
                        "{} {} is quantum-vulnerable",
                        rule.primitive, rule.crypto_function
                    )
                },
                "fullDescription": {
                    "text": format!(
                        "{} {} is quantum-vulnerable; migrate to {}.",
                        rule.primitive, rule.crypto_function, rule.nist_replacement
                    )
                },
                "helpUri": rule.help_uri,
                "properties": {
                    "tags": ["cryptography", "post-quantum", rule.risk.as_str()]
                },
                "defaultConfiguration": { "level": sarif_level(rule.risk) }
            })
        })
        .collect();

    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|finding| {
            json!({
                "ruleId": finding.rule_id,
                "level": sarif_level(finding.risk),
                "message": {
                    "text": format!(
                        "{} is quantum-vulnerable; migrate to {}",
                        finding.primitive, finding.nist_replacement
                    )
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": encode_uri(&finding.file_path) },
                        "region": {
                            "startLine": finding.line_start,
                            "endLine": finding.line_end,
                            "startColumn": 1
                        }
                    }
                }],
                "partialFingerprints": { "pqcGuard/v1": finding.fingerprint }
            })
        })
        .collect();

    let notifications: Vec<Value> = report
        .warnings
        .iter()
        .map(|warning| {
            json!({
                "level": "warning",
                "message": { "text": warning }
            })
        })
        .collect();

    json!({
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/cs01/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pqc-guard",
                    "version": version,
                    "informationUri": "https://csrc.nist.gov/projects/post-quantum-cryptography",
                    "rules": rules
                }
            },
            "invocations": [{
                "executionSuccessful": !report.partial,
                "toolExecutionNotifications": notifications,
                "properties": {
                    "scanRoot": report.root,
                    "filesScanned": report.files_scanned,
                    "filesSkipped": report.files_skipped,
                    "partial": report.partial
                }
            }],
            "results": results,
            "properties": {
                "pqcGuardVersion": version,
                "partial": report.partial
            }
        }]
    })
}

fn sarif_level(risk: QuantumRisk) -> &'static str {
    match risk {
        QuantumRisk::Critical => "error",
        QuantumRisk::Moderate => "warning",
    }
}

fn encode_uri(path: &str) -> String {
    let mut encoded = String::new();
    for character in path.chars() {
        match character {
            '%' => encoded.push_str("%25"),
            ' ' => encoded.push_str("%20"),
            '#' => encoded.push_str("%23"),
            '?' => encoded.push_str("%3F"),
            _ => encoded.push(character),
        }
    }
    encoded
}
