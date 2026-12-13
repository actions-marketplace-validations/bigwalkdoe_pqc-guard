use pqc_guard::cbom::cyclonedx::{timestamp_now, to_cbom};
use pqc_guard::cbom::sarif::to_sarif;
use pqc_guard::scanner::scan_directory;

const CANARY: &str = "ghp_CANARYCANARYCANARYCANARYCANARYCANARY";

fn fixture(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("pqc-guard-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("leak.py"), format!("token = \"{CANARY}\"\n")).unwrap();
    dir
}

#[test]
fn canary_secret_is_absent_from_json_sarif_and_cbom() {
    let dir = fixture("secret-leak");
    let report = scan_directory(&dir).unwrap();
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "secret-github-token"),
        "{:?}",
        report.findings
    );

    let json = serde_json::to_string(&report).unwrap();
    for (channel, rendered) in [
        ("json", json.clone()),
        (
            "sarif",
            serde_json::to_string(&to_sarif(&report, "test")).unwrap(),
        ),
        (
            "cbom",
            serde_json::to_string(&to_cbom(&report, timestamp_now())).unwrap(),
        ),
    ] {
        assert!(
            !rendered.contains(CANARY),
            "{channel} leaked the canary secret: {rendered}"
        );
    }
    assert!(json.contains("[REDACTED]"), "{json}");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn same_line_same_rule_matches_are_distinct_and_stable() {
    let dir = fixture("secret-stable");
    let path = dir.join("leak.py");
    std::fs::write(
        &path,
        format!("keys = [\"{CANARY}\", \"ghp_SECONDCANARYSECONDCANARYSECONDCANARY\"]\n"),
    )
    .unwrap();
    let first = scan_directory(&dir).unwrap();
    let second = scan_directory(&dir).unwrap();
    let secrets: Vec<_> = first
        .findings
        .iter()
        .filter(|f| f.rule_id == "secret-github-token")
        .collect();
    assert_eq!(secrets.len(), 2);
    assert_ne!(secrets[0].fingerprint, secrets[1].fingerprint);
    let first_fps: Vec<_> = first.findings.iter().map(|f| &f.fingerprint).collect();
    let second_fps: Vec<_> = second.findings.iter().map(|f| &f.fingerprint).collect();
    assert_eq!(first_fps, second_fps, "fingerprints must be stable");

    // Moving the occurrence to a new line changes its identity.
    std::fs::write(
        &path,
        format!("\nkeys = [\"{CANARY}\", \"ghp_SECONDCANARYSECONDCANARYSECONDCANARY\"]\n"),
    )
    .unwrap();
    let moved = scan_directory(&dir).unwrap();
    let moved_fps: Vec<_> = moved
        .findings
        .iter()
        .filter(|f| f.rule_id == "secret-github-token")
        .map(|f| &f.fingerprint)
        .collect();
    assert_ne!(first_fps, moved_fps, "line changes must change identity");
    std::fs::remove_dir_all(dir).unwrap();
}
