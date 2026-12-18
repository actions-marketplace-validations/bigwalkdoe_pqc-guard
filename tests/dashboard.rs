#![cfg(feature = "dashboard")]

use pqc_guard::dashboard::{Storage, StorageError};
use pqc_guard::scanner::ScanReport;
use pqc_guard::scanner::rules::{Counts, CryptoFinding, QuantumRisk};

fn finding(fingerprint: &str, file: &str, line: usize) -> CryptoFinding {
    CryptoFinding {
        id: format!("id-{fingerprint}"),
        fingerprint: fingerprint.into(),
        rule_id: "pqc-rsa-keygen".into(),
        file_path: file.into(),
        line_start: line,
        line_end: line,
        language: "go".into(),
        primitive: "RSA-2048".into(),
        bits: Some(2048),
        curve: None,
        risk: QuantumRisk::Critical,
        code_snippet: "rsa.GenerateKey(rand.Reader, 2048)".into(),
        nist_replacement: "ML-KEM-768 (FIPS 203)".into(),
        recommended_crate_or_pkg: "crypto/mlkem".into(),
    }
}

fn report(findings: Vec<CryptoFinding>) -> ScanReport {
    ScanReport {
        root: ".".into(),
        files_scanned: 1,
        files_skipped: 0,
        partial: false,
        suppressed: vec![],
        dependency_graph: Vec::new(),
        findings,
        warnings: vec![],
        counts: Counts::default(),
    }
}

#[test]
fn storage_round_trips_reports_and_computes_drift() {
    let storage = Storage::open_in_memory().unwrap();
    let r1 = report(vec![finding("a", "a.go", 1), finding("b", "b.go", 2)]);
    let r2 = report(vec![finding("b", "b.go", 2), finding("c", "c.go", 3)]);

    storage
        .insert_report("default", "repo1", "commit1", Some("main"), &r1)
        .unwrap();
    storage
        .insert_report("default", "repo1", "commit2", Some("main"), &r2)
        .unwrap();

    let repos = storage.list_repos("default").unwrap();
    assert_eq!(repos.len(), 1);
    assert_eq!(repos[0].org, "default");
    assert_eq!(repos[0].name, "repo1");
    assert_eq!(repos[0].report_count, 2);

    let reports = storage.list_reports("default", "repo1").unwrap();
    assert_eq!(reports.len(), 2);

    let drift = storage.drift("default", "repo1", None, None).unwrap();
    assert_eq!(drift.resolved, 1);
    assert_eq!(drift.remaining, 1);
    assert_eq!(drift.new, 1);
    assert_eq!(drift.new_findings.len(), 1);
}

#[test]
fn two_tenants_can_share_repo_names_without_collision() {
    let storage = Storage::open_in_memory().unwrap();
    let r = report(vec![finding("a", "a.go", 1)]);
    storage
        .insert_report("tenant-a", "api", "c1", None, &r)
        .unwrap();
    storage
        .insert_report("tenant-b", "api", "c1", None, &r)
        .unwrap();

    let a = storage.list_repos("tenant-a").unwrap();
    let b = storage.list_repos("tenant-b").unwrap();
    assert_eq!(a.len(), 1);
    assert_eq!(b.len(), 1);
    assert_eq!(a[0].org, "tenant-a");
    assert_eq!(b[0].org, "tenant-b");

    let a_reports = storage.list_reports("tenant-a", "api").unwrap();
    let b_reports = storage.list_reports("tenant-b", "api").unwrap();
    assert_eq!(a_reports.len(), 1);
    assert_eq!(b_reports.len(), 1);
}

#[test]
fn drift_requires_two_reports() {
    let storage = Storage::open_in_memory().unwrap();
    let r1 = report(vec![finding("a", "a.go", 1)]);
    storage
        .insert_report("default", "repo1", "commit1", None, &r1)
        .unwrap();
    let err = storage.drift("default", "repo1", None, None).unwrap_err();
    assert!(matches!(err, StorageError::NotFound(_)));
}

#[test]
fn org_aggregate_combines_reports_across_repos() {
    let storage = Storage::open_in_memory().unwrap();
    let r1 = report(vec![finding("a", "a.go", 1)]);
    let r2 = report(vec![finding("b", "b.go", 2), finding("c", "c.go", 3)]);
    storage
        .insert_report("default", "repo1", "c1", None, &r1)
        .unwrap();
    storage
        .insert_report("default", "repo2", "c2", None, &r2)
        .unwrap();
    let agg = storage.org_aggregate("default").unwrap();
    assert_eq!(agg.len(), 2);
    let total: usize = agg.iter().map(|r| r.report.findings.len()).sum();
    assert_eq!(total, 3);
}

#[test]
fn tenant_scoped_storage_operations_do_not_leak() {
    let storage = Storage::open_in_memory().unwrap();
    let ra = report(vec![finding("a", "a.go", 1)]);
    let rb = report(vec![finding("b", "b.go", 2)]);
    storage
        .insert_report("org-a", "svc", "ca1", Some("main"), &ra)
        .unwrap();
    storage
        .insert_report("org-b", "svc", "cb1", Some("main"), &rb)
        .unwrap();

    // list_reports scoped
    let a = storage.list_reports("org-a", "svc").unwrap();
    let b = storage.list_reports("org-b", "svc").unwrap();
    assert_eq!(a.len(), 1);
    assert_eq!(b.len(), 1);
    assert_eq!(a[0].commit, "ca1");
    assert_eq!(b[0].commit, "cb1");

    // drift scoped
    storage
        .insert_report("org-a", "svc", "ca2", Some("main"), &report(vec![]))
        .unwrap();
    let drift_a = storage.drift("org-a", "svc", None, None).unwrap();
    assert_eq!(drift_a.to_commit, "ca2");
    let drift_b = storage.drift("org-b", "svc", None, None);
    assert!(matches!(drift_b, Err(StorageError::NotFound(_))));

    // org_aggregate scoped
    let agg_a = storage.org_aggregate("org-a").unwrap();
    let agg_b = storage.org_aggregate("org-b").unwrap();
    assert!(agg_a.iter().all(|r| r.commit.starts_with("ca")));
    assert!(agg_b.iter().all(|r| r.commit.starts_with("cb")));

    // delete scoped
    storage.delete_repo("org-a", "svc").unwrap();
    assert!(storage.list_reports("org-a", "svc").unwrap().is_empty());
    assert_eq!(storage.list_reports("org-b", "svc").unwrap().len(), 1);
}

#[test]
fn same_repo_and_commit_allowed_across_tenants() {
    let storage = Storage::open_in_memory().unwrap();
    let r = report(vec![finding("a", "a.go", 1)]);
    storage
        .insert_report("org-a", "svc", "same", Some("main"), &r)
        .unwrap();
    storage
        .insert_report("org-b", "svc", "same", Some("main"), &r)
        .unwrap();
    assert_eq!(storage.list_reports("org-a", "svc").unwrap().len(), 1);
    assert_eq!(storage.list_reports("org-b", "svc").unwrap().len(), 1);
}

#[test]
fn legacy_reports_migration_is_tenant_scoped() {
    // Simulate a legacy DB with reports table lacking org and with UNIQUE(repo, commit_sha).
    let conn = rusqlite::Connection::open_in_memory().unwrap();
    conn.execute_batch(
        "CREATE TABLE orgs (name TEXT PRIMARY KEY, created_at TEXT NOT NULL);
         CREATE TABLE repos (name TEXT PRIMARY KEY);
         CREATE TABLE reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repo TEXT NOT NULL,
            commit_sha TEXT NOT NULL,
            branch TEXT,
            scanned_at TEXT NOT NULL,
            report_json TEXT NOT NULL,
            UNIQUE(repo, commit_sha)
         );
         INSERT INTO orgs(name, created_at) VALUES ('default', '2026-01-01T00:00:00Z');
         INSERT INTO repos(name) VALUES ('svc');
         INSERT INTO reports(repo, commit_sha, branch, scanned_at, report_json)
         VALUES ('svc', 'c1', 'main', '2026-01-01T00:00:00Z', '{\"root\":\".\",\"files_scanned\":0,\"files_skipped\":0,\"findings\":[],\"warnings\":[],\"counts\":{\"total\":0,\"critical\":0,\"moderate\":0,\"by_language\":{}},\"partial\":false}');
        ",
    ).unwrap();
    drop(conn);

    // Storage::open should migrate it; since we used in-memory we need file.
    let dir = std::env::temp_dir().join(format!("pqc-migrate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("legacy.db");
    let conn = rusqlite::Connection::open(&db).unwrap();
    conn.execute_batch(
        "CREATE TABLE orgs (name TEXT PRIMARY KEY, created_at TEXT NOT NULL);
         CREATE TABLE repos (name TEXT PRIMARY KEY);
         CREATE TABLE reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            repo TEXT NOT NULL,
            commit_sha TEXT NOT NULL,
            branch TEXT,
            scanned_at TEXT NOT NULL,
            report_json TEXT NOT NULL,
            UNIQUE(repo, commit_sha)
         );
         INSERT INTO orgs(name, created_at) VALUES ('default', '2026-01-01T00:00:00Z');
         INSERT INTO repos(name) VALUES ('svc');
         INSERT INTO reports(repo, commit_sha, branch, scanned_at, report_json)
         VALUES ('svc', 'c1', 'main', '2026-01-01T00:00:00Z', '{\"root\":\".\",\"files_scanned\":0,\"files_skipped\":0,\"findings\":[],\"warnings\":[],\"counts\":{\"total\":0,\"critical\":0,\"moderate\":0,\"by_language\":{}},\"partial\":false}');
        ",
    ).unwrap();
    drop(conn);

    let storage = Storage::open(db.to_str().unwrap()).unwrap();
    // Legacy row is visible under default org.
    let reports = storage.list_reports("default", "svc").unwrap();
    assert_eq!(reports.len(), 1);
    // Same repo+commit can now be inserted for a different tenant.
    let r = report(vec![finding("a", "a.go", 1)]);
    storage
        .insert_report("tenant-b", "svc", "c1", Some("main"), &r)
        .unwrap();
    assert_eq!(storage.list_reports("default", "svc").unwrap().len(), 1);
    assert_eq!(storage.list_reports("tenant-b", "svc").unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn search_findings_is_tenant_scoped() {
    let storage = Storage::open_in_memory().unwrap();
    storage
        .insert_report(
            "org-a",
            "svc",
            "ca1",
            Some("main"),
            &report(vec![finding("a", "a.go", 1)]),
        )
        .unwrap();
    storage
        .insert_report(
            "org-b",
            "svc",
            "cb1",
            Some("main"),
            &report(vec![finding("b", "b.go", 2)]),
        )
        .unwrap();
    let a = storage.search_findings("org-a", "RSA").unwrap();
    let b = storage.search_findings("org-b", "RSA").unwrap();
    assert!(a.iter().all(|f| f.repo == "svc"));
    assert!(b.iter().all(|f| f.repo == "svc"));
    // Ensure results come from own tenant's report context by checking totals indirectly via isolation
    assert_eq!(a.len(), 1);
    assert_eq!(b.len(), 1);
    // No cross-tenant leakage: searching org-a should not return org-b-only data; counts are scoped by storage.list_reports(org,...)
    let none = storage.search_findings("org-c", "RSA").unwrap();
    assert!(none.is_empty());
}

#[test]
fn report_derived_storage_views_are_tenant_scoped() {
    let storage = Storage::open_in_memory().unwrap();
    storage
        .insert_report(
            "org-a",
            "svc",
            "ca1",
            Some("main"),
            &report(vec![finding("a", "a.go", 1)]),
        )
        .unwrap();
    storage
        .insert_report("org-a", "svc", "ca2", Some("main"), &report(vec![]))
        .unwrap();
    storage
        .insert_report(
            "org-b",
            "svc",
            "cb1",
            Some("main"),
            &report(vec![finding("b", "b.go", 2)]),
        )
        .unwrap();

    let tl_a = storage.timeline("org-a", "svc").unwrap();
    let tl_b = storage.timeline("org-b", "svc").unwrap();
    assert_eq!(tl_a.len(), 2);
    assert_eq!(tl_b.len(), 1);

    let rem_a = storage.remediation_plan("org-a", "svc").unwrap();
    let rem_b = storage.remediation_plan("org-b", "svc").unwrap();
    assert_eq!(rem_a.len(), 0); // latest has no findings
    assert_eq!(rem_b.len(), 1);

    let top_a = storage.top_findings("org-a", 10).unwrap();
    let top_b = storage.top_findings("org-b", 10).unwrap();
    assert!(top_a.iter().all(|f| f.repo == "svc"));
    assert_eq!(top_b.len(), 1);

    let hist_a = storage.scan_history("org-a", 10).unwrap();
    let hist_b = storage.scan_history("org-b", 10).unwrap();
    assert_eq!(hist_a.len(), 2);
    assert_eq!(hist_b.len(), 1);
}
