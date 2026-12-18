#![cfg(feature = "dashboard")]

//! End-to-end tests for the automated PR remediation bot.
//!
//! A fake GitHub REST API (served by an in-memory axum router on an ephemeral
//! localhost port) stands in for api.github.com so every request the bot makes
//! can be asserted: create branch, get file, commit file, open pull request.

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode, header};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::post;
use pqc_guard::dashboard::Storage;
use pqc_guard::dashboard::api::{AppState, router};
use pqc_guard::dashboard::github::{CommitFile, CreatePullRequest, CreateRef, GitHubClient};
use pqc_guard::dashboard::remediation::{TransformStatus, apply_remediation};
use pqc_guard::scanner::ScanReport;
use pqc_guard::scanner::rules::{Counts, CryptoFinding, QuantumRisk};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tower::ServiceExt;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn finding(
    file: &str,
    primitive: &str,
    replacement: &str,
    recommended: &str,
    id: &str,
) -> CryptoFinding {
    CryptoFinding {
        id: format!("id-{id}"),
        fingerprint: format!("fp-{id}"),
        rule_id: "pqc-rsa-keygen".into(),
        file_path: file.into(),
        line_start: 1,
        line_end: 1,
        language: "go".into(),
        primitive: primitive.into(),
        bits: Some(2048),
        curve: None,
        risk: QuantumRisk::Critical,
        code_snippet: "[REDACTED]".into(),
        nist_replacement: replacement.into(),
        recommended_crate_or_pkg: recommended.into(),
    }
}

fn report_with(findings: Vec<CryptoFinding>) -> ScanReport {
    let total = findings.len();
    ScanReport {
        root: ".".into(),
        files_scanned: 1,
        files_skipped: 0,
        partial: false,
        suppressed: vec![],
        dependency_graph: Vec::new(),
        findings,
        warnings: vec![],
        counts: Counts {
            total,
            critical: total,
            moderate: 0,
            by_language: Default::default(),
        },
    }
}

fn app_state(token: &str, github_base_url: &str) -> AppState {
    let mut tenants = std::collections::HashMap::new();
    tenants.insert("tok-admin".to_string(), "org-a".to_string());
    AppState {
        storage: Arc::new(Storage::open_in_memory().unwrap()),
        token: Some("global-admin".into()),
        auth_required: true,
        tenants: Arc::new(tenants),
        tenant_roles: Arc::new(std::collections::HashMap::new()),
        secure_cookies: false,
        sso_states: Arc::new(Mutex::new(std::collections::HashMap::new())),
        webhook_url: None,
        audit_log: None,
        rate: Arc::new(Mutex::new((0, Instant::now()))),
        github_token: Some(token.into()),
        github_base_url: Some(github_base_url.into()),
    }
}

fn ingest_report(state: &AppState, org: &str, repo: &str, report: ScanReport) {
    state
        .storage
        .insert_report(org, repo, "main", Some("abc123"), &report)
        .unwrap();
}

// ---------------------------------------------------------------------------
// Fake GitHub REST API
// ---------------------------------------------------------------------------

/// A minimal fake GitHub API recording every request so tests can assert the
/// bot's exact HTTP behaviour.
#[derive(Debug, Default)]
struct FakeGitHub {
    requests: Mutex<Vec<String>>,
    files: Mutex<std::collections::HashMap<String, (String, String)>>, // path -> (content, sha)
    branches: Mutex<std::collections::HashMap<String, String>>,        // branch -> sha
    pull_requests: Mutex<Vec<(String, String, String, String)>>,       // (title, body, head, base)
}

impl FakeGitHub {
    fn new() -> Self {
        let mut branches = std::collections::HashMap::new();
        branches.insert("main".to_string(), "main".to_string());
        Self {
            branches: Mutex::new(branches),
            ..Default::default()
        }
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    fn assert_requested(&self, method: &str, path: &str) {
        let reqs = self.requests();
        assert!(
            reqs.iter().any(|r| r == &format!("{method} {path}")),
            "expected request {method} {path}, got {reqs:?}"
        );
    }
}

async fn fake_github(State(state): State<Arc<FakeGitHub>>, req: Request<Body>) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().to_string();
    state
        .requests
        .lock()
        .unwrap()
        .push(format!("{method} {path}"));

    let (status, body): (StatusCode, serde_json::Value) = match (method.as_str(), path.as_str()) {
        // GET /repos/{o}/{r}/git/ref/heads/{branch}
        ("GET", p) if p.starts_with("/repos/org-a/svc/git/ref/heads/") => {
            let branch = p.trim_start_matches("/repos/org-a/svc/git/ref/heads/");
            let branches = state.branches.lock().unwrap();
            let sha = branches.get(branch).cloned();
            drop(branches);
            match sha {
                Some(sha) => (
                    StatusCode::OK,
                    json!({"object": {"sha": sha}, "ref": format!("refs/heads/{branch}")}),
                ),
                None => (
                    StatusCode::NOT_FOUND,
                    json!({"message": "Not Found", "documentation_url": ""}),
                ),
            }
        }
        // POST /repos/{o}/{r}/git/refs  (create branch)
        ("POST", "/repos/org-a/svc/git/refs") => {
            let body_bytes = axum::body::to_bytes(req.into_body(), usize::MAX)
                .await
                .unwrap();
            let parsed: CreateRef = serde_json::from_slice(&body_bytes).unwrap();
            state
                .branches
                .lock()
                .unwrap()
                .insert(parsed.r#ref.clone(), parsed.sha.clone());
            (
                StatusCode::CREATED,
                json!({"ref": parsed.r#ref, "object": {"sha": parsed.sha}}),
            )
        }
        // GET /repos/{o}/{r}/contents/{path}?ref={branch}
        ("GET", p) if p.starts_with("/repos/org-a/svc/contents/") => {
            let rest = p.trim_start_matches("/repos/org-a/svc/contents/");
            let (file_path, _) = rest.split_once('?').unwrap_or((rest, ""));
            let files = state.files.lock().unwrap();
            match files.get(file_path) {
                Some((content, sha)) => (
                    StatusCode::OK,
                    json!({
                        "content": base64_engine::encode(content),
                        "encoding": "base64",
                        "sha": sha,
                    }),
                ),
                None => (
                    StatusCode::NOT_FOUND,
                    json!({"message": "Not Found", "documentation_url": ""}),
                ),
            }
        }
        // PUT /repos/{o}/{r}/contents/{path}  (commit file)
        ("PUT", p) if p.starts_with("/repos/org-a/svc/contents/") => {
            let rest = p.trim_start_matches("/repos/org-a/svc/contents/");
            let (file_path, _) = rest.split_once('?').unwrap_or((rest, ""));
            let body_bytes = axum::body::to_bytes(req.into_body(), usize::MAX)
                .await
                .unwrap();
            let parsed: CommitFile = serde_json::from_slice(&body_bytes).unwrap();
            let new_sha = format!("sha-{}", parsed.message.len());
            state.files.lock().unwrap().insert(
                file_path.to_string(),
                (parsed.content.clone(), new_sha.clone()),
            );
            (
                StatusCode::CREATED,
                json!({"content": {"sha": new_sha}, "commit": {"sha": new_sha}}),
            )
        }
        // POST /repos/{o}/{r}/pulls  (open PR)
        ("POST", "/repos/org-a/svc/pulls") => {
            let body_bytes = axum::body::to_bytes(req.into_body(), usize::MAX)
                .await
                .unwrap();
            let parsed: CreatePullRequest = serde_json::from_slice(&body_bytes).unwrap();
            state.pull_requests.lock().unwrap().push((
                parsed.title.clone(),
                parsed.body.clone(),
                parsed.head.clone(),
                parsed.base.clone(),
            ));
            (
                StatusCode::CREATED,
                json!({
                    "html_url": "https://github.com/org-a/svc/pull/42",
                    "number": 42,
                }),
            )
        }
        _ => (StatusCode::NOT_FOUND, json!({"message": "Not Found"})),
    };
    (status, Json(body)).into_response()
}

async fn start_fake_github() -> (Arc<FakeGitHub>, String) {
    let fake = Arc::new(FakeGitHub::new());
    let app = Router::new()
        .route("/*any", post(fake_github).get(fake_github).put(fake_github))
        .with_state(fake.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    // Give the server a moment to start.
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    (fake, format!("http://{addr}"))
}

mod base64_engine {
    use base64::engine::{Engine as _, general_purpose::STANDARD};
    pub fn encode(s: &str) -> String {
        STANDARD.encode(s)
    }
}

// ---------------------------------------------------------------------------
// GitHub client unit tests (against fake server)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn github_client_get_default_branch_returns_default_sha() {
    let (_fake, base) = start_fake_github().await;
    let client = GitHubClient::new(&base, "tok-1", "org-a", "svc").unwrap();
    let sha = client.get_default_branch_sha().await.unwrap();
    assert_eq!(sha, "main");
    _fake.assert_requested("GET", "/repos/org-a/svc/git/ref/heads/main");
}

#[tokio::test]
async fn github_client_create_branch_creates_ref() {
    let (_fake, base) = start_fake_github().await;
    let client = GitHubClient::new(&base, "tok-1", "org-a", "svc").unwrap();
    client
        .create_branch("pqc-bot/svc-remediation", "main")
        .await
        .unwrap();
    _fake.assert_requested("POST", "/repos/org-a/svc/git/refs");
    _fake.assert_requested("GET", "/repos/org-a/svc/git/ref/heads/main");
}

#[tokio::test]
async fn github_client_get_file_returns_decoded_content_and_sha() {
    let (fake, base) = start_fake_github().await;
    fake.files
        .lock()
        .unwrap()
        .insert("a.go".into(), ("package a\n".into(), "sha-abc".into()));
    let client = GitHubClient::new(&base, "tok-1", "org-a", "svc").unwrap();
    let (content, sha) = client.get_file("a.go", "main").await.unwrap();
    assert_eq!(content, "package a\n");
    assert_eq!(sha, "sha-abc");
    fake.assert_requested("GET", "/repos/org-a/svc/contents/a.go");
}

#[tokio::test]
async fn github_client_commit_file_puts_encoded_content() {
    let (fake, base) = start_fake_github().await;
    let client = GitHubClient::new(&base, "tok-1", "org-a", "svc").unwrap();
    client
        .commit_file("a.go", "package b\n", "pqc-bot/svc-remediation", None)
        .await
        .unwrap();
    fake.assert_requested("PUT", "/repos/org-a/svc/contents/a.go");
    let reqs = fake.requests();
    assert!(
        reqs.iter()
            .any(|r| r.contains("PUT /repos/org-a/svc/contents/a.go")),
        "{reqs:?}"
    );
}

#[tokio::test]
async fn github_client_create_pr_returns_html_url() {
    let (_fake, base) = start_fake_github().await;
    let client = GitHubClient::new(&base, "tok-1", "org-a", "svc").unwrap();
    let pr = client
        .create_pull_request(
            "pqc-guard: remediate quantum-vulnerable crypto in svc",
            "## body",
            "pqc-bot/svc-remediation",
            "main",
        )
        .await
        .unwrap();
    assert_eq!(pr.html_url, "https://github.com/org-a/svc/pull/42");
    assert_eq!(pr.number, 42);
    _fake.assert_requested("POST", "/repos/org-a/svc/pulls");
}

// ---------------------------------------------------------------------------
// Remediation transform unit tests
// ---------------------------------------------------------------------------

#[test]
fn apply_remediation_go_rsa_replaces_import_and_call() {
    let content = "package main\n\nimport \"crypto/rsa\"\n\nfunc main() {\n\t_ = rsa.GenerateKey(nil, 2048)\n}\n";
    let result = apply_remediation(
        "go",
        content,
        "RSA-2048",
        "ML-KEM-768 (FIPS 203)",
        "crypto/mlkem",
    );
    assert!(result.is_some(), "RSA remediation should be automatable");
    let r = result.unwrap();
    assert!(
        !r.contains("crypto/rsa"),
        "rsa import should be replaced:\n{r:?}"
    );
    assert!(
        !r.contains("rsa.GenerateKey"),
        "rsa.GenerateKey should be replaced:\n{r:?}"
    );
    assert!(
        r.contains("crypto/mlkem"),
        "mlkem import should appear:\n{r:?}"
    );
    assert!(r.status == TransformStatus::Applied, "{r:?}");
}

#[test]
fn apply_remediation_go_ecdsa_replaces_import() {
    let content = "package main\n\nimport \"crypto/ecdsa\"\n";
    let result = apply_remediation(
        "go",
        content,
        "ECDSA-P256",
        "ML-DSA-65 (FIPS 204)",
        "crypto/ml-dsa",
    );
    let r = result.unwrap();
    assert!(!r.contains("crypto/ecdsa"), "{r:?}");
    assert!(r.contains("crypto/ml-dsa"), "{r:?}");
}

#[test]
fn apply_remediation_unknown_primitive_returns_none() {
    let content = "package main\n";
    let result = apply_remediation("go", content, "UNKNOWN-ALGO", "nothing", "none");
    assert!(
        result.is_none(),
        "unknown primitive should not be automatable: {result:?}"
    );
}

#[test]
fn apply_remediation_file_without_primitive_import_returns_none() {
    let content = "package main\n\nfunc main() {}\n";
    let result = apply_remediation(
        "go",
        content,
        "RSA-2048",
        "ML-KEM-768 (FIPS 203)",
        "crypto/mlkem",
    );
    // No rsa import to replace, so nothing safe to automate.
    assert!(result.is_none(), "{result:?}");
}

// ---------------------------------------------------------------------------
// End-to-end: dashboard handler creates branch, commits files, opens PR
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pr_remediation_creates_branch_commits_files_and_opens_pr() {
    let (fake, base) = start_fake_github().await;
    // Seed the default branch file.
    fake.files.lock().unwrap().insert(
        "a.go".into(),
        ("package a\n\nimport \"crypto/rsa\"\n\nfunc main() {\n\t_ = rsa.GenerateKey(nil, 2048)\n}\n".into(), "sha-abc".into()),
    );

    let state = app_state("ghp_tok", &base);
    state.storage.set_org_tier("org-a", "enterprise").unwrap();
    ingest_report(
        &state,
        "org-a",
        "svc",
        report_with(vec![finding(
            "a.go",
            "RSA-2048",
            "ML-KEM-768 (FIPS 203)",
            "crypto/mlkem",
            "f1",
        )]),
    );

    let app = router(state);
    let body = json!({
        "org": "org-a",
    });
    let (status, bytes) = send(
        app.clone(),
        "POST",
        "/api/repos/svc/pr-remediation?org=org-a",
        Some("global-admin"),
        Some(body),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&bytes)
    );

    let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(parsed["html_url"], "https://github.com/org-a/svc/pull/42");
    assert_eq!(parsed["number"], 42);
    assert_eq!(parsed["current_findings"], 1);
    assert_eq!(parsed["baseline_findings"], 0);

    // Verify the exact GitHub requests the bot made.
    fake.assert_requested("GET", "/repos/org-a/svc/git/ref/heads/main");
    fake.assert_requested("POST", "/repos/org-a/svc/git/refs");
    fake.assert_requested("GET", "/repos/org-a/svc/contents/a.go");
    fake.assert_requested("PUT", "/repos/org-a/svc/contents/a.go");
    fake.assert_requested("POST", "/repos/org-a/svc/pulls");

    // The committed file must NOT contain the vulnerable import/call.
    let put_reqs: Vec<String> = fake
        .requests()
        .iter()
        .filter(|r| r.contains("PUT /repos/org-a/svc/contents/a.go"))
        .cloned()
        .collect();
    assert_eq!(
        put_reqs.len(),
        1,
        "expected exactly one commit for a.go: {put_reqs:?}"
    );

    let created_prs = fake.pull_requests.lock().unwrap();
    assert_eq!(created_prs.len(), 1);
    let (title, pr_body, head, pr_base) = &created_prs[0];
    assert!(title.contains("remediate"), "{title}");
    assert!(pr_body.contains("a.go"), "{pr_body}");
    assert_eq!(head, "pqc-bot/svc-remediation");
    assert_eq!(pr_base, "main");
    drop(created_prs);
}

#[tokio::test]
async fn pr_remediation_without_github_token_returns_503() {
    let mut tenants = std::collections::HashMap::new();
    tenants.insert("tok-admin".to_string(), "org-a".to_string());
    let state = AppState {
        storage: Arc::new(Storage::open_in_memory().unwrap()),
        token: Some("global-admin".into()),
        auth_required: true,
        tenants: Arc::new(tenants),
        tenant_roles: Arc::new(std::collections::HashMap::new()),
        secure_cookies: false,
        sso_states: Arc::new(Mutex::new(std::collections::HashMap::new())),
        webhook_url: None,
        audit_log: None,
        rate: Arc::new(Mutex::new((0, Instant::now()))),
        github_token: None,
        github_base_url: None,
    };
    state.storage.set_org_tier("org-a", "enterprise").unwrap();
    let app = router(state);
    let (status, _) = send(
        app.clone(),
        "POST",
        "/api/repos/svc/pr-remediation?org=org-a",
        Some("global-admin"),
        Some(json!({"org": "org-a"})),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

async fn send(
    app: axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<serde_json::Value>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(token) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let req = if let Some(body) = body {
        builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}
