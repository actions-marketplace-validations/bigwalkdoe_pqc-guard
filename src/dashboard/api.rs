use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::Html,
    routing::{get, post},
};
use serde::Deserialize;

use crate::dashboard::{billing, paystack, sso, storage::Storage, ui};
use crate::scanner::ScanReport;

#[derive(Deserialize)]
pub struct OrgQuery {
    pub org: Option<String>,
}

#[derive(Clone)]
pub struct AppState {
    pub storage: Arc<Storage>,
    pub token: Option<String>,
    pub auth_required: bool,
    /// Optional per-tenant bearer token -> org mapping. When set, tenant identity is
    /// derived from the authenticated token and request-supplied org values are ignored.
    pub tenants: Arc<std::collections::HashMap<String, String>>,
    pub webhook_url: Option<String>,
    pub audit_log: Option<String>,
    pub rate: Arc<std::sync::Mutex<(u32, std::time::Instant)>>,
}

#[derive(Deserialize)]
pub struct IngestBody {
    pub org: Option<String>,
    pub repo: String,
    pub commit: String,
    pub branch: Option<String>,
    pub report: ScanReport,
}

#[derive(Deserialize)]
pub struct DriftQuery {
    pub org: Option<String>,
    pub from: Option<i64>,
    pub to: Option<i64>,
}

fn check_auth(state: &AppState, headers: &axum::http::HeaderMap) -> Result<(), StatusCode> {
    if !state.auth_required {
        return Ok(());
    }
    let Some(token) = &state.token else {
        // Fail closed: auth is required but no token was configured.
        return Err(StatusCode::UNAUTHORIZED);
    };
    if token.is_empty() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let provided = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    match provided {
        Some(p) if p == token.as_str() => Ok(()),
        _ => Err(StatusCode::UNAUTHORIZED),
    }
}

/// Resolve the authenticated tenant org for a request.
///
/// When per-tenant tokens are configured, the org is derived from the bearer token and any
/// request-supplied org value is ignored. Otherwise `None` is returned and the legacy
/// request-scoped `org` query/body value is used.
fn authenticated_org(
    state: &AppState,
    headers: &axum::http::HeaderMap,
) -> Result<Option<String>, StatusCode> {
    if state.tenants.is_empty() {
        return Ok(None);
    }
    let provided = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;
    state
        .tenants
        .get(provided)
        .cloned()
        .map(Some)
        .ok_or(StatusCode::UNAUTHORIZED)
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/repos", get(list_repos))
        .route("/api/repos/:repo/reports", get(list_reports))
        .route("/api/repos/:repo/drift", get(drift))
        .route("/api/repos/:repo/timeline", get(timeline))
        .route("/api/reports", post(ingest))
        .merge(billing::router())
        .merge(sso::router())
        .merge(paystack::router())
        .with_state(state)
}

async fn index() -> Html<&'static str> {
    Html(ui::HTML)
}

async fn list_repos(
    State(state): State<AppState>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<crate::dashboard::RepoSummary>>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?.or(q.org);
    state
        .storage
        .list_repos(org.as_deref())
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn list_reports(
    State(state): State<AppState>,
    Path(repo): Path<String>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<crate::dashboard::ReportRow>>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?.or(q.org);
    state
        .storage
        .list_reports(org.as_deref(), &repo)
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn drift(
    State(state): State<AppState>,
    Path(repo): Path<String>,
    Query(q): Query<DriftQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<crate::dashboard::DriftResult>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?.or(q.org);
    state
        .storage
        .drift(org.as_deref(), &repo, q.from, q.to)
        .map(Json)
        .map_err(|e| match e {
            crate::dashboard::StorageError::NotFound(_) => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        })
}

async fn timeline(
    State(state): State<AppState>,
    Path(repo): Path<String>,
    Query(q): Query<OrgQuery>,
    headers: axum::http::HeaderMap,
) -> Result<Json<Vec<crate::dashboard::TimelinePoint>>, StatusCode> {
    check_auth(&state, &headers)?;
    let org = authenticated_org(&state, &headers)?.or(q.org);
    state
        .storage
        .timeline(org.as_deref(), &repo)
        .map(Json)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn ingest(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
    Json(body): Json<IngestBody>,
) -> Result<StatusCode, StatusCode> {
    // Simple rate limit: 60 requests per minute globally.
    {
        let mut r = state.rate.lock().unwrap();
        let now = std::time::Instant::now();
        if now.duration_since(r.1).as_secs() >= 60 {
            *r = (0, now);
        }
        if r.0 >= 60 {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        r.0 += 1;
    }
    check_auth(&state, &headers)?;
    let auth_org = authenticated_org(&state, &headers)?;
    let org = auth_org
        .as_deref()
        .or(body.org.as_deref())
        .unwrap_or("default");
    // Tier enforcement: check repo count against tier limit.
    let tier_str = state
        .storage
        .get_org_tier(org)
        .unwrap_or_else(|_| "community".to_string());
    let tier = crate::dashboard::billing::Tier::from_str_value(&tier_str);
    let repos = state.storage.list_repos(Some(org)).unwrap_or_default();
    if repos.len() >= tier.max_repos() && !repos.iter().any(|r| r.name == body.repo) {
        return Err(StatusCode::FORBIDDEN);
    }
    state
        .storage
        .insert_report(
            org,
            &body.repo,
            &body.commit,
            body.branch.as_deref(),
            &body.report,
        )
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if let Some(url) = &state.webhook_url {
        if let Ok(drift) = state.storage.drift(None, &body.repo, None, None) {
            if drift.new > 0 {
                let payload = serde_json::json!({
                    "repo": body.repo,
                    "commit": body.commit,
                    "new_findings": drift.new,
                    "details": drift.new_findings,
                });
                let _ = reqwest::blocking::Client::new()
                    .post(url)
                    .json(&payload)
                    .send();
            }
        }
    }
    if let Some(path) = &state.audit_log {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(
                f,
                "{} {} {} {}",
                chrono::Utc::now().to_rfc3339(),
                body.repo,
                body.commit,
                StatusCode::CREATED
            );
        }
    }
    Ok(StatusCode::CREATED)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(token: Option<&str>, auth_required: bool) -> AppState {
        AppState {
            storage: Arc::new(Storage::open_in_memory().unwrap()),
            token: token.map(str::to_string),
            auth_required,
            tenants: Arc::new(std::collections::HashMap::new()),
            webhook_url: None,
            audit_log: None,
            rate: Arc::new(std::sync::Mutex::new((0, std::time::Instant::now()))),
        }
    }

    fn bearer(value: &str) -> axum::http::HeaderMap {
        let mut h = axum::http::HeaderMap::new();
        h.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {value}").parse().unwrap(),
        );
        h
    }

    #[test]
    fn loopback_dev_without_auth_is_allowed() {
        assert!(check_auth(&state(None, false), &axum::http::HeaderMap::new()).is_ok());
    }

    #[test]
    fn missing_token_fails_closed() {
        assert_eq!(
            check_auth(&state(None, true), &axum::http::HeaderMap::new()).unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn empty_token_fails_closed() {
        assert_eq!(
            check_auth(&state(Some(""), true), &axum::http::HeaderMap::new()).unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn missing_malformed_and_invalid_credentials_are_rejected() {
        let s = state(Some("secret"), true);
        assert!(check_auth(&s, &axum::http::HeaderMap::new()).is_err());
        let mut malformed = axum::http::HeaderMap::new();
        malformed.insert(axum::http::header::AUTHORIZATION, "secret".parse().unwrap());
        assert!(check_auth(&s, &malformed).is_err());
        assert!(check_auth(&s, &bearer("wrong")).is_err());
    }

    #[test]
    fn valid_bearer_token_is_accepted() {
        assert!(check_auth(&state(Some("secret"), true), &bearer("secret")).is_ok());
    }

    fn tenant_state() -> AppState {
        let mut s = state(Some("global"), true);
        let mut map = std::collections::HashMap::new();
        map.insert("tok-a".to_string(), "tenant-a".to_string());
        map.insert("tok-b".to_string(), "tenant-b".to_string());
        s.tenants = Arc::new(map);
        s
    }

    #[test]
    fn tenant_is_derived_from_token() {
        let s = tenant_state();
        assert_eq!(
            authenticated_org(&s, &bearer("tok-a")).unwrap(),
            Some("tenant-a".to_string())
        );
        assert_eq!(
            authenticated_org(&s, &bearer("tok-b")).unwrap(),
            Some("tenant-b".to_string())
        );
    }

    #[test]
    fn unknown_tenant_token_is_rejected() {
        let s = tenant_state();
        assert_eq!(
            authenticated_org(&s, &bearer("nope")).unwrap_err(),
            StatusCode::UNAUTHORIZED
        );
    }
}
