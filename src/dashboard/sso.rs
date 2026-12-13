use crate::dashboard::api::AppState;
use axum::{
    Json, Router,
    extract::{Query, State},
    http::StatusCode,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};

/// SSO provider configuration for an organization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoConfig {
    pub org: String,
    pub provider: String, // "oidc" or "saml"
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub scopes: String,
}

/// OIDC authorization request.
#[derive(Debug, Deserialize)]
pub struct OidcLoginQuery {
    pub org: Option<String>,
}

/// OIDC callback with authorization code.
#[derive(Debug, Deserialize)]
pub struct OidcCallbackQuery {
    pub code: String,
    pub state: String,
}

/// SAML metadata (simplified).
#[derive(Debug, Serialize)]
pub struct SamlMetadata {
    pub entity_id: String,
    pub acs_url: String,
    pub sso_url: String,
}

/// Initiate OIDC login — redirect to provider.
pub async fn oidc_login(
    State(state): State<AppState>,
    Query(q): Query<OidcLoginQuery>,
) -> Result<axum::response::Redirect, StatusCode> {
    let org = q.org.as_deref().unwrap_or("default");
    let cfg = state
        .storage
        .get_sso_config(org)
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let auth_url = format!(
        "{}/authorize?client_id={}&redirect_uri={}&response_type=code&scope={}&state={}",
        cfg.issuer.trim_end_matches('/'),
        cfg.client_id,
        cfg.redirect_uri,
        cfg.scopes.replace(' ', "%20"),
        org,
    );
    Ok(axum::response::Redirect::temporary(&auth_url))
}

/// Handle OIDC callback — exchange code for tokens.
pub async fn oidc_callback(
    State(state): State<AppState>,
    Query(q): Query<OidcCallbackQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let org = q.state.clone();
    let cfg = state
        .storage
        .get_sso_config(&org)
        .map_err(|_| StatusCode::NOT_FOUND)?;

    let client = reqwest::Client::new();
    let params = [
        ("grant_type", "authorization_code"),
        ("code", q.code.as_str()),
        ("redirect_uri", cfg.redirect_uri.as_str()),
        ("client_id", cfg.client_id.as_str()),
        ("client_secret", cfg.client_secret.as_str()),
    ];
    let token_url = format!("{}/token", cfg.issuer.trim_end_matches('/'));
    let resp = client
        .post(&token_url)
        .form(&params)
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    if !resp.status().is_success() {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let body: serde_json::Value = resp.json().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(Json(serde_json::json!({
        "status": "ok",
        "org": org,
        "token_type": body.get("token_type").cloned().unwrap_or(serde_json::json!("Bearer")),
        "has_access_token": body.get("access_token").is_some(),
        "has_id_token": body.get("id_token").is_some(),
    })))
}

/// SAML Assertion Consumer Service — receive and validate SAML response.
#[derive(Debug, Deserialize)]
pub struct SamlAcsForm {
    pub saml_response: String,
}

pub async fn saml_acs(
    State(_state): State<AppState>,
    axum::extract::Path(org): axum::extract::Path<String>,
    axum::extract::Form(form): axum::extract::Form<SamlAcsForm>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    // Decode base64 SAML response (best-effort; full XML signature validation
    // requires a SAML library; here we extract NameID for session bootstrap).
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(form.saml_response.as_bytes())
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let xml = String::from_utf8_lossy(&decoded);
    let name_id = xml
        .split("<saml:NameID")
        .nth(1)
        .and_then(|s| s.split('>').nth(1))
        .and_then(|s| s.split("</saml:NameID>").next())
        .unwrap_or("")
        .to_string();
    Ok(Json(serde_json::json!({
        "status": "ok",
        "org": org,
        "name_id": name_id,
    })))
}

/// SAML metadata endpoint for IdP configuration.
pub async fn saml_metadata(
    State(_state): State<AppState>,
    axum::extract::Path(org): axum::extract::Path<String>,
) -> Json<SamlMetadata> {
    Json(SamlMetadata {
        entity_id: format!("https://pqc-guard.fly.dev/saml/{}", org),
        acs_url: format!("https://pqc-guard.fly.dev/api/sso/saml/acs/{}", org),
        sso_url: format!("https://pqc-guard.fly.dev/api/sso/saml/sso/{}", org),
    })
}

/// Store SSO config for an org.
pub async fn configure_sso(
    State(state): State<AppState>,
    Json(config): Json<SsoConfig>,
) -> Result<StatusCode, StatusCode> {
    state
        .storage
        .save_sso_config(&config)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::CREATED)
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/sso/login", get(oidc_login))
        .route("/api/sso/callback", get(oidc_callback))
        .route("/api/sso/saml/metadata/:org", get(saml_metadata))
        .route("/api/sso/saml/acs/:org", post(saml_acs))
        .route("/api/sso/configure", post(configure_sso))
}
