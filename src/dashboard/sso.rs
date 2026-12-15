use crate::dashboard::api::{AppState, authorize_org};
use axum::{
    Json, Router,
    extract::{Form, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use base64::Engine;
use samael::crypto::{CertificateDer, CryptoProvider, ReduceMode, XmlSec};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

/// SSO provider configuration for an organization.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoConfig {
    pub org: String,
    pub provider: String, // "oidc"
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

/// OIDC callback with authorization code and the one-time state nonce.
#[derive(Debug, Deserialize)]
pub struct SamlAcsBody {
    #[serde(rename = "SAMLResponse")]
    pub saml_response: String,
    #[serde(rename = "RelayState")]
    pub relay_state: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct OidcCallbackQuery {
    pub code: String,
    pub state: String,
}

const STATE_TTL: Duration = Duration::from_secs(600);

fn issue_state(state: &AppState, org: &str) -> String {
    let nonce = uuid::Uuid::new_v4().to_string();
    let mut states = state.sso_states.lock().unwrap();
    states.retain(|_, (_, issued)| issued.elapsed() < STATE_TTL);
    states.insert(nonce.clone(), (org.to_string(), Instant::now()));
    nonce
}

fn consume_state(state: &AppState, nonce: &str) -> Option<String> {
    let mut states = state.sso_states.lock().unwrap();
    let (org, issued) = states.remove(nonce)?;
    (issued.elapsed() < STATE_TTL).then_some(org)
}

/// Initiate OIDC login — redirect to provider with a one-time state nonce.
pub async fn oidc_login(
    State(state): State<AppState>,
    Query(q): Query<OidcLoginQuery>,
) -> Result<axum::response::Redirect, StatusCode> {
    let org = q.org.as_deref().unwrap_or("default");
    let cfg = state
        .storage
        .get_sso_config(org)
        .map_err(|_| StatusCode::NOT_FOUND)?;
    if cfg.provider != "oidc" {
        return Err(StatusCode::BAD_REQUEST);
    }
    let nonce = issue_state(&state, org);
    let auth_url = format!(
        "{}/authorize?client_id={}&redirect_uri={}&response_type=code&scope={}&state={}",
        cfg.issuer.trim_end_matches('/'),
        cfg.client_id,
        cfg.redirect_uri,
        cfg.scopes.replace(' ', "%20"),
        nonce,
    );
    Ok(axum::response::Redirect::temporary(&auth_url))
}

/// Handle OIDC callback — validate state, then exchange the code for tokens.
pub async fn oidc_callback(
    State(state): State<AppState>,
    Query(q): Query<OidcCallbackQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let org = consume_state(&state, &q.state).ok_or(StatusCode::BAD_REQUEST)?;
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

/// Retrieve the stored SSO config for an org (admin only).
pub async fn get_sso_config_handler(
    State(state): State<AppState>,
    Query(q): Query<crate::dashboard::api::OrgQuery>,
    headers: HeaderMap,
) -> Result<Json<SsoConfig>, StatusCode> {
    let org = q.org.as_deref().unwrap_or("default");
    crate::dashboard::api::require_admin(&state, &headers)?;
    crate::dashboard::api::authorize_org(&state, &headers, org)?;
    let cfg = state
        .storage
        .get_sso_config(org)
        .map_err(|_| StatusCode::NOT_FOUND)?;
    Ok(Json(cfg))
}

/// Store SSO config for the authenticated tenant's org.
pub async fn configure_sso(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(config): Json<SsoConfig>,
) -> Result<StatusCode, StatusCode> {
    crate::dashboard::api::require_admin(&state, &headers)?;
    authorize_org(&state, &headers, &config.org)?;
    if config.provider != "oidc" {
        return Err(StatusCode::BAD_REQUEST);
    }
    if config.issuer.trim().is_empty()
        || config.client_id.trim().is_empty()
        || config.client_secret.trim().is_empty()
        || config.redirect_uri.trim().is_empty()
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    state
        .storage
        .save_sso_config(&config)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::CREATED)
}

#[derive(Debug, Deserialize)]
pub struct SamlConfigBody {
    pub org: String,
    pub idp_entity_id: String,
    pub idp_sso_url: String,
    pub sp_entity_id: String,
    pub certificate: String,
}

pub async fn configure_saml(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SamlConfigBody>,
) -> Result<StatusCode, StatusCode> {
    crate::dashboard::api::require_admin(&state, &headers)?;
    crate::dashboard::api::authorize_org(&state, &headers, &body.org)?;
    if body.idp_entity_id.trim().is_empty()
        || body.idp_sso_url.trim().is_empty()
        || body.sp_entity_id.trim().is_empty()
        || body.certificate.trim().is_empty()
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let cfg = crate::dashboard::SamlConfig {
        org: body.org,
        idp_entity_id: body.idp_entity_id,
        idp_sso_url: body.idp_sso_url,
        sp_entity_id: body.sp_entity_id,
        certificate: body.certificate,
    };
    state
        .storage
        .save_saml_config(&cfg)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::CREATED)
}

pub async fn get_saml_config_handler(
    State(state): State<AppState>,
    Query(q): Query<OidcLoginQuery>,
    headers: HeaderMap,
) -> Result<Json<crate::dashboard::SamlConfig>, StatusCode> {
    let org = q.org.as_deref().unwrap_or("default");
    crate::dashboard::api::require_admin(&state, &headers)?;
    crate::dashboard::api::authorize_org(&state, &headers, org)?;
    state
        .storage
        .get_saml_config(org)
        .map(Json)
        .map_err(|_| StatusCode::NOT_FOUND)
}

#[derive(Debug, serde::Deserialize)]
pub struct SamlVerifyBody {
    pub org: Option<String>,
    pub xml: String,
}

pub async fn saml_verify(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SamlVerifyBody>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let org = body.org.as_deref().unwrap_or("default");
    crate::dashboard::api::require_admin(&state, &headers)?;
    authorize_org(&state, &headers, org)?;
    let cfg = state
        .storage
        .get_saml_config(org)
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let cert_der = openssl::x509::X509::from_pem(cfg.certificate.as_bytes())
        .and_then(|c| c.to_der())
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let cert = CertificateDer::from(cert_der);
    let valid =
        XmlSec::reduce_xml_to_signed(&body.xml, &[cert], ReduceMode::ValidateAndMark).is_ok();
    Ok(Json(serde_json::json!({"valid": valid})))
}

pub async fn saml_acs(
    State(state): State<AppState>,
    Form(body): Form<SamlAcsBody>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let org = body.relay_state.as_deref().unwrap_or("default");
    let cfg = state
        .storage
        .get_saml_config(org)
        .map_err(|_| StatusCode::NOT_FOUND)?;
    // decode base64
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(body.saml_response.trim())
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let xml = String::from_utf8(bytes).map_err(|_| StatusCode::BAD_REQUEST)?;
    // verify signature
    let cert_der = openssl::x509::X509::from_pem(cfg.certificate.as_bytes())
        .and_then(|c| c.to_der())
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let cert = samael::crypto::CertificateDer::from(cert_der);
    samael::crypto::XmlSec::reduce_xml_to_signed(
        &xml,
        &[cert],
        samael::crypto::ReduceMode::ValidateAndMark,
    )
    .map_err(|_| StatusCode::UNAUTHORIZED)?;
    // extract NameID (simple)
    let subject = extract_name_id(&xml).unwrap_or_else(|| "unknown".to_string());
    Ok(Json(
        serde_json::json!({"status": "ok", "org": org, "subject": subject}),
    ))
}

fn extract_name_id(xml: &str) -> Option<String> {
    let start = xml.find("<saml:NameID")?;
    let tag_end = xml[start..].find('>')? + start;
    let content_start = tag_end + 1;
    let content_end = xml[content_start..].find("</saml:NameID>")? + content_start;
    Some(xml[content_start..content_end].trim().to_string())
}

pub async fn saml_login(
    State(state): State<AppState>,
    Query(q): Query<OidcLoginQuery>,
) -> Result<axum::response::Redirect, StatusCode> {
    let org = q.org.as_deref().unwrap_or("default");
    let cfg = state
        .storage
        .get_saml_config(org)
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let id = format!("_{}", uuid::Uuid::new_v4());
    let now = chrono::Utc::now().to_rfc3339();
    let authn = format!(
        r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{}" Version="2.0" IssueInstant="{}" Destination="{}" AssertionConsumerServiceURL="{}"><saml:Issuer>{}</saml:Issuer></samlp:AuthnRequest>"#,
        id, now, cfg.idp_sso_url, cfg.sp_entity_id, cfg.sp_entity_id
    );
    // deflate + base64
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write;
    let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
    e.write_all(authn.as_bytes())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let compressed = e.finish().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(compressed);
    let url = format!(
        "{}?SAMLRequest={}&RelayState={}",
        cfg.idp_sso_url,
        urlencoding(&encoded),
        org
    );
    Ok(axum::response::Redirect::temporary(&url))
}

fn urlencoding(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '~' => c.to_string(),
            _ => format!("%{:02X}", c as u32),
        })
        .collect()
}

/// Build SAML SP metadata XML from entity id and ACS url.
pub fn build_saml_metadata(entity_id: &str, acs_url: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{}">
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</NameIDFormat>
    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{}" index="0" isDefault="true"/>
  </SPSSODescriptor>
</EntityDescriptor>"#,
        entity_id, acs_url
    )
}

/// Generate basic SAML SP metadata from a stored config.
pub async fn saml_metadata(
    State(state): State<AppState>,
    Query(q): Query<OidcLoginQuery>,
) -> Result<(StatusCode, String), StatusCode> {
    let org = q.org.as_deref().unwrap_or("default");
    let cfg = state
        .storage
        .get_saml_config(org)
        .map_err(|_| StatusCode::NOT_FOUND)?;
    Ok((
        StatusCode::OK,
        build_saml_metadata(&cfg.sp_entity_id, &cfg.idp_sso_url),
    ))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/sso/login", get(oidc_login))
        .route("/api/sso/callback", get(oidc_callback))
        .route("/api/sso/configure", post(configure_sso))
        .route("/api/sso/config", get(get_sso_config_handler))
        .route("/api/sso/saml/metadata", get(saml_metadata))
        .route("/api/sso/saml/login", get(saml_login))
        .route("/api/sso/saml/acs", post(saml_acs))
        .route("/api/sso/saml/verify", post(saml_verify))
        .route("/api/sso/saml/configure", post(configure_saml))
        .route("/api/sso/saml/config", get(get_saml_config_handler))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn app_state() -> AppState {
        AppState {
            storage: Arc::new(crate::dashboard::Storage::open_in_memory().unwrap()),
            token: Some("admin".into()),
            auth_required: true,
            tenants: Arc::new(std::collections::HashMap::new()),
            tenant_roles: Arc::new(std::collections::HashMap::new()),
            secure_cookies: false,
            sso_states: Arc::new(Mutex::new(std::collections::HashMap::new())),
            webhook_url: None,
            audit_log: None,
            rate: Arc::new(Mutex::new((0, Instant::now()))),
        }
    }

    #[test]
    fn metadata_contains_entity_and_acs() {
        let xml = build_saml_metadata("https://sp.example.com", "https://sp.example.com/acs");
        assert!(xml.contains("https://sp.example.com"));
        assert!(xml.contains("AssertionConsumerService"));
        assert!(xml.contains("https://sp.example.com/acs"));
    }

    #[test]
    fn state_nonce_is_one_time_and_org_bound() {
        let state = app_state();
        let nonce = issue_state(&state, "tenant-a");
        assert_eq!(consume_state(&state, &nonce), Some("tenant-a".into()));
        assert_eq!(consume_state(&state, &nonce), None);
        assert_eq!(consume_state(&state, "unknown"), None);
    }

    #[test]
    fn expired_state_nonce_is_rejected() {
        let state = app_state();
        let nonce = issue_state(&state, "tenant-a");
        {
            let mut states = state.sso_states.lock().unwrap();
            let (_, issued) = states.get_mut(&nonce).unwrap();
            *issued = Instant::now() - STATE_TTL - Duration::from_secs(1);
        }
        assert_eq!(consume_state(&state, &nonce), None);
    }
}
