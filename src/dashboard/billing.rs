use crate::dashboard::api::{AppState, authorize_org};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};

/// Subscription tier for an organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Community,
    Team,
    Enterprise,
}

impl Tier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Tier::Community => "community",
            Tier::Team => "team",
            Tier::Enterprise => "enterprise",
        }
    }

    pub fn from_str_value(s: &str) -> Self {
        match s.to_ascii_lowercase().as_str() {
            "team" => Tier::Team,
            "enterprise" => Tier::Enterprise,
            _ => Tier::Community,
        }
    }

    /// Monthly price in USD (per seat for Team).
    pub fn monthly_price_usd(&self) -> u32 {
        match self {
            Tier::Community => 0,
            Tier::Team => 49,
            Tier::Enterprise => 0, // custom quote
        }
    }

    /// Max repos allowed.
    pub fn max_repos(&self) -> usize {
        match self {
            Tier::Community => 1,
            Tier::Team => 25,
            Tier::Enterprise => usize::MAX,
        }
    }

    /// Whether air-gapped deployment is available.
    pub fn air_gapped(&self) -> bool {
        matches!(self, Tier::Enterprise)
    }

    /// Numeric rank for tier comparisons (higher = more capable).
    pub fn rank(&self) -> u8 {
        match self {
            Tier::Community => 0,
            Tier::Team => 1,
            Tier::Enterprise => 2,
        }
    }
}

/// Enforce a minimum tier for an org, returning 403 if the org's tier is below `min`.
pub fn require_min_tier(state: &AppState, org: &str, min: Tier) -> Result<(), StatusCode> {
    let tier = Tier::from_str_value(
        &state
            .storage
            .get_org_tier(org)
            .unwrap_or_else(|_| "community".to_string()),
    );
    if tier.rank() < min.rank() {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(())
}

/// Stripe checkout session request.
#[derive(Debug, Deserialize)]
pub struct CheckoutRequest {
    pub org: String,
    pub tier: String,
    pub seats: Option<u32>,
    pub success_url: String,
    pub cancel_url: String,
}

/// Stripe checkout session response.
#[derive(Debug, Serialize)]
pub struct CheckoutResponse {
    pub checkout_url: String,
    pub session_id: String,
}

/// Create a Stripe checkout session for upgrading an org.
pub async fn create_checkout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CheckoutRequest>,
) -> Result<Json<CheckoutResponse>, StatusCode> {
    authorize_org(&state, &headers, &req.org)?;
    let tier = Tier::from_str_value(&req.tier);
    if tier == Tier::Community {
        return Err(StatusCode::BAD_REQUEST);
    }

    let stripe_key =
        std::env::var("STRIPE_SECRET_KEY").map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let seats = req.seats.unwrap_or(1);

    // Call Stripe REST API to create checkout session
    let client = reqwest::Client::new();
    let params = vec![
        ("mode", "subscription".to_string()),
        ("success_url", req.success_url.clone()),
        ("cancel_url", req.cancel_url.clone()),
        ("line_items[0][price]", price_id_for_tier(tier).to_string()),
        ("line_items[0][quantity]", seats.to_string()),
        ("metadata[org]", req.org.clone()),
        ("metadata[tier]", tier.as_str().to_string()),
    ];

    let resp = client
        .post("https://api.stripe.com/v1/checkout/sessions")
        .header("Authorization", format!("Bearer {}", stripe_key))
        .form(&params)
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    if !resp.status().is_success() {
        eprintln!("Stripe error: {}", resp.text().await.unwrap_or_default());
        return Err(StatusCode::BAD_GATEWAY);
    }

    let body: serde_json::Value = resp.json().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    let url = body["url"]
        .as_str()
        .ok_or(StatusCode::BAD_GATEWAY)?
        .to_string();
    let id = body["id"]
        .as_str()
        .ok_or(StatusCode::BAD_GATEWAY)?
        .to_string();

    Ok(Json(CheckoutResponse {
        checkout_url: url,
        session_id: id,
    }))
}

fn price_id_for_tier(tier: Tier) -> &'static str {
    match tier {
        Tier::Team => "price_team_monthly_49",
        Tier::Enterprise => "price_enterprise_annual",
        Tier::Community => "",
    }
}

/// Get current tier for an org.
pub async fn get_tier(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Path(org): axum::extract::Path<String>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    authorize_org(&state, &headers, &org)?;
    let tier = state
        .storage
        .get_org_tier(&org)
        .unwrap_or_else(|_| "community".to_string());
    Ok(Json(serde_json::json!({ "org": org, "tier": tier })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/billing/checkout", post(create_checkout))
        .route("/api/billing/tier/:org", get(get_tier))
}
