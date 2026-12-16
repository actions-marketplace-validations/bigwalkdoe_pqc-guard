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

/// Public tier comparison data exposed to the dashboard UI so enterprise
/// claims are defined in one place (the `Tier` enum) and rendered in the UI.
#[derive(Debug, Serialize)]
pub struct TierInfo {
    pub name: String,
    pub price_month_usd: u32,
    pub max_repos: String,
    pub air_gapped: bool,
    pub features: Vec<String>,
}

fn tier_info(tier: Tier) -> TierInfo {
    let features = match tier {
        Tier::Community => vec![
            "1 repo".into(),
            "Basic drift detection".into(),
            "Community support".into(),
        ],
        Tier::Team => vec![
            "25 repos".into(),
            "Drift + trend timelines".into(),
            "Compliance export packs".into(),
            "Email support".into(),
        ],
        Tier::Enterprise => vec![
            "Unlimited repos".into(),
            "Air-gapped deployment".into(),
            "Automated PR remediation bot".into(),
            "Signed compliance export packs (NIST/FedRAMP/DORA/NIS2)".into(),
            "SAML SSO + RBAC".into(),
            "Priority support + custom quote".into(),
        ],
    };
    TierInfo {
        name: tier.as_str().to_string(),
        price_month_usd: tier.monthly_price_usd(),
        max_repos: match tier {
            Tier::Community => "1".into(),
            Tier::Team => "25".into(),
            Tier::Enterprise => "unlimited".into(),
        },
        air_gapped: tier.air_gapped(),
        features,
    }
}

/// List all subscription tiers with their features, for the UI comparison panel.
pub async fn list_tiers() -> Json<Vec<serde_json::Value>> {
    let tiers = vec![
        tier_info(Tier::Community),
        tier_info(Tier::Team),
        tier_info(Tier::Enterprise),
    ];
    Json(
        tiers
            .into_iter()
            .map(|t| serde_json::to_value(t).unwrap())
            .collect(),
    )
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
/// Purchases are handled by the Devtools Licensing catalog.
pub async fn create_checkout(
    State(_state): State<AppState>,
    _headers: HeaderMap,
    Json(_req): Json<CheckoutRequest>,
) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::GONE,
        Json(serde_json::json!({
            "error": "in-app purchases disabled",
            "purchase_url": "https://devtools-licensing.fly.dev/catalog/"
        })),
    )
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
        .route("/api/billing/tiers", get(list_tiers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn list_tiers_returns_all_three_tiers_with_claims() {
        let tiers = list_tiers().await.0;
        let names: Vec<_> = tiers
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(names, vec!["community", "team", "enterprise"]);

        let enterprise = tiers.iter().find(|t| t["name"] == "enterprise").unwrap();
        assert_eq!(enterprise["price_month_usd"], 0);
        assert_eq!(enterprise["max_repos"], "unlimited");
        assert_eq!(enterprise["air_gapped"], true);
        let feats: Vec<_> = enterprise["features"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f.as_str().unwrap().to_string())
            .collect();
        assert!(feats.iter().any(|f| f.contains("Automated PR remediation")));
        assert!(feats.iter().any(|f| f.contains("Air-gapped deployment")));

        let community = tiers.iter().find(|t| t["name"] == "community").unwrap();
        assert_eq!(community["max_repos"], "1");
        assert_eq!(community["air_gapped"], false);
    }
}
