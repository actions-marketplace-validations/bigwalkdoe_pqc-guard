use crate::dashboard::api::{AppState, authenticated_org, authorize_org};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use ring::hmac;
use serde::{Deserialize, Serialize};

/// Paystack checkout request.
#[derive(Debug, Deserialize)]
pub struct PaystackCheckoutRequest {
    pub org: String,
    pub tier: String,
    pub email: String,
    pub callback_url: String,
}

/// Paystack checkout response.
#[derive(Debug, Serialize)]
pub struct PaystackCheckoutResponse {
    pub authorization_url: String,
    pub access_code: String,
    pub reference: String,
}

/// Monthly Team price in the smallest currency unit (49.00 USD by default).
fn team_amount() -> u64 {
    std::env::var("PAYSTACK_TEAM_AMOUNT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4900)
}

fn configured_currency() -> String {
    std::env::var("PAYSTACK_CURRENCY").unwrap_or_else(|_| "USD".to_string())
}

fn metadata_matches_payment_with(
    data: &serde_json::Value,
    expected_amount: u64,
    expected_currency: &str,
) -> Option<(String, String)> {
    let org = data["metadata"]["org"].as_str()?.trim();
    let tier = data["metadata"]["tier"].as_str()?.trim();
    if org.is_empty() || tier != "team" {
        return None;
    }
    if data["status"].as_str() != Some("success") {
        return None;
    }
    let amount = data["amount"].as_u64()?;
    if amount < expected_amount {
        return None;
    }
    let currency = data["currency"].as_str().unwrap_or_default();
    if !currency.eq_ignore_ascii_case(expected_currency) {
        return None;
    }
    Some((org.to_string(), tier.to_string()))
}

fn metadata_matches_payment(data: &serde_json::Value) -> Option<(String, String)> {
    metadata_matches_payment_with(data, team_amount(), &configured_currency())
}

/// Initialize a Paystack transaction.
pub async fn initialize_transaction(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PaystackCheckoutRequest>,
) -> Result<Json<PaystackCheckoutResponse>, StatusCode> {
    authorize_org(&state, &headers, &req.org)?;
    let paystack_key =
        std::env::var("PAYSTACK_SECRET_KEY").map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    if req.org.trim().is_empty() || req.email.trim().is_empty() || req.tier != "team" {
        return Err(StatusCode::BAD_REQUEST);
    }

    let client = reqwest::Client::new();
    let body = serde_json::json!({
        "email": req.email,
        "amount": team_amount(),
        "currency": configured_currency(),
        "callback_url": req.callback_url,
        "metadata": {
            "org": req.org,
            "tier": req.tier,
        }
    });

    let resp = client
        .post("https://api.paystack.co/transaction/initialize")
        .header("Authorization", format!("Bearer {}", paystack_key))
        .json(&body)
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    if !resp.status().is_success() {
        return Err(StatusCode::BAD_GATEWAY);
    }

    let data: serde_json::Value = resp.json().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    let auth_url = data["data"]["authorization_url"]
        .as_str()
        .ok_or(StatusCode::BAD_GATEWAY)?
        .to_string();
    let access_code = data["data"]["access_code"]
        .as_str()
        .ok_or(StatusCode::BAD_GATEWAY)?
        .to_string();
    let reference = data["data"]["reference"]
        .as_str()
        .ok_or(StatusCode::BAD_GATEWAY)?
        .to_string();

    Ok(Json(PaystackCheckoutResponse {
        authorization_url: auth_url,
        access_code,
        reference,
    }))
}

/// Verify a Paystack transaction.
pub async fn verify_transaction(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Path(reference): axum::extract::Path<String>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let paystack_key =
        std::env::var("PAYSTACK_SECRET_KEY").map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let client = reqwest::Client::new();
    let resp = client
        .get(format!(
            "https://api.paystack.co/transaction/verify/{}",
            reference
        ))
        .header("Authorization", format!("Bearer {}", paystack_key))
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    if !resp.status().is_success() {
        return Err(StatusCode::BAD_GATEWAY);
    }

    let data: serde_json::Value = resp.json().await.map_err(|_| StatusCode::BAD_GATEWAY)?;

    // Only a signed webhook may upgrade tiers. Verification is still available to authenticated
    // callers for status display, but it must not be able to grant a tier by itself.
    if let Some((org, _tier)) = metadata_matches_payment(&data["data"]) {
        match authenticated_org(&state, &headers)? {
            Some(auth_org) if auth_org != org => return Err(StatusCode::FORBIDDEN),
            _ => {}
        }
    }

    Ok(Json(data))
}

fn hex_decode(input: &str) -> Option<Vec<u8>> {
    if input.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(input.len() / 2);
    for pair in input.as_bytes().chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// Verify the `x-paystack-signature` HMAC-SHA512 header against the raw request body.
pub(crate) fn verify_paystack_signature(secret: &str, body: &[u8], signature: &str) -> bool {
    let Some(expected) = hex_decode(signature.trim()) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA512, secret.as_bytes());
    hmac::verify(&key, body, &expected).is_ok()
}

/// Paystack webhook handler.
pub async fn handle_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> StatusCode {
    let Ok(secret) = std::env::var("PAYSTACK_SECRET_KEY") else {
        // Fail closed: no signing secret configured, so no webhook can be trusted.
        return StatusCode::SERVICE_UNAVAILABLE;
    };
    let Some(signature) = headers
        .get("x-paystack-signature")
        .and_then(|v| v.to_str().ok())
    else {
        return StatusCode::UNAUTHORIZED;
    };
    if !verify_paystack_signature(&secret, body.as_bytes(), signature) {
        return StatusCode::UNAUTHORIZED;
    }

    let event: serde_json::Value = match serde_json::from_str(&body) {
        Ok(e) => e,
        Err(_) => return StatusCode::BAD_REQUEST,
    };

    if event["event"].as_str() == Some("charge.success") {
        let Some((org, tier)) = metadata_matches_payment(&event["data"]) else {
            return StatusCode::BAD_REQUEST;
        };
        if state.storage.set_org_tier(&org, &tier).is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR;
        }
    }
    StatusCode::OK
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/paystack/initialize", post(initialize_transaction))
        .route("/api/paystack/verify/:reference", get(verify_transaction))
        .route("/api/paystack/webhook", post(handle_webhook))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "sk_test_canary";

    fn sign(body: &[u8]) -> String {
        let key = hmac::Key::new(hmac::HMAC_SHA512, SECRET.as_bytes());
        hmac::sign(&key, body)
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn accepts_valid_signature() {
        let body = br#"{"event":"charge.success"}"#;
        assert!(verify_paystack_signature(SECRET, body, &sign(body)));
    }

    #[test]
    fn rejects_tampered_body_and_wrong_secret() {
        let body = br#"{"event":"charge.success"}"#;
        let sig = sign(body);
        assert!(!verify_paystack_signature(
            SECRET,
            br#"{"event":"charge.success","x":1}"#,
            &sig
        ));
        assert!(!verify_paystack_signature("other", body, &sig));
        assert!(!verify_paystack_signature(SECRET, body, "not-hex"));
    }

    #[test]
    fn payment_metadata_requires_amount_currency_and_success() {
        let mut data = serde_json::json!({
            "status": "success",
            "amount": 4900,
            "currency": "USD",
            "metadata": {"org": "acme", "tier": "team"}
        });
        assert_eq!(
            metadata_matches_payment_with(&data, 4900, "USD"),
            Some(("acme".to_string(), "team".to_string()))
        );
        data["amount"] = serde_json::json!(1);
        assert_eq!(metadata_matches_payment_with(&data, 4900, "USD"), None);
        data["amount"] = serde_json::json!(4900);
        data["status"] = serde_json::json!("failed");
        assert_eq!(metadata_matches_payment_with(&data, 4900, "USD"), None);
        data["status"] = serde_json::json!("success");
        data["currency"] = serde_json::json!("NGN");
        assert_eq!(metadata_matches_payment_with(&data, 4900, "USD"), None);
        data["currency"] = serde_json::json!("USD");
        data["metadata"]["tier"] = serde_json::json!("community");
        assert_eq!(metadata_matches_payment_with(&data, 4900, "USD"), None);
    }
}
