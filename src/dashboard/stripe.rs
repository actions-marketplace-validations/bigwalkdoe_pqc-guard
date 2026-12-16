use crate::dashboard::api::AppState;
use axum::{
    Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
};
use ring::hmac;
use serde::Deserialize;

/// Stripe webhook event payload (minimal).
#[derive(Debug, Deserialize)]
pub struct StripeEvent {
    #[serde(rename = "type")]
    pub event_type: String,
    pub data: StripeEventData,
}

#[derive(Debug, Deserialize)]
pub struct StripeEventData {
    pub object: serde_json::Value,
}

/// Verify a Stripe webhook signature.
/// Stripe-Signature header format: `t=<timestamp>,v1=<hexsig>[,v1=...]`.
pub fn verify_stripe_signature(
    secret: &str,
    body: &[u8],
    signature_header: &str,
    tolerance_secs: i64,
) -> bool {
    let mut timestamp: Option<i64> = None;
    let mut signatures: Vec<String> = Vec::new();
    for part in signature_header.split(',') {
        let mut kv = part.splitn(2, '=');
        let key = kv.next().unwrap_or("").trim();
        let val = kv.next().unwrap_or("").trim();
        match key {
            "t" => timestamp = val.parse().ok(),
            "v1" => signatures.push(val.to_string()),
            _ => {}
        }
    }
    let Some(ts) = timestamp else {
        return false;
    };
    let now = chrono::Utc::now().timestamp();
    if (now - ts).abs() > tolerance_secs {
        return false;
    }
    let signed_payload = format!("{}.{}", ts, String::from_utf8_lossy(body));
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    for sig in &signatures {
        if let Some(expected) = hex_decode(sig) {
            if hmac::verify(&key, signed_payload.as_bytes(), &expected).is_ok() {
                return true;
            }
        }
    }
    false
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

/// Maximum accepted webhook body size. Bounding the payload prevents unbounded allocation
/// during JSON parsing of an attacker-controlled request.
const MAX_WEBHOOK_BYTES: usize = 64 * 1024;

/// Stripe webhook handler.
pub async fn handle_webhook(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> StatusCode {
    if body.len() > MAX_WEBHOOK_BYTES {
        return StatusCode::PAYLOAD_TOO_LARGE;
    }
    let Ok(secret) = std::env::var("STRIPE_WEBHOOK_SECRET") else {
        return StatusCode::SERVICE_UNAVAILABLE;
    };
    let Some(signature) = headers
        .get("stripe-signature")
        .and_then(|v| v.to_str().ok())
    else {
        return StatusCode::UNAUTHORIZED;
    };
    if !verify_stripe_signature(&secret, body.as_bytes(), signature, 300) {
        return StatusCode::UNAUTHORIZED;
    }

    let event: StripeEvent = match serde_json::from_str(&body) {
        Ok(e) => e,
        Err(_) => return StatusCode::BAD_REQUEST,
    };

    if event.event_type == "checkout.session.completed" {
        let obj = &event.data.object;
        let org = obj["metadata"]["org"].as_str().unwrap_or("").trim();
        let tier = obj["metadata"]["tier"].as_str().unwrap_or("").trim();
        if org.is_empty() || tier.is_empty() {
            return StatusCode::BAD_REQUEST;
        }
        if state.storage.set_org_tier(org, tier).is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR;
        }
    }
    StatusCode::OK
}

pub fn router() -> Router<AppState> {
    Router::new().route("/api/stripe/webhook", post(handle_webhook))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "whsec_canary";

    fn sign(body: &[u8], ts: i64) -> String {
        let signed = format!("{}.{}", ts, String::from_utf8_lossy(body));
        let key = hmac::Key::new(hmac::HMAC_SHA256, SECRET.as_bytes());
        let sig = hmac::sign(&key, signed.as_bytes());
        format!(
            "t={},v1={}",
            ts,
            sig.as_ref()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        )
    }

    #[test]
    fn accepts_valid_signature() {
        let body = br#"{"type":"checkout.session.completed"}"#;
        let ts = chrono::Utc::now().timestamp();
        let sig = sign(body, ts);
        assert!(verify_stripe_signature(SECRET, body, &sig, 300));
    }

    #[test]
    fn rejects_tampered_body_and_wrong_secret() {
        let body = br#"{"type":"checkout.session.completed"}"#;
        let ts = chrono::Utc::now().timestamp();
        let sig = sign(body, ts);
        assert!(!verify_stripe_signature(
            SECRET,
            br#"{"type":"checkout.session.completed","x":1}"#,
            &sig,
            300
        ));
        assert!(!verify_stripe_signature("other", body, &sig, 300));
    }

    #[test]
    fn rejects_expired_timestamp() {
        let body = br#"{"type":"checkout.session.completed"}"#;
        let ts = chrono::Utc::now().timestamp() - 1000;
        let sig = sign(body, ts);
        assert!(!verify_stripe_signature(SECRET, body, &sig, 300));
    }
}
