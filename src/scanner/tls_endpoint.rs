use crate::scanner::{CryptoFinding, QuantumRisk};
use serde::Serialize;
use std::process::Command;
use std::time::Duration;

/// State of a single TLS probe. An `Indeterminate` result means the transcript did not expose
/// the negotiated group; it must never be interpreted as PQC readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeState {
    Negotiated,
    Indeterminate,
}

/// Facts observed from one `openssl s_client` invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsProbe {
    pub endpoint: String,
    pub method: String,
    pub protocol: Option<String>,
    pub cipher: Option<String>,
    pub key_exchange_group: Option<String>,
    pub state: ProbeState,
}

pub struct TlsScan {
    pub findings: Vec<CryptoFinding>,
    pub probe: TlsProbe,
}

pub fn scan_endpoint(endpoint: &str) -> Result<TlsScan, String> {
    scan_endpoint_with_options(endpoint, None)
}

pub fn scan_endpoint_with_options(
    endpoint: &str,
    tls_version: Option<&str>,
) -> Result<TlsScan, String> {
    let mut args: Vec<String> = vec![
        "s_client".into(),
        "-connect".into(),
        endpoint.into(),
        "-showcerts".into(),
        "-servername".into(),
        endpoint.split(':').next().unwrap_or(endpoint).into(),
    ];
    match tls_version {
        Some("1.2") => args.push("-tls1_2".into()),
        Some("1.3") => args.push("-tls1_3".into()),
        Some(other) => {
            return Err(format!(
                "unsupported --tls-version {other} (supported: 1.2, 1.3)"
            ));
        }
        None => {}
    }
    let child = Command::new("openssl")
        .args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| format!("openssl not available: {e}"))?;

    // Wait with timeout
    let output = wait_with_timeout(child, Duration::from_secs(15))?;

    let text = String::from_utf8_lossy(&output.stdout).to_string();
    if text.is_empty() {
        return Err(format!(
            "no output from openssl: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }

    // Extract all PEM certs
    let mut findings = Vec::new();
    let mut idx = 0;
    while let Some(s) = text[idx..].find("-----BEGIN CERTIFICATE-----") {
        let abs = idx + s;
        let rest = &text[abs..];
        let e = match rest.find("-----END CERTIFICATE-----") {
            Some(x) => x + "-----END CERTIFICATE-----".len(),
            None => break,
        };
        let pem = &text[abs..abs + e];
        idx = abs + e;

        use x509_parser::pem::parse_x509_pem;
        let Ok((_, pem_obj)) = parse_x509_pem(pem.as_bytes()) else {
            continue;
        };
        let Ok(cert) = pem_obj.parse_x509() else {
            continue;
        };

        let spki = cert.public_key();
        let key_oid = spki.algorithm.algorithm.to_string();
        let sig_oid = cert.signature_algorithm.algorithm.to_string();

        let mut primitives = Vec::new();
        if let Some(p) = oid_to_primitive(&key_oid) {
            primitives.push(("key", p));
        }
        if let Some(p) = sig_oid_to_primitive(&sig_oid) {
            primitives.push(("sig", p));
        }

        for (kind, prim) in primitives {
            let fingerprint = uuid5(&format!("{endpoint}\x1ftls:{prim}:{kind}"));
            let id = uuid5(&format!("{fingerprint}\x1f1"));
            findings.push(CryptoFinding {
                id,
                fingerprint,
                rule_id: "pqc-tls-endpoint".to_string(),
                file_path: endpoint.to_string(),
                line_start: 1,
                line_end: 1,
                language: "tls".to_string(),
                primitive: match kind {
                    "key" => format!("{} (certificate key)", prim),
                    "sig" => format!("{} (certificate signature)", prim),
                    _ => prim.clone(),
                },
                bits: None,
                curve: None,
                risk: QuantumRisk::Critical,
                code_snippet: String::new(),
                nist_replacement: "Migrate to ML-KEM (FIPS 203) / ML-DSA (FIPS 204)".to_string(),
                recommended_crate_or_pkg: "rustls + aws-lc-rs".to_string(),
            });
        }
    }

    // Capture the negotiated session (distinct from certificate properties).
    let probe = parse_probe(endpoint, &text);
    if let Some(group) = &probe.key_exchange_group {
        if !group_is_post_quantum(group) {
            let prim = format!("TLS key exchange: {}", group);
            let fingerprint = uuid5(&format!("{endpoint}\x1ftls:{prim}"));
            let id = uuid5(&format!("{fingerprint}\x1f1"));
            findings.push(CryptoFinding {
                id,
                fingerprint,
                rule_id: "pqc-tls-endpoint".to_string(),
                file_path: endpoint.to_string(),
                line_start: 1,
                line_end: 1,
                language: "tls".to_string(),
                primitive: prim,
                bits: None,
                curve: None,
                risk: QuantumRisk::Critical,
                code_snippet: format!(
                    "probe: {}; protocol={}; cipher={}; group={}",
                    probe.method,
                    probe.protocol.as_deref().unwrap_or("indeterminate"),
                    probe.cipher.as_deref().unwrap_or("indeterminate"),
                    group
                ),
                nist_replacement: "Migrate to ML-KEM (FIPS 203) hybrid key exchange".to_string(),
                recommended_crate_or_pkg: "rustls + aws-lc-rs".to_string(),
            });
        }
    }

    // dedup by primitive
    let mut seen = std::collections::HashSet::new();
    findings.retain(|f| seen.insert(f.primitive.clone()));

    Ok(TlsScan { findings, probe })
}

/// Parse TLS version, cipher suite and negotiated group from an `openssl s_client` transcript.
fn parse_probe(endpoint: &str, text: &str) -> TlsProbe {
    let mut protocol = None;
    let mut cipher = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(value) = line.strip_prefix("Protocol") {
            if let Some(value) = value.trim().strip_prefix(':') {
                protocol = non_empty(value);
            }
        } else if let Some(value) = line.strip_prefix("New, ") {
            // e.g. "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384"
            let mut parts = value.split(',');
            protocol = parts.next().and_then(non_empty).or(protocol);
            if let Some(rest) = value.split("Cipher is ").nth(1) {
                cipher = non_empty(rest.split_whitespace().next().unwrap_or(rest));
            }
        } else if let Some(value) = line.strip_prefix("Cipher") {
            if let Some(value) = value.trim().strip_prefix(':') {
                cipher = non_empty(value).or(cipher);
            }
        }
    }
    let group = parse_server_temp_key(text)
        .or_else(|| parse_prefixed_value(text, "Negotiated TLS1.3 group:"))
        .or_else(|| parse_prefixed_value(text, "Negotiated group:"));
    let state = if group.is_some() {
        ProbeState::Negotiated
    } else {
        ProbeState::Indeterminate
    };
    TlsProbe {
        endpoint: endpoint.to_string(),
        method: "openssl s_client".to_string(),
        protocol,
        cipher,
        key_exchange_group: group,
        state,
    }
}

fn non_empty(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_string())
}

fn parse_prefixed_value(text: &str, prefix: &str) -> Option<String> {
    text.lines()
        .find_map(|line| line.trim().strip_prefix(prefix).and_then(non_empty))
}

/// Groups that include a post-quantum KEM component. Matched conservatively by name.
fn group_is_post_quantum(group: &str) -> bool {
    let upper = group.to_ascii_uppercase();
    upper.contains("MLKEM")
        || upper.contains("ML-KEM")
        || upper.contains("KYBER")
        || upper.contains("X25519MLKEM")
}

/// Extract the negotiated group from an `openssl s_client` transcript, if present.
/// OpenSSL output varies by version/protocol ("Server Temp Key", "Peer Temp Key",
/// "Negotiated TLS1.3 group", "Negotiated Groups" etc.).
fn parse_server_temp_key(text: &str) -> Option<String> {
    let prefixes = [
        "Server Temp Key:",
        "Peer Temp Key:",
        "Negotiated TLS1.3 group:",
        "Negotiated group:",
        "Negotiated Groups:",
        "Shared groups:",
    ];
    text.lines().find_map(|line| {
        let line = line.trim();
        prefixes.iter().find_map(|prefix| {
            line.strip_prefix(prefix)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
    })
}

fn oid_to_primitive(oid: &str) -> Option<String> {
    match oid {
        "1.2.840.113549.1.1.1" => Some("RSA".to_string()),
        "1.2.840.10045.2.1" => Some("ECDSA".to_string()),
        "1.3.101.112" => Some("EdDSA".to_string()),
        "1.2.840.10040.4.1" => Some("DSA".to_string()),
        _ => None,
    }
}

fn sig_oid_to_primitive(oid: &str) -> Option<String> {
    // signature algorithm OIDs
    if oid.starts_with("1.2.840.113549.1.1.") {
        // rsa pkcs1 / pss
        return Some("RSA".to_string());
    }
    if oid == "1.2.840.10045.4.3.2" || oid == "1.2.840.10045.4.3.3" || oid == "1.2.840.10045.4.3.4"
    {
        return Some("ECDSA".to_string());
    }
    if oid == "1.3.101.112" {
        return Some("EdDSA".to_string());
    }
    None
}

fn wait_with_timeout(
    mut child: std::process::Child,
    timeout: Duration,
) -> Result<std::process::Output, String> {
    use std::time::Instant;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                return child.wait_with_output().map_err(|e| e.to_string());
            }
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    return Err("openssl timed out".to_string());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn uuid5(name: &str) -> String {
    use uuid::Uuid;
    Uuid::new_v5(&Uuid::NAMESPACE_URL, name.as_bytes()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_negotiated_group_when_reported() {
        let text = "Server Temp Key: X25519, 253 bits\n";
        assert_eq!(
            parse_server_temp_key(text),
            Some("X25519, 253 bits".to_string())
        );
    }

    #[test]
    fn detects_peer_temp_key_format() {
        let text = "Peer Temp Key: X25519, 253 bits\n";
        assert_eq!(
            parse_server_temp_key(text),
            Some("X25519, 253 bits".to_string())
        );
    }

    #[test]
    fn absent_group_is_indeterminate_not_secure() {
        let text = "Protocol  : TLSv1.3\nCipher    : TLS_AES_256_GCM_SHA384\n";
        let probe = parse_probe("example:443", text);
        assert_eq!(probe.protocol.as_deref(), Some("TLSv1.3"));
        assert_eq!(probe.cipher.as_deref(), Some("TLS_AES_256_GCM_SHA384"));
        assert_eq!(probe.key_exchange_group, None);
        assert_eq!(probe.state, ProbeState::Indeterminate);
    }

    #[test]
    fn tls12_transcript_reports_version_cipher_and_group() {
        let text = "New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384\n\
                    Protocol  : TLSv1.2\n\
                    Cipher    : ECDHE-RSA-AES256-GCM-SHA384\n\
                    Server Temp Key: X25519, 253 bits\n";
        let probe = parse_probe("example:443", text);
        assert_eq!(probe.protocol.as_deref(), Some("TLSv1.2"));
        assert_eq!(probe.cipher.as_deref(), Some("ECDHE-RSA-AES256-GCM-SHA384"));
        assert_eq!(
            probe.key_exchange_group.as_deref(),
            Some("X25519, 253 bits")
        );
        assert_eq!(probe.state, ProbeState::Negotiated);
        assert!(!group_is_post_quantum("X25519, 253 bits"));
    }

    #[test]
    fn tls13_hybrid_group_is_recognized_as_post_quantum() {
        let text = "Protocol  : TLSv1.3\n\
                    Cipher    : TLS_AES_256_GCM_SHA384\n\
                    Server Temp Key: X25519MLKEM768, 1216 bits\n";
        let probe = parse_probe("example:443", text);
        assert_eq!(
            probe.key_exchange_group.as_deref(),
            Some("X25519MLKEM768, 1216 bits")
        );
        assert!(group_is_post_quantum(
            probe.key_exchange_group.as_deref().unwrap()
        ));
    }

    #[test]
    fn cert_and_kex_are_independent_fields() {
        // Certificate primitives are labelled separately from the negotiated group.
        assert_eq!(oid_to_primitive("1.2.840.113549.1.1.1"), Some("RSA".into()));
        assert_eq!(
            sig_oid_to_primitive("1.2.840.10045.4.3.2"),
            Some("ECDSA".into())
        );
        assert_eq!(
            parse_server_temp_key("Server Temp Key: X25519"),
            Some("X25519".into())
        );
        let probe = parse_probe(
            "example:443",
            "Protocol  : TLSv1.3\nCipher    : TLS_AES_256_GCM_SHA384\nServer Temp Key: X25519\n",
        );
        assert_ne!(
            probe.key_exchange_group.as_deref(),
            Some("RSA"),
            "the negotiated group must not be derived from the certificate"
        );
    }
}
