use std::net::SocketAddr;

/// Validate the dashboard bind/auth combination before the server starts.
///
/// Loopback binds may run without authentication for local development. Any non-loopback bind
/// must have a token or at least one per-tenant token, otherwise startup must fail closed.
pub fn startup_bind(
    bind: &str,
    token: Option<&str>,
    tenant_count: usize,
) -> Result<SocketAddr, String> {
    let addr: SocketAddr = bind
        .parse()
        .map_err(|_| format!("invalid bind address: {bind}"))?;
    let has_auth = token.is_some_and(|t| !t.is_empty()) || tenant_count > 0;
    if !addr.ip().is_loopback() && !has_auth {
        return Err(format!(
            "refusing to bind {addr} without authentication; set PQC_DASHBOARD_TOKEN or PQC_DASHBOARD_TENANTS, or bind to loopback for local development"
        ));
    }
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_without_auth_is_allowed() {
        assert!(startup_bind("127.0.0.1:8080", None, 0).is_ok());
        assert!(startup_bind("[::1]:8080", None, 0).is_ok());
    }

    #[test]
    fn network_bind_without_auth_is_rejected() {
        for bind in ["0.0.0.0:8080", "[::]:8080", "10.0.0.5:8080"] {
            let err = startup_bind(bind, None, 0).unwrap_err();
            assert!(err.contains("without authentication"), "{err}");
        }
        assert!(startup_bind("0.0.0.0:8080", Some(""), 0).is_err());
    }

    #[test]
    fn network_bind_with_auth_is_allowed() {
        assert!(startup_bind("0.0.0.0:8080", Some("secret"), 0).is_ok());
        assert!(startup_bind("0.0.0.0:8080", None, 1).is_ok());
    }

    #[test]
    fn invalid_bind_is_rejected() {
        assert!(startup_bind("not-an-address", Some("secret"), 0).is_err());
    }
}
