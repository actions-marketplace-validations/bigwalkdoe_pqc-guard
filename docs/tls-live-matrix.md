# Live TLS probe matrix (observed)

**Date:** 2026-12-16  
**Host:** local Linux environment with OpenSSL 4.0.4 (`openssl version`)  
**Tool:** `pqc-guard scan-tls <host:port> --format json` (source: `src/scanner/tls_endpoint.rs`)  
**Scope note:** results describe one negotiated `openssl s_client` session per endpoint, not full endpoint capability. Indeterminate key exchange is not proof of post-quantum readiness.

## Reproduce

```bash
for ep in google.com:443 cloudflare.com:443 github.com:443 tls-v1-2.badssl.com:1012 tls13.badssl.com:443; do
  echo "=== $ep ==="
  cargo run --quiet --bin pqc-guard -- scan-tls "$ep" --format json
done
```

## Observed matrix

| Endpoint | Protocol (negotiated) | Cipher | Key exchange group | Probe state | Cert findings (classical) |
|---|---|---|---|---|---|
| google.com:443 | TLSv1.3 | TLS_AES_256_GCM_SHA384 | X25519MLKEM768 | negotiated | ECDSA cert key, RSA cert signature, RSA cert key |
| cloudflare.com:443 | TLSv1.3 | TLS_AES_256_GCM_SHA384 | X25519MLKEM768 | negotiated | (classical cert findings reported) + RSA cert signature observed |
| github.com:443 | TLSv1.3 | TLS_AES_128_GCM_SHA256 | X25519, 253 bits | negotiated | classical cert findings reported (incl. ECDSA cert signature) |
| tls-v1-2.badssl.com:1012 | TLSv1.2 | ECDHE-RSA-AES256-GCM-SHA384 | (null) | indeterminate | RSA cert key/signature findings reported |
| tls13.badssl.com:443 | TLSv1.2* | ECDHE-RSA-AES128-GCM-SHA256 | (null) | indeterminate | RSA cert key/signature findings reported |

\* As negotiated by this OpenSSL/client invocation; indicates probe captures the negotiated session only.

## Evidence (raw JSON captured 2026-12-16)

### google.com:443
- probe: `{"cipher":"TLS_AES_256_GCM_SHA384","key_exchange_group":"X25519MLKEM768","method":"openssl s_client","protocol":"TLSv1.3","scope":"single_negotiated_session","state":"negotiated"}`
- cert findings include: `ECDSA (certificate key)`, `RSA (certificate signature)`, `RSA (certificate key)`

### cloudflare.com:443
- probe: `{"cipher":"TLS_AES_256_GCM_SHA384","key_exchange_group":"X25519MLKEM768","method":"openssl s_client","protocol":"TLSv1.3","scope":"single_negotiated_session","state":"negotiated"}`

### github.com:443
- probe (after Peer Temp Key parser fix): `{"cipher":"TLS_AES_128_GCM_SHA256","key_exchange_group":"X25519, 253 bits","method":"openssl s_client","protocol":"TLSv1.3","scope":"single_negotiated_session","state":"negotiated"}`

### tls-v1-2.badssl.com:1012
- probe: `{"cipher":"ECDHE-RSA-AES256-GCM-SHA384","key_exchange_group":null,"method":"openssl s_client","protocol":"TLSv1.2","scope":"single_negotiated_session","state":"indeterminate"}`

### tls13.badssl.com:443
- probe: `{"cipher":"ECDHE-RSA-AES128-GCM-SHA256","key_exchange_group":null,"method":"openssl s_client","protocol":"TLSv1.2","scope":"single_negotiated_session","state":"indeterminate"}`

## Gaps / follow-ups

- No forced-protocol matrix (TLS 1.2 vs 1.3 vs hybrid offer) yet; tool uses default `openssl s_client` negotiation.
- No PQ-only endpoint tested (none configured). Hybrid PQ observed (X25519MLKEM768) on Google/Cloudflare.
- Key-exchange group parsing was hardened to recognize `Peer Temp Key` / `Negotiated TLS1.3 group` formats (github.com case fixed; now reports X25519 negotiated, not indeterminate).
- This does not prove endpoint PQ capability or policy, only the observed negotiated session.

## Forced protocol matrix (2026-12-16, same host)

Using `--tls-version` (new CLI option) to force negotiation:

| Endpoint | Forced | Protocol | Cipher | Key exchange group | State |
|---|---|---|---|---|---|
| google.com:443 | 1.2 | TLSv1.2 | ECDHE-ECDSA-CHACHA20-POLY1305 | (null) | indeterminate |
| google.com:443 | 1.3 | TLSv1.3 | TLS_AES_256_GCM_SHA384 | X25519MLKEM768 | negotiated |
| cloudflare.com:443 | 1.2 | TLSv1.2 | ECDHE-ECDSA-CHACHA20-POLY1305 | (null) | indeterminate |
| cloudflare.com:443 | 1.3 | TLSv1.3 | TLS_AES_256_GCM_SHA384 | X25519MLKEM768 | negotiated |

This confirms the tool distinguishes negotiated protocol/cipher and reports hybrid PQ group when exposed by OpenSSL output (X25519MLKEM768) vs indeterminate when not exposed.
