# TLS endpoint probing coverage

`pqc-guard scan-tls` uses the system `openssl s_client` binary. Results depend on the
installed OpenSSL version and provider.

## What is reported
- **Certificate public key algorithm** (RSA, ECDSA, EdDSA, DSA) — independent fact.
- **Certificate signature algorithm** — independent fact.
- **Negotiated key exchange group** (`Server Temp Key:` line) when the provider emits it.

## Limitations
- TLS 1.3 negotiated groups may not be printed by older OpenSSL builds; in that case the
  negotiated group is **indeterminate**, not assumed secure.
- Hybrid PQC groups (e.g. X25519MLKEM768) are only detected when the local OpenSSL
  supports and reports them.
- No PQC-readiness conclusion is inferred from certificate properties alone.

## Statuses
- `failed` — handshake failed or `openssl` unavailable.
- `indeterminate` — probe succeeded but negotiated group not exposed.
- reported findings — only concrete classical algorithms observed.

Coverage is documented and tested at the unit level; live-provider matrix testing is
tracked as future work.
