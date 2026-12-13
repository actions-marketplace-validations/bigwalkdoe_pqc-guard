# pqc-guard Capability Matrix

Status key: **Implemented** (code + tests), **Limited** (partial coverage),
**Experimental** (scaffolding), **Planned** (not yet), **Externally certified** (third-party).

| Claim | Status | Evidence |
|---|---|---|
| AST scanning (Go, Python, Rust, Java, C++) | Implemented | `src/scanner/engine.rs`, `tests/{go,python,rust,java,cpp}_rules.rs` |
| Detection precision/recall corpus | Implemented | `tests/corpus.rs` (labelled ground truth, TP/FP/TN/FN) |
| Secret scanning (9 rules, redacted) | Implemented | `src/scanner/secrets.rs`, `tests/` |
| CycloneDX 1.6 CBOM export | Implemented | `src/cbom/`, `tests/cbom.rs`, CI schema validation |
| SARIF 2.1.0 export | Implemented | `src/cbom/sarif.rs`, `tests/sarif.rs`, CI schema validation |
| Baseline diff / CI gate | Implemented | `src/baseline.rs`, `tests/baseline.rs` |
| MCP server (stdio) | Implemented | `src/mcp/` |
| TLS endpoint scan | Limited | `src/scanner/tls_endpoint.rs`, `docs/tls-coverage.md` |
| Dashboard (multi-tenant) | Implemented | `src/dashboard/`, `tests/dashboard.rs` |
| Dashboard auth (fail-closed) | Implemented | `src/dashboard/api.rs` auth tests |
| Per-tenant token identity | Implemented | `PQC_DASHBOARD_TENANTS`, `src/dashboard/api.rs` |
| SSO/SAML | Experimental | `src/dashboard/sso.rs` (OIDC exchange + SAML ACS) |
| Stripe billing | Implemented | `src/dashboard/billing.rs` |
| Paystack billing | Implemented | `src/dashboard/paystack.rs` |
| Air-gapped packaging | Implemented | `Dockerfile.airgap`, `vendor/`, `scripts/airgap-bundle.sh` |
| Release provenance verification | Limited | `docs/release-verification.md` (manual today) |
| Automated PR remediation bot | Planned | not implemented |
| Compliance export (NIST/FedRAMP/DORA/NIS2) | Planned | not implemented |
| SOC 2 / ISO 27001 certification | Externally certified | on request; not claimed as current |
| 4-hour critical SLA | Planned | not contractually offered |
| MSA / DPA | Planned | legal templates not shipped |

See also `docs/landing-page.md` and `docs/production-checklist.md`. Claims in the website,
README and this matrix must be reviewed together each release.
