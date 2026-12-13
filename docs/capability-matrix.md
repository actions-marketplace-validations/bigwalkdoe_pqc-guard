# pqc-guard Capability Matrix

Status key: Implemented (in code + tests), Limited (partial), Experimental (scaffolding), Planned (not yet), Externally certified (third-party).

| Claim | Status | Evidence |
|---|---|---|
| AST scanning (Go, Python, Rust, Java, C++) | Implemented | src/scanner/*, tests/*_rules.rs |
| Secret scanning (9 rules) | Implemented | src/scanner/secrets.rs |
| CycloneDX 1.6 CBOM export | Implemented | src/cbom, tests/cbom.rs |
| SARIF 2.1.0 export | Implemented | src/cbom/sarif, tests/sarif.rs |
| Baseline diff / CI gate | Implemented | src/baseline, tests/baseline.rs |
| MCP server (stdio) | Implemented | src/mcp |
| TLS endpoint scan | Limited | src/scanner/tls_endpoint.rs (cert + negotiated kex where available) |
| Dashboard (multi-tenant) | Implemented (auth required for exposed) | src/dashboard |
| SSO/SAML | Experimental | src/dashboard/sso.rs (OIDC code exchange, SAML ACS scaffolding) |
| Stripe billing | Implemented | src/dashboard/billing.rs |
| Paystack billing | Implemented | src/dashboard/paystack.rs |
| Air-gapped packaging | Implemented | Dockerfile.airgap + vendor/ |
| Automated PR remediation bot | Planned | not implemented |
| Compliance export (NIST/FedRAMP/DORA/NIS2) | Planned | not implemented |
| SOC 2 / ISO 27001 certification | Externally certified | on request |
| SLA (4-hour critical) | Planned | not contractually binding yet |
| MSA / DPA | Planned | legal docs not shipped |