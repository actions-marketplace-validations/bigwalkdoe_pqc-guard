# pqc-guard — Production Readiness Checklist & Go-To-Market

Evidence for every checked item is in CI (`.github/workflows/ci.yml`) or the named test.
Items without current evidence stay unchecked.

## 1. Technical Readiness

### Code & Tests
- [x] `cargo fmt --check` clean — CI `Format check`
- [x] `cargo clippy --all-targets --features dashboard -- -D warnings` — CI `Clippy`
- [x] `cargo test` green — CI `Tests`
- [x] `cargo test --features dashboard` green — CI `Tests (dashboard feature)`
- [x] Labelled corpus metrics with per-rule TP/FP/TN/FN — `tests/corpus.rs`, CI `Tests`
- [x] Schema validation against pinned CycloneDX 1.6 and SARIF 2.1.0 schemas — CI `Validate against pinned schemas`
- [x] Independent consumers parse exports — `scripts/independent_consumer.py`
- [x] Invalid export fixtures are rejected — CI `Prove schema validator rejects an invalid fixture`
- [x] Release binding and tamper tests — `scripts/test_release_verification.py`
- [x] Version metadata consistency — `scripts/check-version-consistency.sh`
- [x] Action SHA pinning — every third-party `uses:` has a full commit SHA
- [x] Baseline gate (`ci --baseline`) reports `New: 0` on own repo — `pqc-guard.yml`
- [ ] actionlint on all workflow files — not run in CI yet

### Security & Privacy
- [x] Source scanning is local and deterministic; no upload
- [x] No telemetry; dashboard is opt-in and self-hosted
- [x] Dashboard authentication required by default — route-by-route 401 tests
- [x] Non-loopback bind fails closed without a dashboard token
- [x] Per-tenant org isolation enforced in storage and routes
- [x] Append-only ingest audit log and optional drift webhook
- [x] Secret values redacted across JSON, SARIF and CBOM exports — canary tests
- [x] MCP scans restricted to explicit `PQC_GUARD_WORKSPACE_ROOTS`
- [x] Scan budgets for files, bytes, runtime and binary size — `tests/walker.rs`
- [x] Paystack webhook signature, amount, currency and tenant checks — `src/dashboard/paystack.rs`
- [x] Air-gapped vendor packaging — `Dockerfile.airgap`, `scripts/airgap-bundle.sh`
- [ ] Independent penetration test / external security audit — not performed
- [x] SAML ACS XML signature validation (XmlSec) — implemented; full SP signing/IdP conformance matrix still pending

### Packaging & Distribution
- [x] Tag-triggered release workflow (Linux x86_64 + aarch64)
- [x] Tarball + SHA256 per target
- [x] SPDX SBOM bound to the exact archive digest
- [x] Release manifest binding archive, SBOM and source identity
- [x] SLSA build provenance attestation for archive, SBOM and manifest
- [x] Provenance verified against repository, signer workflow, source commit and tag before publish
- [x] Immutable action pins and least-privilege release permissions
- [x] Homebrew formula template
- [ ] Crates.io publish (when ready)
- [ ] Container image (Docker) — deferred

### Compliance Artifacts
- [x] CycloneDX 1.6 CBOM export
- [x] SARIF 2.1.0 export
- [x] NIST FIPS 203/204 migration guidance per finding
- [ ] FIPS-validated cryptographic module — not claimed; pqc-guard is a scanner
- [ ] SOC 2 / ISO 27001 reports — not certified
- [ ] FedRAMP / DORA / NIS2 evidence packs — planned

## 2. Go-To-Market (Open-Core)

### Current vs planned packaging
- **Community (Free):** local CLI, single-repo MCP, CBOM/SARIF export, single-repo CI gate.
- **Team (planned):** CI PR gate and baseline diffing exist; the PR remediation bot, private
  rule registry and multi-repo dashboard tier are planned or experimental.
- **Enterprise (planned):** org-wide audit export, broader runtime/container scanning, and
  contract/SLA/DPA terms are planned. Limited OIDC/SAML SSO, per-tenant admin/viewer roles, and
  vendored air-gapped packaging exist; the rest is not contractually offered.

### Launch Channels
1. **GitHub** — README, topics, description; default branch `main`.
2. **Hacker News / Reddit** — "Show HN: pqc-guard" with a local scan demo.
3. **Dev communities** — Rust/Go/Python Discord, DevSecOps Slack groups.
4. **Security conferences** — RSA, Black Hat, DEF CON (post-quantum track).
5. **Content** — blog posts on "migrating to ML-KEM in Go/Python/Rust".

### First 10 Customers (outreach targets)
- FinTech with SOC 2 / PCI-DSS exposure
- HealthTech under HIPAA + emerging PQC mandates
- Defense contractors with CMMC requirements
- European enterprises under DORA/NIS2
- Crypto exchanges with HSM roadmaps

### Sales Motion
- **Bottom-up:** free CLI → developer adoption → internal security team notices.
- **Top-down:** CISO outreach anchored against Big Four audit costs.
- **Proof:** case study showing "X findings → 0 new findings in 90 days" (not yet available).

## 3. Pricing Rules
- Never charge per scan or per line of code.
- Keep MCP server free.
- Charge per contributing developer or repo tier.
- Anchor Enterprise against audit/consulting costs.
- Do not publish a price, trial or SLA until billing and contract terms are implemented.

## 4. Immediate Next Actions
1. Publish the next version tag to trigger the verified release pipeline.
2. Record a 2-minute demo video (scan → baseline → CI gate → CBOM).
3. Set up scheduling for a 20-minute architecture walkthrough.
4. Add the GitHub Action to the Marketplace (when ready).
5. Contact 5 target FinTech CISOs with the landing page and evidence register.

## 5. Metrics to Track
- GitHub stars / forks / clones
- `cargo install pqc-guard` downloads (crates.io)
- Action usage (GitHub Marketplace installs)
- Dashboard ingests per org
- Conversion: free → Team → Enterprise
- Time-to-first-scan (target: < 60 seconds, measured locally)
