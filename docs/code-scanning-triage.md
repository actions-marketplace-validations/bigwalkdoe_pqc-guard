# Code scanning triage (2026-12-16)

At the start of this triage the repository had 259 open CodeQL alerts. All are now dismissed
with a recorded reason and comment; 18 previously fixed alerts remain `fixed`.

## Own-code alerts

| Alert(s) | Rule | Rationale |
| :--- | :--- | :--- |
| 2, 276 | `rust/unsafe-deserialization` | Webhook JSON is parsed only after HMAC verification (Paystack HMAC-SHA512, Stripe HMAC-SHA256 with a 300 s replay window). Bodies are now bounded to 64 KiB before parsing (`MAX_WEBHOOK_BYTES` in `src/dashboard/paystack.rs` and `src/dashboard/stripe.rs`), returning 413 for oversized payloads. Dismissed as `mitigated`. |
| 222 | `rust/hard-coded-cryptographic-value` | Flagged value is `uuid::Uuid::new_v4()` used to generate a one-time SAML/OIDC state nonce, not a hard-coded secret. Dismissed as `false positive`. |
| 275 | `actions/missing-workflow-permissions` | `.github/workflows/fly-deploy.yml` now declares `permissions: contents: read`. Dismissed as `mitigated`. |
| 277, 278-281 | `rust/cleartext-logging` | Test-only `eprintln!` of aggregate corpus metrics and construction of a synthetic canary in `tests/corpus.rs` / `tests/redaction_canary.rs`. No production logging path. Dismissed as `used in tests`. |

## Vendored-code alerts (254)

CodeQL default setup scans the entire repository, including `vendor/`, where third-party Rust
crate sources are vendored for air-gapped builds. Alert classes in that tree included
`rust/hard-coded-cryptographic-value`, `rust/cleartext-logging`, `rust/access-invalid-pointer`,
`rust/unsafe-deserialization`, `rust/request-forgery`, `rust/disabled-certificate-check` and
`rust/non-https-url`. These are upstream dependency issues, not maintained in this repository.
Each was dismissed as `won't fix` with the rationale that upstream should be engaged; the
vendored versions remain pinned in `Cargo.lock`.

## Re-checking

```bash
gh api repos/bigwalkdoe/pqc-guard/code-scanning/alerts --paginate \
  | python3 -c "import sys,json,collections; d=json.load(sys.stdin); print(collections.Counter(a['state'] for a in d))"
```

A future advanced CodeQL setup could add `paths-ignore: [vendor]` to avoid regenerating these
alerts; this triage intentionally kept the default setup unchanged.
