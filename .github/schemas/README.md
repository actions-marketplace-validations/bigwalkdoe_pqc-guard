# Pinned export schemas

These files are vendored so CI validates against immutable upstream revisions without a
network fetch at validation time.

| File | Upstream revision | SHA-256 |
| --- | --- | --- |
| `cyclonedx-1.6.schema.json` | `CycloneDX/specification` tag `1.6.2` (`e833d732337dd33aceb45ff1991f896796f1e5e7`) | `18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d` |
| `sarif-2.1.0.schema.json` | `oasis-tcs/sarif-spec` commit `1742a253eb654bf8a4ed7c60eaef7412b2c23553` | `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e` |

Sources:
- https://raw.githubusercontent.com/CycloneDX/specification/e833d732337dd33aceb45ff1991f896796f1e5e7/schema/bom-1.6.schema.json
- https://raw.githubusercontent.com/oasis-tcs/sarif-spec/1742a253eb654bf8a4ed7c60eaef7412b2c23553/sarif-2.1/schema/sarif-schema-2.1.0.json

`scripts/verify-schema-hashes.sh` checks these digests in CI.
