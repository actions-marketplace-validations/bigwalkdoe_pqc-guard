# Verifying pqc-guard release artifacts

## Trust model
Release binaries are built by the `release.yml` GitHub Actions workflow from a tagged
commit. Consumers should verify provenance against the **expected repository, workflow and
source commit**, not only an adjacent `.sha256` file (a checksum shipped next to an artifact
is not independent authenticity).

## Steps
1. Download the artifact and its provenance bundle from the GitHub release.
2. Verify the artifact digest with `sha256sum -c <artifact>.sha256`.
3. Verify the GitHub provenance attestation:
   ```bash
   gh attestation verify <artifact> \
     --repo bigwalkdoe/pqc-guard \
     --signer-workflow bigwalkdoe/pqc-guard/.github/workflows/release.yml
   ```
   Confirm the output names the expected source commit and tag.
4. Verify the SBOM corresponds to the artifact digest published in the release.

## CI expectations
- The release workflow uses least-privilege `permissions:`.
- Third-party actions are pinned to immutable commit SHAs.
- A modified artifact must fail step 3 even if its adjacent checksum is replaced.

## Known gaps
- Full third-party Action SHA pinning and automated provenance verification are tracked
  and not yet enforced in CI. Treat verification steps above as manual until automated.
