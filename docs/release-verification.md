# Verifying pqc-guard release artifacts

## Trust model

Release binaries are built by the `release.yml` GitHub Actions workflow from a tagged
commit. Each release publishes three files per target:

- `pqc-guard-<target>.tar.gz` — the binary archive;
- `pqc-guard-<target>.spdx.json` — an SPDX SBOM whose archive package checksum and
  `Tool: pqc-guard-release` annotation record the exact archive SHA-256, source commit and
  signer workflow;
- `pqc-guard-<target>.release.json` — a manifest binding the archive digest, the SBOM digest
  and the expected source repository, commit, tag and workflow.

An adjacent `.sha256` file is only a checksum. Authenticity comes from the GitHub artifact
attestation, and the SBOM/manifest binding proves those bytes and that source revision belong
together. `scripts/test_release_verification.py` exercises the tamper and wrong-identity cases
in CI.

## Steps

Set the release you are verifying. Use the tag and commit you independently expect, not
values copied from the download page.

```bash
VERSION=v0.6.1
TARGET=x86_64-unknown-linux-gnu
COMMIT="$(git ls-remote https://github.com/bigwalkdoe/pqc-guard refs/tags/$VERSION | cut -f1)"
REPO=bigwalkdoe/pqc-guard
WORKFLOW="$REPO/.github/workflows/release.yml"
```

1. Download the archive, SBOM and manifest from the GitHub release and export the archive:

   ```bash
   curl -LO "https://github.com/$REPO/releases/download/$VERSION/pqc-guard-$TARGET.tar.gz"
   curl -LO "https://github.com/$REPO/releases/download/$VERSION/pqc-guard-$TARGET.spdx.json"
   curl -LO "https://github.com/$REPO/releases/download/$VERSION/pqc-guard-$TARGET.release.json"
   ```

2. Verify the provenance of **every** file. This checks the signer workflow, repository,
   source commit and tag ref:

   ```bash
   for artifact in pqc-guard-$TARGET.tar.gz pqc-guard-$TARGET.spdx.json pqc-guard-$TARGET.release.json; do
     gh attestation verify "$artifact" \
       --repo "$REPO" \
       --signer-workflow "$WORKFLOW" \
       --source-digest "$COMMIT" \
       --source-ref "refs/tags/$VERSION"
   done
   ```

3. Verify that the archive, SBOM and manifest agree, including the SBOM's archive checksum:

   ```bash
   python3 scripts/verify-release.py \
     --manifest "pqc-guard-$TARGET.release.json" \
     --artifacts-dir . \
     --expect-repository "$REPO" \
     --expect-commit "$COMMIT" \
     --expect-ref "refs/tags/$VERSION" \
     --expect-workflow "$WORKFLOW" \
     --expect-version "${VERSION#v}"
   ```

4. Install only after both commands succeed:

   ```bash
   sha256sum -c pqc-guard-$TARGET.tar.gz.sha256
   tar -xzf pqc-guard-$TARGET.tar.gz
   install pqc-guard /usr/local/bin/
   ```

## CI enforcement

- Every third-party action in `.github/workflows/*.yml` and `action.yml` is pinned to an
  immutable commit SHA (the local `uses: ./` action is the only exception).
- `release.yml` requests least-privilege `permissions:` (`contents`, `id-token`,
  `attestations`) and attests the archive, SBOM and manifest together.
- The build job binds the SBOM to the archive digest and runs `scripts/verify-release.py`
  before uploading anything.
- Before publishing, the release job runs `gh attestation verify` on every archive, SBOM and
  manifest with the expected signer workflow, source commit and tag ref, then re-runs the
  digest-binding verification. The job fails if any file is missing a valid attestation or if
  the SBOM no longer matches the archive, so modifying an artifact and replacing its adjacent
  checksum does not pass.
- `tests` in CI runs `scripts/check-version-consistency.sh` and the release-verification
  negative tests.

A recorded run of these steps for `v0.6.1`, including artifact digests and the exact commands,
is in [`docs/release-evidence-v0.6.1.md`](release-evidence-v0.6.1.md).

## Known gaps

- Attestation steps are conditional on a public repository
  (`github.event.repository.visibility`). Private releases require GitHub Enterprise Cloud
  attestations and are not covered.
- `gh attestation verify` proves which workflow produced the bytes. Consumers must still
  supply the tag and commit they expect; the release cannot assert that choice for them.
- GitHub CLI authentication is required to fetch attestations from the API.
