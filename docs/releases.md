# Release operations

GitHub-hosted CI has no production credentials. The public Docker image is
`ghcr.io/ekho/3x-ui-client-service`. The release job is the only publisher. Deployment
uses the version and recorded SHA-256 index digest in a separate infrastructure
repository. No release triggers a production deployment.

## Policy

Use Conventional Commits for all non-merge commits on main, including squash
merges. A first functional release starts at `v0.1.0`. After that, the most
significant commit since the last reachable release tag determines the bump.

| Change | Version |
| --- | --- |
| `!` or `BREAKING CHANGE:` | Major |
| `feat` | Minor |
| `fix`, `refactor`, `build`, `perf`, `revert` | Patch |
| Only `docs`, `test`, `style`, `ci`, `chore` | No publication |

Main runs the same checks as pull requests. A qualifying change builds one OCI
index containing linux/amd64, linux/arm64, SBOMs and provenance. Both platform
images are scanned. The amd64 image must respond to a local health check.
The write-enabled job receives the tested archive, checks the registry before
writing version and commit tags, verifies remote digests, attests the digest,
creates the GitHub release and promotes the digest to minor, major and latest.
There is no second Docker build. The release tag has a leading v and the image
tags do not. SHA tags use twelve hexadecimal characters.

After the first upload, verify an anonymous pull by digest. If necessary,
the owner must make the package public in GitHub Packages settings. Restrict
write access and changes to main, release tags, workflows, scripts and security
exceptions to trusted maintainers. CODEOWNERS alone does not enforce approval.

If main advances during checks, the newer run owns publication. If a race
occurs after the final check and GitHub rejects release creation for a prior
commit, verify the run SHA, image digest and attestation before tagging that
exact commit. Retry only the failed publication job with the original archive.
Never point a release tag at a different commit to bypass this check.

## Failures and security

A failed scanner, vulnerable call reported by govulncheck, detected secret,
high or critical CodeQL finding or Trivy high/critical finding blocks publishing.
Trivy findings in the CISA KEV feed always block, including lower severities.
Review all confirmed authentication bypass, credential exposure or privilege
escalation findings before merging, regardless of the automated severity.
In particular, unfixed HIGH findings need explicit review. For a justified
component-specific Trivy exception, add a record to
`.github/security-exceptions.json` through an owner-approved pull request.
Include `id`, `package`, exact `version`, `from` and `until` (UTC dates, exclusive
end, at most 30 days), `reason`, and the URL of the approval in
`owner_approval`. Do not include exploit details or credentials.

The daily Security workflow checks main, latest, the latest release and
optionally the deployed digest. Set repository variable `PRODUCTION_DIGEST`
to a public `sha256:…` index digest on every deployment. Subscribe to Actions
failure notifications. Failures do not remove published artifacts or restart
any production service.

On interrupted publication inspect existing version tags, commit tags, release
and attestations. Never overwrite an immutable tag. If an image was published
before a later step failed, resume the failed job with the original artifact
while it is retained (two days). If only aliases are missing, verify the release
digest and promote that exact digest with Docker Buildx. Do not rebuild it.

## Registry retention

Weekly inventory reports run under Actions. All stable releases, moving
aliases, unknown tags, referenced manifests and attestations are protected.
The newest ten prereleases and every prerelease younger than 90 days survive.
Standalone commit-only images are eligible after 30 days and untagged,
unreferenced images after 14 days.

1. Record the first successful report's UTC timestamp in
   `REGISTRY_OBSERVE_SINCE`, e.g. `2027-01-01T00:00:00Z`.
2. Keep `PRODUCTION_DIGEST` current and add all other active and rollback index
   digests to `PROTECTED_DIGESTS` separated by spaces. Retain prior deployment
   digests for at least 30 days.
3. Review the reports for at least 30 days. Only then enable
   `REGISTRY_ENABLE_PRUNE=true`. No deletion runs if the production digest or
   observation timestamp is unset. Unexpected registry changes abort pruning.

Deleting package versions requires package admin rights. Never broaden a
workflow token just to bypass a registry denial.
