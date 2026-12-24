#!/usr/bin/env bash
set -euo pipefail
report="$RUNNER_TEMP/trivy.json"
trivy image --timeout 12m --scanners vuln --format json --output "$report" "$@"
jq -r '.Results[]?.Vulnerabilities[]? | [.Severity,.VulnerabilityID,.PkgName,.InstalledVersion,.FixedVersion] | @tsv' "$report"
python3 scripts/gate.py "$RUNNER_TEMP/kev.json" "$report"
