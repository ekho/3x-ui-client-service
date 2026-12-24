#!/usr/bin/env bash
set -euo pipefail
install_release() {
  local asset="$RUNNER_TEMP/$1.tar.gz"
  curl -fsSL --retry 4 -o "$asset" "https://github.com/$2/releases/download/$3/$4.tar.gz"
  echo "$5  $asset" | sha256sum --check
  tar xzf "$asset" -C "$RUNNER_TEMP" "$1"
}
install_release trivy aquasecurity/trivy v0.77.0 trivy_0.77.0_Linux-64bit c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
install_release gitleaks gitleaks/gitleaks v8.30.1 gitleaks_8.30.1_linux_x64 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
echo "$RUNNER_TEMP" >> "$GITHUB_PATH"
curl -fsSL --retry 4 -o "$RUNNER_TEMP/kev.json" https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
