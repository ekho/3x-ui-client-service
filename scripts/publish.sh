#!/usr/bin/env bash
# Executed only by the protected main publication job, after both platform scans.
set -euo pipefail
source_image="oci-archive:$RUNNER_TEMP/image.tar"
skopeo inspect --raw "$source_image" > "$RUNNER_TEMP/manifest"
jq -e '[.manifests[].platform | select(.os=="linux") | .architecture] | sort == ["amd64","arm64"]' "$RUNNER_TEMP/manifest"
digest="$(skopeo manifest-digest "$RUNNER_TEMP/manifest")"
[[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
for tag in "$VERSION" "sha-${GITHUB_SHA:0:12}"; do
  target="docker://$IMAGE:$tag"
  if skopeo inspect --raw "$target" > "$RUNNER_TEMP/existing" 2> "$RUNNER_TEMP/error"; then
    [[ "$(skopeo manifest-digest "$RUNNER_TEMP/existing")" == "$digest" ]] || {
      echo "Refusing to overwrite an immutable release tag ($tag)" >&2
      exit 1
    }
  else
    grep -Eqi 'manifest unknown|name unknown|manifest_unknown|name_unknown' "$RUNNER_TEMP/error" || {
      cat "$RUNNER_TEMP/error" >&2
      exit 1
    }
    skopeo copy --all --preserve-digests "$source_image" "$target"
  fi
  skopeo inspect --raw "$target" > "$RUNNER_TEMP/published"
  [[ "$(skopeo manifest-digest "$RUNNER_TEMP/published")" == "$digest" ]]
done
echo "digest=$digest" >> "$GITHUB_OUTPUT"
