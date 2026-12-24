"""Conservative cleanup of personal GHCR container versions."""
import datetime as dt
import json
import os
import re
import subprocess
from pathlib import Path

DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
RC = re.compile(r"\d+\.\d+\.\d+-(?:rc|beta|alpha)\.\d+")
SHA = re.compile(r"sha-[0-9a-f]{12,40}")


def date(value):
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))


def tags(row):
    return set(row["metadata"]["container"]["tags"])


def candidates(rows, protected, now):
    ordered = sorted(rows, key=lambda x: (date(x["created_at"]), x["id"]), reverse=True)
    most_recent = [r["name"] for r in ordered if any(RC.fullmatch(t) for t in tags(r))][:10]
    for row in ordered:
        if row["name"] in protected or row["name"] in most_recent:
            continue
        names = tags(row)
        age = (now - max(date(row["created_at"]), date(row["updated_at"]))).days
        # Unknown tags, stable releases and moving aliases always win over SHA tags.
        if not names:
            if age >= 14:
                yield row
        elif all(SHA.fullmatch(t) or RC.fullmatch(t) for t in names):
            days = 90 if any(RC.fullmatch(t) for t in names) else 30
            if age >= days:
                yield row


def inspect_refs(row, image):
    digest = row["name"]
    if not DIGEST.fullmatch(digest):
        raise ValueError("unexpected GHCR version")
    raw = subprocess.check_output(["docker", "buildx", "imagetools", "inspect",
                                   "--raw", f"{image}@{digest}"])
    manifest = json.loads(raw)
    if manifest.get("schemaVersion") != 2:
        raise ValueError("unknown manifest")
    refs = {item["digest"] for item in manifest.get("manifests", [])}
    if "subject" in manifest or "artifactType" in manifest:
        refs.add(digest)  # attestations may also be linked via referrers
    if "subject" in manifest:
        refs.add(manifest["subject"]["digest"])
    return refs


def inventory(endpoint):
    pages = json.loads(subprocess.check_output(
        ["gh", "api", "--paginate", "--slurp", endpoint + "?per_page=100"]))
    return [row for page in pages for row in page]


def main():
    namespace, package = os.environ["GITHUB_REPOSITORY"].split("/")
    endpoint = f"users/{namespace}/packages/container/{package}/versions"
    image = f"ghcr.io/{namespace}/{package}"
    now = dt.datetime.now(dt.timezone.utc)
    started = os.environ.get("OBSERVE_SINCE")
    production = os.environ.get("PRODUCTION_DIGEST")
    protected = set(os.environ.get("PROTECTED_DIGESTS", "").split())
    if production:
        protected.add(production)
    if not all(DIGEST.fullmatch(d) for d in protected):
        raise ValueError("invalid pinned digest")
    apply = bool(os.environ.get("ENABLE_PRUNE") == "true" and started and production
                 and (now - date(started)).days >= 30)
    rows = inventory(endpoint)
    if not protected.issubset({r["name"] for r in rows}):
        raise ValueError("pinned digest absent from registry inventory")
    for row in rows:
        protected.update(inspect_refs(row, image))
    planned = list(candidates(rows, protected, now))
    with Path(os.environ["GITHUB_STEP_SUMMARY"]).open("a") as out:
        print(f"## {'Prune' if apply else 'Report only'} ({len(planned)} candidates)", file=out)
        for row in planned:
            print("-", row["name"], row["created_at"], file=out)
    if apply:
        for row in planned:
            if inventory(endpoint) != rows:
                raise RuntimeError("Inventory changed during review, aborting cleanup")
            subprocess.run(["gh", "api", "--method", "DELETE", endpoint + "/" + str(int(row["id"]))], check=True)
            rows.remove(row)


if __name__ == "__main__":
    main()
