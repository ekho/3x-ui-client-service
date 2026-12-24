"""Validate time-bounded security exceptions and adjudicate Trivy results."""
import datetime as dt
import json
import sys
from pathlib import Path


def exceptions(records, today):
    allowed = set()
    for entry in records:
        start, end = map(dt.date.fromisoformat, (entry["from"], entry["until"]))
        if not (0 < (end - start).days <= 30 and entry["reason"].strip()
                and entry["owner_approval"].strip()):
            raise ValueError("Invalid security exception")
        if start <= today < end:
            allowed.add((entry["id"], entry["package"], entry["version"]))
    return allowed


def blocked(reports, exploited, allowed):
    findings = set()
    if not reports:
        raise ValueError("missing scan results")
    for result in reports:
        for item in result.get("Vulnerabilities") or []:
            key = (item["VulnerabilityID"], item["PkgName"], item["InstalledVersion"])
            if key[0] in exploited or (item["Severity"] in {"CRITICAL", "HIGH"} and key not in allowed):
                findings.add(key)
    return findings


if __name__ == "__main__":
    active = exceptions(json.loads(Path(".github/security-exceptions.json").read_text()),
                        dt.datetime.now(dt.timezone.utc).date())
    known = {v["cveID"] for v in json.loads(Path(sys.argv[1]).read_text())["vulnerabilities"]}
    if not known:
        raise SystemExit("empty KEV feed")
    failures = blocked(json.loads(Path(sys.argv[2]).read_text())["Results"], known, active)
    for check in sorted(failures):
        print("Blocked:", *check)
    sys.exit(bool(failures))
