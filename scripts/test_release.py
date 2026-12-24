import datetime as dt
import json
import unittest
from unittest.mock import patch

from gate import blocked, exceptions
from retention import candidates, inspect_refs, inventory
from version import plan, validate_publish


class Release(unittest.TestCase):
    def test_change_classes(self):
        for kind in ("docs", "test", "style", "ci", "chore"):
            self.assertEqual("", plan("v0.1.0", [kind + ": clean"])[0])
        for kind in ("fix", "perf", "refactor", "build", "revert"):
            self.assertEqual("1.2.4", plan("v1.2.3", [kind + ": patch"])[0])
        self.assertEqual("0.1.0", plan(None, ["feat: initial"])[0])
        self.assertEqual("1.3.0", plan("v1.2.3", ["feat(gateway): support", "fix: patch"])[0])
        for message in ["docs!: break", "ci: change\n\nBREAKING CHANGE: reason"]:
            self.assertEqual("2.0.0", plan("v1.2.3", ["feat: test", message])[0])
        with self.assertRaises(ValueError):
            plan("v1.2.3", ["typo"])

    def test_recover_only_same_release_and_revision(self):
        tag = "v0.1.0"
        validate_publish(None, None, "0.1.0", "0.1.0", [])
        validate_publish(tag, tag, "", "0.1.0", [tag])
        for newest, planned, tags in [("v0.2.0", "", [tag]), (tag, "", []),
                                      (tag, "0.1.1", [tag])]:
            with self.assertRaises(ValueError):
                validate_publish(tag, newest, planned, "0.1.0", tags)

    def test_security_gate(self):
        today = dt.date(2026, 1, 1)
        data = dict(id="CVE-test", package="z", version="1", until="2026-01-31",
                    owner_approval="approved", reason="not affected")
        data["from"] = "2026-01-01"
        active = exceptions([data], today)
        reports = [{"Vulnerabilities": [dict(VulnerabilityID="CVE-test", PkgName="z",
                                             InstalledVersion="1", Severity="HIGH")]}]
        self.assertFalse(blocked(reports, set(), active))
        self.assertTrue(blocked(reports, {"CVE-test"}, active))
        self.assertTrue(blocked(reports, set(), exceptions([data], dt.date(2026, 1, 31))))
        with self.assertRaises(ValueError):
            exceptions([dict(data, until="2026-02-01")], today)

    def test_retention(self):
        now = dt.datetime.now(dt.timezone.utc)
        rows = []

        def add(*names, days=180):
            stamp = (now - dt.timedelta(days=days)).isoformat()
            rows.append(dict(name=str(len(rows)), metadata={"container": {"tags": list(names)}},
                             created_at=stamp, updated_at=stamp, id=len(rows)))

        sha = "sha-" + "0" * 12
        add("1.0.0", sha)
        add("latest")
        add()
        add(sha)
        add(sha, days=29)
        add(days=13)
        add()  # referenced
        for i in range(11):
            add("1.0.1-rc." + str(i))
        self.assertEqual({"2", "3", "7"}, {r["name"] for r in candidates(rows, {"6"}, now)})

    @patch("retention.subprocess.check_output")
    def test_registry_graph_and_pagination(self, call):
        call.return_value = b'[[1,2],[3]]'
        self.assertEqual(inventory("example"), [1, 2, 3])
        manifest = {"schemaVersion": 2, "manifests": [{"digest": "child"}, {"digest": "sbom"}]}
        call.return_value = json.dumps(manifest)
        self.assertEqual({"child", "sbom"}, inspect_refs({"name": "sha256:" + "0"*64}, "test"))
