"""Plan one release per main update. No Node or write credentials needed."""
import os
import re
import subprocess
from pathlib import Path

TITLE = re.compile(r'^([a-z]+)(?:\([^)]+\))?(!)?: (.+)$')
LEVEL = {"feat": 2, "fix": 1, "perf": 1, "build": 1, "refactor": 1, "revert": 1,
         "docs": 0, "test": 0, "ci": 0, "style": 0, "chore": 0}
VERSION = re.compile(r'v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)')


def plan(previous, messages):
    change, groups = 0, {}
    for message in messages:
        if not message or message.startswith("Merge "):
            continue
        match = TITLE.fullmatch(message.splitlines()[0])
        if not match or match[1] not in LEVEL:
            raise ValueError("Expected a Conventional Commit subject")
        kind, bang, title = match.groups()
        breaking = bang or re.search(r'^BREAKING[ -]CHANGE: .+', message, re.M)
        change = max(change, 3 if breaking else LEVEL[kind])
        groups.setdefault("Breaking" if breaking else kind, []).append(title)
    if not change:
        return "", ""
    if not previous:
        version = "0.1.0"
    else:
        parts = list(map(int, VERSION.fullmatch(previous).groups()))
        parts[-change] += 1
        for n in range(1, change):
            parts[-n] = 0
        version = ".".join(map(str, parts))
    notes = "".join(f'### {kind}\n' + ''.join(f'- {s}\n' for s in subjects) + '\n'
                    for kind, subjects in groups.items())
    return version, notes


def validate_publish(previous, newest, planned, requested, at_head):
    if (planned or requested) and newest != previous:
        raise ValueError("Release history diverged or a later release already exists")
    if requested and requested != planned:
        if planned or previous != "v" + requested or previous not in at_head:
            raise ValueError("Release plan changed before publication")


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


if __name__ == "__main__":
    tags = git("tag", "--merged", "HEAD", "--sort=-version:refname").splitlines()
    previous = next((t for t in tags if VERSION.fullmatch(t)), None)
    commits = git("log", "--no-merges", "-z", "--format=%B",
                  previous + "..HEAD" if previous else "HEAD").split("\0")
    version, notes = plan(previous, commits)
    # A late retry must not move any channel behind an already released commit.
    all_tags = git("tag", "--sort=-version:refname").splitlines()
    newest = next((t for t in all_tags if VERSION.fullmatch(t)), None)
    validate_publish(previous, newest, version, os.environ.get("VERSION"),
                     git("tag", "--points-at", "HEAD").splitlines())
    Path("release-notes.md").write_text(notes)
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        print("version=" + version, file=out)
