# SPDX-License-Identifier: AGPL-3.0-or-later
"""Choose the next stable image tag from the unreleased Conventional Commits."""

import re
import subprocess
import sys


def git(*args):
    return subprocess.check_output(["git", *args], encoding="utf-8", errors="replace")


def stable_tags(*filters):
    number = r"(0|[1-9][0-9]*)"
    for tag in git("tag", "--list", "v*", *filters).splitlines():
        match = re.fullmatch(rf"v{number}\.{number}\.{number}", tag)
        if match:
            yield tuple(map(int, match.groups())), tag


def next_version():
    # Retry the original version even if a newer merge has since shipped.
    existing = max(stable_tags("--points-at", "HEAD"), default=None)
    if existing:
        return existing[1]

    (major, minor, patch), latest = max(stable_tags(), default=((0, 0, 0), None))
    changes = "HEAD"
    if latest:
        base = git("rev-parse", f"refs/tags/{latest}^{{commit}}").strip()
        ancestor = git("merge-base", base, "HEAD").strip()
        if ancestor == git("rev-parse", "HEAD").strip():
            print(f"Already superseded by {latest}.", file=sys.stderr)
            return None
        if ancestor != base:
            sys.exit(f"Latest release {latest} is outside this branch's history.")
        changes = f"{base}..HEAD"

    commits = git("log", "--format=%B%x00", changes)
    feature = False
    for message in commits.split("\0"):
        message = message.lstrip("\n")
        if re.match(r"[\w-]+(?:\([^\n]*\))?!:", message) or re.search(
            r"^BREAKING[ -]CHANGE:", message, re.MULTILINE
        ):
            return f"v{major + 1}.0.0" if major else f"v0.{minor + 1}.0"
        if re.match(r"feat(?:\([^\n]*\))?:", message):
            feature = True

    return f"v{major}.{minor + 1}.0" if feature else f"v{major}.{minor}.{patch + 1}"


if __name__ == "__main__":
    tag = next_version()
    if tag:
        print(tag)
