#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Plan CI checks from changed paths and optional PR-verified tree reuse."""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import urllib.parse
import urllib.request
from pathlib import Path

WORKFLOW_PREFIXES = (".github/workflows/", "scripts/ci/")
GO_FULL_FILES = frozenset({"go.mod", "go.sum", "versions.conf"})
OIDC_DIFF_PREFIX = "scripts/oidc-diff/"
SEVERITY_PROBE_PREFIX = "scripts/severity-probe/"
LOAD_RUNNER_PREFIX = "scripts/load-runner/"
ORACLE_GO_PREFIX = "scripts/vercmp-crosscheck/oracle-go/"

IMAGE_PR_EXACT_FILES = frozenset(
    {
        "Dockerfile",
        ".dockerignore",
        "go.mod",
        "go.sum",
        "LICENSE",
        "NOTICE",
        "THIRD_PARTY_NOTICES.md",
        "cmd/decant/skills/decant/SKILL.md",
    }
)
IMAGE_PR_PREFIXES = ("LICENSES/", "scripts/image/")
IMAGE_PR_CODE_PREFIXES = (
    "cmd/decant/",
    "internal/api/",
    "internal/ui/",
    "scripts/cache-inventory/",
)

DESKTOP_EXACT_FILES = frozenset(
    {
        "go.mod",
        "go.sum",
        "scripts/image/licences.sh",
        "LICENSE",
        "NOTICE",
        "THIRD_PARTY_NOTICES.md",
        "cmd/decant/desktop.go",
        "cmd/decant/main_desktop.go",
        "cmd/decant/main_desktop_test.go",
        "internal/ui/ui.go",
        "internal/ui/desktop_test.go",
        "web/index.html",
    }
)
DESKTOP_PREFIXES = (
    "scripts/desktop/",
    "cmd/decant/skills/",
    "internal/cache/blob/fs/",
    "internal/findings/scan/",
    "internal/update/",
    "LICENSES/",
)

PR_VERIFY_MAX_AGE_SECONDS = 24 * 60 * 60
PR_VERIFY_MAX_FUTURE_SKEW_SECONDS = 5 * 60
BUILD_TAG_RE = re.compile(r"^\s*//\s*go:build\b.*\b(desktop|darwin)\b")


def is_zero_sha(ref: str) -> bool:
    return bool(ref) and bool(re.fullmatch(r"0+", ref))


def git(
    *args: str, cwd: str | None = None, check: bool = True
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        text=True,
        capture_output=True,
        check=check,
    )


def git_commit_exists(ref: str, cwd: str | None = None) -> bool:
    if not ref or is_zero_sha(ref):
        return False
    return (
        git("cat-file", "-e", f"{ref}^{{commit}}", cwd=cwd, check=False).returncode == 0
    )


def changed_paths(base: str, cwd: str | None = None) -> list[str]:
    # Treat moves as removal and addition. A move out of a watched directory
    # still changes that component. NUL delimiters preserve non-ASCII paths.
    raw = git("diff", "--name-only", "--no-renames", "-z", base, "HEAD", cwd=cwd).stdout
    return raw.rstrip("\0").split("\0") if raw else []


def has_desktop_or_darwin_build_tag(path: str, repo_root: Path) -> bool:
    if not path.endswith(".go"):
        return False
    full = repo_root / path
    if not full.is_file():
        return False
    try:
        with full.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if BUILD_TAG_RE.match(line):
                    return True
                if line.lstrip().startswith("package "):
                    break
    except OSError:
        return False
    return False


def is_workflow_file(path: str) -> bool:
    return path.startswith(WORKFLOW_PREFIXES)


def is_oidc_diff_file(path: str) -> bool:
    return path.startswith(OIDC_DIFF_PREFIX)


def is_severity_probe_file(path: str) -> bool:
    return path.startswith(SEVERITY_PROBE_PREFIX)


def is_load_runner_file(path: str) -> bool:
    return path.startswith(LOAD_RUNNER_PREFIX)


def is_oracle_go_file(path: str) -> bool:
    return path.startswith(ORACLE_GO_PREFIX)


def is_main_go_file(path: str) -> bool:
    if (
        is_oidc_diff_file(path)
        or is_severity_probe_file(path)
        or is_load_runner_file(path)
        or is_oracle_go_file(path)
    ):
        return False
    if path in GO_FULL_FILES:
        return True
    if path.endswith(".go"):
        return True
    if path.startswith(
        ("internal/ui/dist/", "cmd/decant/skills/", "scripts/slice-e2e/lockfiles/")
    ):
        return True
    if "/testdata/" in f"/{path}" or path == "scripts/slice-e2e/seedaudit/runs.json.gz":
        return True
    return path.startswith(("cmd/", "internal/")) and not path.endswith(".md")


def is_ui_file(path: str) -> bool:
    return path.startswith(("web/", "internal/ui/dist/"))


def is_image_pr_file(path: str) -> bool:
    if path in IMAGE_PR_EXACT_FILES:
        return True
    if path.startswith(IMAGE_PR_PREFIXES):
        return True
    return path.startswith(IMAGE_PR_CODE_PREFIXES) and not path.endswith(".md")


def is_desktop_file(path: str, repo_root: Path) -> bool:
    if path in DESKTOP_EXACT_FILES or path.startswith(DESKTOP_PREFIXES):
        return True
    if path.endswith(".go") and ("_darwin" in path or "main_desktop" in path):
        return True
    return has_desktop_or_darwin_build_tag(path, repo_root)


def classify_paths(
    changed_files: list[str] | None,
    *,
    event_name: str,
    force_full: bool,
    repo_root: Path,
) -> dict[str, object]:
    if force_full or changed_files is None or any(map(is_workflow_file, changed_files)):
        return {
            "workflow_changed": True,
            "need_main_go": True,
            "need_oidc_diff": True,
            "need_severity_probe": True,
            "need_load_runner": True,
            "need_go": True,
            "go_full": True,
            "go_force_uncached": True,
            "need_ui": True,
            "need_image_pr": True,
            "need_desktop": True,
        }

    go_deps_changed = any(f in GO_FULL_FILES for f in changed_files)
    need_main_go = any(is_main_go_file(f) for f in changed_files)
    need_oidc_diff = any(is_oidc_diff_file(f) for f in changed_files)
    need_severity_probe = any(is_severity_probe_file(f) for f in changed_files)
    need_load_runner = any(is_load_runner_file(f) for f in changed_files)
    need_go = need_main_go or need_oidc_diff or need_severity_probe or need_load_runner
    # Unverified pushes to main run the full Go suite when main Go files changed.
    go_full = go_deps_changed or (event_name == "push" and need_main_go)
    go_force_uncached = go_deps_changed
    need_ui = any(is_ui_file(f) for f in changed_files)
    need_image_pr = any(is_image_pr_file(f) for f in changed_files)
    need_desktop = any(is_desktop_file(f, repo_root) for f in changed_files)

    return {
        "workflow_changed": False,
        "need_main_go": need_main_go,
        "need_oidc_diff": need_oidc_diff,
        "need_severity_probe": need_severity_probe,
        "need_load_runner": need_load_runner,
        "need_go": need_go,
        "go_full": go_full,
        "go_force_uncached": go_force_uncached,
        "need_ui": need_ui,
        "need_image_pr": need_image_pr,
        "need_desktop": need_desktop,
    }


def resolve_diff(
    *,
    event_name: str,
    ref: str,
    ref_type: str,
    event_before: str,
    pr_base_sha: str,
    force_full: bool,
    cwd: str | None = None,
) -> tuple[list[str] | None, str, bool]:
    """Return (changed_files_or_None, base_ref, effective_force_full)."""
    if (
        force_full
        or event_name == "workflow_dispatch"
        or ref_type == "tag"
        or ref.startswith("refs/tags/")
    ):
        return None, "", True

    if event_name == "pull_request":
        # On pull_request, actions/checkout checks out the synthetic merge commit refs/pull/N/merge
        # whose first parent is the exact base branch tip.
        p2 = git("rev-parse", "--verify", "--quiet", "HEAD^2", cwd=cwd, check=False)
        if p2.returncode == 0:
            base = git("rev-parse", "HEAD^1", cwd=cwd).stdout.strip()
            if pr_base_sha and base != pr_base_sha:
                return None, "", True
            return changed_paths(base, cwd), base, False
        return None, "", True

    if event_name == "push" and git_commit_exists(event_before, cwd=cwd):
        return changed_paths(event_before, cwd), event_before, False

    return None, "", True


def github_api_get(url: str, token: str) -> object:
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "decant-ci-planner",
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def check_pr_verified(
    *,
    api_url: str,
    repo: str,
    commit_sha: str,
    local_tree_sha: str,
    base_sha: str,
    token: str,
    needs: dict[str, object],
    api_get=github_api_get,
    now: datetime.datetime | None = None,
) -> tuple[bool, str]:
    """Only reuse a passing PR for the same base, head tree and verification plan."""
    if not all((token, repo, commit_sha, local_tree_sha, base_sha)):
        return False, "missing GitHub API context"
    now = now or datetime.datetime.now(datetime.UTC)
    root = f"{api_url.rstrip('/')}/repos/{repo}"
    try:
        pulls = api_get(f"{root}/commits/{commit_sha}/pulls", token)
        for pr in pulls:
            if (
                pr["state"] != "closed"
                or not pr["merged_at"]
                or pr["merge_commit_sha"] != commit_sha
                or pr["base"]["ref"] != "main"
                or pr["base"]["sha"] != base_sha
                or pr["head"]["repo"]["full_name"] != repo
            ):
                continue
            head = pr["head"]["sha"]
            number = pr["number"]
            # The PR workflow includes its base in the run name. GitHub may
            # return an empty pull_requests array for runs after a squash.
            query = urllib.parse.urlencode(
                {"event": "pull_request", "head_sha": head, "per_page": 1}
            )
            runs = api_get(f"{root}/actions/runs?{query}", token)
            run = runs["workflow_runs"][0]
            if (
                run["conclusion"] != "success"
                or run["head_sha"] != head
                or run["event"] != "pull_request"
                or run["path"] != ".github/workflows/pr.yml"
                or run["display_title"] != f"PR #{number} against {base_sha}"
                or run["head_commit"]["tree_id"] != local_tree_sha
            ):
                return False, "latest PR run did not verify this merge"
            age = (
                now - datetime.datetime.fromisoformat(run["created_at"])
            ).total_seconds()
            if (
                not -PR_VERIFY_MAX_FUTURE_SKEW_SECONDS
                <= age
                <= PR_VERIFY_MAX_AGE_SECONDS
            ):
                return False, "PR run outside 24h freshness window"

            result = api_get(
                f"{root}/actions/runs/{run['id']}/jobs?per_page=100", token
            )
            jobs = result["jobs"]
            if result["total_count"] != len(jobs) or any(
                job["conclusion"] not in ("success", "skipped") for job in jobs
            ):
                return False, "incomplete or failed PR jobs"
            passed = {
                job["name"].removeprefix("verify / ")
                for job in jobs
                if job["conclusion"] == "success"
            }
            required = {"preflight"}
            if needs["need_go"]:
                required.add("test")
            if needs["need_desktop"]:
                required.update({"desktop", "desktop-linux"})
            if needs["need_image_pr"]:
                required.add("image")
            if not required.issubset(passed):
                return False, "PR run missing required checks"
            return (
                True,
                f"verified by PR #{number}, run {run['id']}, tree {local_tree_sha[:12]}",
            )
    except (
        OSError,
        ValueError,
        KeyError,
        IndexError,
        TypeError,
        AttributeError,
    ) as exc:
        return False, f"PR verification unavailable ({type(exc).__name__})"
    return False, "no matching merged PR"


def build_plan(
    env: dict[str, str], *, cwd: str | None = None, api_get=github_api_get
) -> dict[str, object]:
    repo_root = Path(cwd) if cwd else Path.cwd()
    event_name = env.get("GITHUB_EVENT_NAME", "")
    ref = env.get("GITHUB_REF", "")
    ref_type = env.get("GITHUB_REF_TYPE", "")
    commit_sha = env.get("GITHUB_SHA", "")
    event_before = env.get("EVENT_BEFORE", "")
    pr_base_sha = env.get("PR_BASE_SHA", "")
    force_full_in = env.get("FORCE_FULL", "").lower() == "true"

    changed_files, base_ref, effective_force_full = resolve_diff(
        event_name=event_name,
        ref=ref,
        ref_type=ref_type,
        event_before=event_before,
        pr_base_sha=pr_base_sha,
        force_full=force_full_in,
        cwd=cwd,
    )

    needs = classify_paths(
        changed_files,
        event_name=event_name,
        force_full=effective_force_full,
        repo_root=repo_root,
    )

    # Deleted files and removed build constraints cannot be detected from HEAD.
    if (
        base_ref
        and not needs["need_desktop"]
        and any(p.endswith(".go") for p in changed_files or [])
    ):
        changes = git(
            "diff",
            "--name-only",
            "--no-renames",
            "-G^[[:space:]]*//go:build.*(desktop|darwin)",
            base_ref,
            "HEAD",
            "--",
            "*.go",
            cwd=cwd,
        )
        needs["need_desktop"] = bool(changes.stdout)

    pr_verified = False
    pr_verify_reason = "not applicable"
    if (
        event_name == "push"
        and ref == "refs/heads/main"
        and not effective_force_full
        and not needs["workflow_changed"]
        and changed_files is not None
    ):
        local_tree = git("rev-parse", "HEAD^{tree}", cwd=cwd).stdout.strip()
        pr_verified, pr_verify_reason = check_pr_verified(
            api_url=env.get("GITHUB_API_URL", "https://api.github.com"),
            repo=env.get("GITHUB_REPOSITORY", ""),
            commit_sha=commit_sha,
            local_tree_sha=local_tree,
            token=env.get("GITHUB_TOKEN", ""),
            base_sha=base_ref,
            needs=needs,
            api_get=api_get,
        )

    run_go = bool(needs["need_go"]) and not pr_verified
    run_ui = bool(needs["need_ui"]) and not pr_verified
    run_image = (event_name == "pull_request") and bool(needs["need_image_pr"])
    run_desktop = bool(needs["need_desktop"]) and not pr_verified

    return {
        "run_go": run_go,
        "go_full": bool(needs["go_full"]),
        "go_force_uncached": bool(needs["go_force_uncached"]),
        "run_ui": run_ui,
        "run_image": run_image,
        "run_desktop": run_desktop,
        "pr_verified": pr_verified,
        "pr_verify_reason": pr_verify_reason,
        "base_ref": base_ref,
        "changed_count": -1 if changed_files is None else len(changed_files),
    }


def write_github_outputs(plan: dict[str, object], path: str) -> None:
    def fmt(val: object) -> str:
        if isinstance(val, bool):
            return "true" if val else "false"
        return str(val)

    keys = (
        "run_go",
        "go_full",
        "go_force_uncached",
        "run_ui",
        "run_image",
        "run_desktop",
        "pr_verified",
        "base_ref",
    )
    with open(path, "a", encoding="utf-8") as fh:
        fh.writelines(f"{k}={fmt(plan[k])}\n" for k in keys)


def write_summary(plan: dict[str, object], path: str) -> None:
    lines = [
        "### CI Plan",
        "",
        f"- **Changed files**: {'full run' if plan['changed_count'] == -1 else plan['changed_count']}",
        f"- **PR-verified tree reuse**: `{plan['pr_verified']}` ({plan['pr_verify_reason']})",
        "- **Secrets (`gitleaks`)**: `true` (always runs)",
        f"- **UI checks**: `{plan['run_ui']}`",
        f"- **Go checks**: `{plan['run_go']}` (full=`{plan['go_full']}`, uncached=`{plan['go_force_uncached']}`)",
        f"- **PR container image**: `{plan['run_image']}`",
        f"- **Desktop (macOS, Linux and Windows)**: `{plan['run_desktop']}`",
        "",
    ]
    with open(path, "a", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--json", action="store_true", help="Print plan as JSON to stdout"
    )
    args = parser.parse_args()

    plan = build_plan(dict(os.environ))
    if args.json:
        print(json.dumps(plan, indent=2, sort_keys=True))
    else:
        out_path = os.environ.get("GITHUB_OUTPUT", "")
        if out_path:
            write_github_outputs(plan, out_path)
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "")
        if summary_path:
            write_summary(plan, summary_path)
        print(
            f"CI plan: go={plan['run_go']} (full={plan['go_full']}) "
            f"ui={plan['run_ui']} image={plan['run_image']} desktop={plan['run_desktop']} "
            f"pr_verified={plan['pr_verified']} ({plan['pr_verify_reason']})",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
