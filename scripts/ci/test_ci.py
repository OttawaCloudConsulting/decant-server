#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit and integration tests for Decant CI planner, Go package selector, build caching, and workflows."""

from __future__ import annotations

import datetime
import hashlib
import io
import os
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.error
from pathlib import Path

CI_DIR = Path(__file__).resolve().parent
REPO_ROOT = CI_DIR.parent.parent
sys.path.insert(0, str(CI_DIR))

import plan
import select_go_packages


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        text=True,
        capture_output=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(path: Path, *, object_format: str = "sha256") -> None:
    _git(path, "init", "-qb", "main", f"--object-format={object_format}")
    _git(path, "config", "user.name", "Test")
    _git(path, "config", "user.email", "test@example.org")


def _commit_files(repo: Path, files: dict[str, str], message: str) -> str:
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", message)
    return _git(repo, "rev-parse", "HEAD")


class PathClassificationTests(unittest.TestCase):
    def test_docs_only_skips_code_jobs(self) -> None:
        res = plan.classify_paths(
            [
                "README.md",
                "docs/go-core-architecture.md",
                "scripts/cache-inventory/README.md",
            ],
            event_name="pull_request",
            force_full=False,
            repo_root=REPO_ROOT,
        )
        self.assertFalse(res["workflow_changed"])
        self.assertFalse(res["need_go"])
        self.assertFalse(res["need_ui"])
        self.assertFalse(res["need_image_pr"])
        self.assertFalse(res["need_desktop"])

    def test_workflow_or_ci_script_forces_full_suite(self) -> None:
        for path in (".github/workflows/go.yml", "scripts/ci/plan.py"):
            res = plan.classify_paths(
                [path],
                event_name="pull_request",
                force_full=False,
                repo_root=REPO_ROOT,
            )
            self.assertTrue(res["workflow_changed"], path)
            self.assertTrue(res["need_go"], path)
            self.assertTrue(res["go_full"], path)
            self.assertTrue(res["go_force_uncached"], path)
            self.assertTrue(res["need_ui"], path)
            self.assertTrue(res["need_image_pr"], path)
            self.assertTrue(res["need_desktop"], path)

    def test_go_mod_triggers_full_uncached_and_desktop_and_image(self) -> None:
        res = plan.classify_paths(
            ["go.mod", "go.sum"],
            event_name="pull_request",
            force_full=False,
            repo_root=REPO_ROOT,
        )
        self.assertTrue(res["need_go"])
        self.assertTrue(res["go_full"])
        self.assertTrue(res["go_force_uncached"])
        self.assertTrue(res["need_image_pr"])
        self.assertTrue(res["need_desktop"])
        self.assertFalse(res["need_ui"])

    def test_oidc_diff_only_runs_without_main_go(self) -> None:
        res = plan.classify_paths(
            ["scripts/oidc-diff/main.go"],
            event_name="pull_request",
            force_full=False,
            repo_root=REPO_ROOT,
        )
        self.assertTrue(res["need_go"])
        self.assertTrue(res["need_oidc_diff"])
        self.assertFalse(res["need_main_go"])
        self.assertFalse(res["go_full"])
        self.assertFalse(res["need_desktop"])
        self.assertFalse(res["need_image_pr"])

    def test_severity_probe_and_load_runner_run_without_main_go(self) -> None:
        for rel, key in (
            ("scripts/severity-probe/main.go", "need_severity_probe"),
            ("scripts/load-runner/main.go", "need_load_runner"),
        ):
            res = plan.classify_paths(
                [rel],
                event_name="pull_request",
                force_full=False,
                repo_root=REPO_ROOT,
            )
            self.assertTrue(res["need_go"], rel)
            self.assertTrue(res[key], rel)
            self.assertFalse(res["need_main_go"], rel)
            self.assertFalse(res["go_full"], rel)
            self.assertFalse(res["need_desktop"], rel)
            self.assertFalse(res["need_image_pr"], rel)

    def test_backend_go_change_skips_ui_desktop_and_pr_image(self) -> None:
        res = plan.classify_paths(
            ["internal/policy/decide.go", "internal/vercmp/npm.go"],
            event_name="pull_request",
            force_full=False,
            repo_root=REPO_ROOT,
        )
        self.assertTrue(res["need_go"])
        self.assertFalse(res["go_full"])
        self.assertFalse(res["need_ui"])
        self.assertFalse(res["need_desktop"])
        self.assertFalse(res["need_image_pr"])

    def test_ui_bundle_change_triggers_ui_go_and_image_without_desktop(self) -> None:
        res = plan.classify_paths(
            [
                "web/src/watchlist.ts",
                "internal/ui/dist/assets/main-NEW.js",
                "internal/ui/dist/index.html",
            ],
            event_name="pull_request",
            force_full=False,
            repo_root=REPO_ROOT,
        )
        self.assertTrue(res["need_ui"])
        self.assertTrue(res["need_go"])
        self.assertTrue(res["need_image_pr"])
        self.assertFalse(res["need_desktop"])

    def test_desktop_surface_and_dynamic_build_tag_detection(self) -> None:
        for path in (
            "scripts/desktop/Info.plist",
            "cmd/decant/main_desktop.go",
            "cmd/decant/desktop.go",
            "cmd/decant/skills/decant/SKILL.md",
            "internal/ui/ui.go",
            "internal/ui/desktop_test.go",
            "web/index.html",
            "internal/cache/blob/fs/reclaim.go",
            "internal/findings/scan/trivy.go",
        ):
            res = plan.classify_paths(
                [path],
                event_name="pull_request",
                force_full=False,
                repo_root=REPO_ROOT,
            )
            self.assertTrue(res["need_desktop"], path)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tagged = root / "internal/custom/tray.go"
            tagged.parent.mkdir(parents=True)
            tagged.write_text(
                "//go:build desktop && darwin\n\npackage custom\n", encoding="utf-8"
            )
            res = plan.classify_paths(
                ["internal/custom/tray.go"],
                event_name="pull_request",
                force_full=False,
                repo_root=root,
            )
            self.assertTrue(res["need_desktop"])


class GitDiffAndPrVerificationTests(unittest.TestCase):
    def test_pr_merge_commit_diffs_only_pr_changes_with_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo, object_format="sha256")
            base = _commit_files(
                repo,
                {"README.md": "v1\n", "internal/policy/p.go": "package policy\n"},
                "init",
            )
            _git(repo, "checkout", "-qb", "feature")
            _commit_files(
                repo, {"internal/policy/p.go": "package policy // pr\n"}, "pr change"
            )
            _git(repo, "checkout", "-q", "main")
            base = _commit_files(
                repo,
                {"scripts/desktop/Info.plist": "<plist/>\n"},
                "unrelated main commit",
            )
            _git(repo, "merge", "--no-ff", "-qm", "merge pr", "feature")

            files, base_ref, force_full = plan.resolve_diff(
                event_name="pull_request",
                ref="refs/pull/1/merge",
                ref_type="branch",
                event_before="",
                pr_base_sha=base,
                force_full=False,
                cwd=str(repo),
            )
            self.assertFalse(force_full)
            self.assertEqual(files, ["internal/policy/p.go"])
            self.assertEqual(base_ref, _git(repo, "rev-parse", "HEAD^1"))

    def test_move_keeps_both_paths_for_classification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit_files(repo, {"web/old.ts": "export const n = 1"}, "initial")
            _git(repo, "mv", "web/old.ts", "移動.md")
            _git(repo, "commit", "-qm", "move")
            self.assertCountEqual(
                plan.changed_paths(base, tmp), ["web/old.ts", "移動.md"]
            )

    def test_removing_desktop_build_tag_still_runs_desktop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            path = "internal/custom/tray.go"
            before = _commit_files(
                repo, {path: "//go:build desktop\n\npackage custom\n"}, "tagged"
            )
            after = _commit_files(repo, {path: "package custom\n"}, "untagged")
            result = plan.build_plan(
                {
                    "GITHUB_EVENT_NAME": "push",
                    "GITHUB_REF": "refs/heads/main",
                    "EVENT_BEFORE": before,
                    "GITHUB_SHA": after,
                },
                cwd=tmp,
            )
            self.assertTrue(result["run_desktop"])
            self.assertTrue(result["run_go"])
            self.assertTrue(result["go_full"])
            self.assertFalse(result["pr_verified"])

    def test_zero_before_sha_and_tag_force_full(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo, object_format="sha256")
            _commit_files(repo, {"README.md": "v1\n"}, "init")
            for before in ("0" * 40, "0" * 64, ""):
                files, _, force_full = plan.resolve_diff(
                    event_name="push",
                    ref="refs/heads/main",
                    ref_type="branch",
                    event_before=before,
                    pr_base_sha="",
                    force_full=False,
                    cwd=str(repo),
                )
                self.assertTrue(force_full)
                self.assertIsNone(files)

            files, _, force_full = plan.resolve_diff(
                event_name="push",
                ref="refs/tags/v1.0.0",
                ref_type="tag",
                event_before="0" * 64,
                pr_base_sha="",
                force_full=False,
                cwd=str(repo),
            )
            self.assertTrue(force_full)
            self.assertIsNone(files)

    def _run_pr_verify(
        self,
        *,
        tree_match: bool = True,
        matching_base: bool = True,
        same_repo: bool = True,
        age_hours: float = 0.25,
        jobs: list[dict[str, object]] | None = None,
        total_count: int | None = None,
        needs: dict[str, object] | None = None,
        api_error: bool = False,
    ) -> tuple[bool, str]:
        now = datetime.datetime(2026, 12, 16, 12, 0, 0, tzinfo=datetime.UTC)
        updated = (now - datetime.timedelta(hours=age_hours)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        commit_sha = "a" * 64
        base_sha = "e" * 64
        pr_head_sha = "b" * 64
        local_tree = "c" * 64
        pr_tree = local_tree if tree_match else "d" * 64
        repo = "OttawaCloudConsulting/decant-server"
        if jobs is None:
            jobs = [
                {"name": "verify / preflight", "conclusion": "success"},
                {"name": "verify / test", "conclusion": "success"},
                {"name": "verify / desktop", "conclusion": "skipped"},
                {"name": "verify / image", "conclusion": "skipped"},
            ]
        if needs is None:
            needs = {
                "need_go": True,
                "need_desktop": False,
                "need_image_pr": False,
            }

        def fake_get(url: str, _token: str) -> object:
            if api_error:
                raise urllib.error.URLError("simulated outage")
            if url.endswith(f"/commits/{commit_sha}/pulls"):
                return [
                    {
                        "number": 146,
                        "state": "closed",
                        "merged_at": updated,
                        "merge_commit_sha": commit_sha,
                        "base": {"ref": "main", "sha": base_sha},
                        "head": {
                            "sha": pr_head_sha,
                            "repo": {"full_name": repo if same_repo else "fork/decant"},
                        },
                    }
                ]
            if "/actions/runs?" in url:
                return {
                    "workflow_runs": [
                        {
                            "id": 999,
                            "run_number": 317,
                            "event": "pull_request",
                            "head_sha": pr_head_sha,
                            "conclusion": "success",
                            "created_at": updated,
                            "display_title": f"PR #146 against {base_sha}"
                            if matching_base
                            else "PR #146 against another base",
                            "head_commit": {"tree_id": pr_tree},
                            "path": ".github/workflows/pr.yml",
                        }
                    ]
                }
            if "/actions/runs/999/jobs" in url:
                return {
                    "total_count": total_count
                    if total_count is not None
                    else len(jobs),
                    "jobs": jobs,
                }
            raise AssertionError(f"unexpected url: {url}")

        return plan.check_pr_verified(
            api_url="https://api.example.invalid",
            repo=repo,
            commit_sha=commit_sha,
            base_sha=base_sha,
            local_tree_sha=local_tree,
            token="tok",
            needs=needs,
            api_get=fake_get,
            now=now,
        )

    def test_pr_verified_happy_path_and_fail_closed_guards(self) -> None:
        ok, reason = self._run_pr_verify()
        self.assertTrue(ok, reason)

        ok, _ = self._run_pr_verify(matching_base=False)
        self.assertFalse(ok)

        ok, _ = self._run_pr_verify(tree_match=False)
        self.assertFalse(ok)

        ok, _ = self._run_pr_verify(same_repo=False)
        self.assertFalse(ok)

        ok, _ = self._run_pr_verify(age_hours=25.0)
        self.assertFalse(ok)

        ok, _ = self._run_pr_verify(api_error=True)
        self.assertFalse(ok)

        ok, _ = self._run_pr_verify(total_count=10)
        self.assertFalse(ok)

        # Missing required desktop execution on PR fails closed.
        ok, _ = self._run_pr_verify(
            needs={"need_go": True, "need_desktop": True, "need_image_pr": False}
        )
        self.assertFalse(ok)

        # Missing required image execution on PR fails closed.
        ok, _ = self._run_pr_verify(
            needs={"need_go": True, "need_desktop": False, "need_image_pr": True}
        )
        self.assertFalse(ok)

        # Skipped test job fails closed when Go validation is required.
        ok, _ = self._run_pr_verify(
            jobs=[
                {"name": "verify / preflight", "conclusion": "success"},
                {"name": "verify / test", "conclusion": "skipped"},
            ],
        )
        self.assertFalse(ok)

        # Any cancelled or failed job fails closed.
        ok, _ = self._run_pr_verify(
            jobs=[
                {"name": "verify / preflight", "conclusion": "success"},
                {"name": "verify / test", "conclusion": "success"},
                {"name": "verify / desktop", "conclusion": "cancelled"},
            ]
        )
        self.assertFalse(ok)

    def test_workflow_change_never_reuses_pr_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo, object_format="sha256")
            before = _commit_files(
                repo, {".github/workflows/go.yml": "name: go\n"}, "init"
            )
            after = _commit_files(
                repo, {".github/workflows/go.yml": "name: go2\n"}, "edit wf"
            )

            def should_not_call(_url: str, _tok: str) -> object:
                raise AssertionError(
                    "API should not be called when workflow files changed"
                )

            res = plan.build_plan(
                {
                    "GITHUB_EVENT_NAME": "push",
                    "GITHUB_REF": "refs/heads/main",
                    "GITHUB_REF_TYPE": "branch",
                    "GITHUB_SHA": after,
                    "GITHUB_REPOSITORY": "OttawaCloudConsulting/decant-server",
                    "GITHUB_TOKEN": "tok",
                    "EVENT_BEFORE": before,
                },
                cwd=str(repo),
                api_get=should_not_call,
            )
            self.assertFalse(res["pr_verified"])
            self.assertTrue(res["run_go"])
            self.assertTrue(res["go_full"])
            self.assertTrue(res["run_desktop"])
            self.assertTrue(res["run_ui"])


class SelectGoPackagesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.module_and_pkgs = select_go_packages.load_go_packages(cwd=str(REPO_ROOT))

    def test_selective_reverse_closure_excludes_unrelated_heavy_packages(self) -> None:
        res = select_go_packages.select_packages(
            base_ref="",
            full=False,
            cwd=str(REPO_ROOT),
            changed_files=["internal/policy/decide.go"],
            module_and_pkgs=self.module_and_pkgs,
        )
        pkgs = set(res["packages"])
        self.assertFalse(res["full_fallback"])
        self.assertIn("./internal/policy", pkgs)
        self.assertIn("./internal/gateway", pkgs)
        self.assertIn("./internal/api", pkgs)
        self.assertIn("./cmd/decant", pkgs)
        self.assertIn("./internal/archtest", pkgs)
        self.assertNotIn("./internal/audit", pkgs)
        self.assertNotIn("./scripts/slice-e2e/seedaudit", pkgs)
        self.assertNotIn("./internal/identity", pkgs)

    def test_lockfile_fixture_maps_to_lockfile_and_dependents(self) -> None:
        res = select_go_packages.select_packages(
            base_ref="",
            full=False,
            cwd=str(REPO_ROOT),
            changed_files=["scripts/slice-e2e/lockfiles/is-number/package-lock.json"],
            module_and_pkgs=self.module_and_pkgs,
        )
        pkgs = set(res["packages"])
        self.assertIn("./internal/lockfile", pkgs)
        self.assertIn("./internal/api", pkgs)
        self.assertIn("./internal/archtest", pkgs)

    def test_oidc_diff_only_selects_no_main_packages(self) -> None:
        res = select_go_packages.select_packages(
            base_ref="",
            full=False,
            cwd=str(REPO_ROOT),
            changed_files=["scripts/oidc-diff/main.go"],
            module_and_pkgs=self.module_and_pkgs,
        )
        self.assertFalse(res["has_main_go"])
        self.assertTrue(res["has_oidc_diff"])
        self.assertEqual(res["packages"], [])

    def test_deleted_package_falls_back_to_full(self) -> None:
        res = select_go_packages.select_packages(
            base_ref="",
            full=False,
            cwd=str(REPO_ROOT),
            changed_files=["internal/removed_pkg/foo.go"],
            module_and_pkgs=self.module_and_pkgs,
        )
        self.assertTrue(res["full_fallback"])
        self.assertEqual(res["total_packages"], len(self.module_and_pkgs[1]))

    def test_full_selection_includes_all_module_packages(self) -> None:
        res = select_go_packages.select_packages(
            base_ref="",
            full=True,
            cwd=str(REPO_ROOT),
            module_and_pkgs=self.module_and_pkgs,
        )
        self.assertEqual(len(res["packages"]), len(self.module_and_pkgs[1]))
        self.assertIn("./internal/audit", res["packages"])
        self.assertIn("./internal/api", res["packages"])


class ImageBuildCacheScriptTests(unittest.TestCase):
    def _make_harness(self, work: Path, *, fail_smoke: bool = False) -> dict[str, str]:
        _init_repo(work, object_format="sha256")
        (work / "scripts/image").mkdir(parents=True)
        shutil.copy2(
            REPO_ROOT / "scripts/image/build.sh", work / "scripts/image/build.sh"
        )
        shutil.copy2(
            REPO_ROOT / "scripts/image/version.sh", work / "scripts/image/version.sh"
        )

        smoke = work / "scripts/image/smoke.sh"
        smoke.write_text(
            "#!/usr/bin/env bash\n"
            + ("exit 1\n" if fail_smoke else 'echo "$*" > smoke.log\n'),
            encoding="utf-8",
        )
        smoke.chmod(smoke.stat().st_mode | stat.S_IXUSR)

        bin_dir = work / "bin"
        bin_dir.mkdir()
        docker_mock = bin_dir / "docker"
        docker_mock.write_text(
            """#!/usr/bin/env bash
set -euo pipefail
printf '%s\\n' "$*" > docker.log
for ((i=1; i<=$#; i++)); do
    arg="${!i}"
    if [[ $arg == --cache-to ]]; then
        j=$((i + 1))
        spec="${!j}"
        dest="${spec#*dest=}"
        dest="${dest%%,*}"
        mkdir -p "$dest"
        echo '{"schemaVersion":2}' > "$dest/index.json"
    fi
done
""",
            encoding="utf-8",
        )
        docker_mock.chmod(docker_mock.stat().st_mode | stat.S_IXUSR)
        _commit_files(work, {"README.md": "test\n"}, "init")
        env = dict(os.environ)
        env["PATH"] = f"{bin_dir}:{env['PATH']}"
        env.pop("DECANT_DOCKER_CACHE_DIR", None)
        env.pop("DECANT_DOCKER_CACHE_TO", None)
        return env

    def test_build_sh_default_and_cache_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            env = self._make_harness(work)

            # 1. Default mode uses plain `docker build`.
            subprocess.run(
                ["bash", "scripts/image/build.sh", "v1.2.3", "decant:test"],
                cwd=work,
                env=env,
                check=True,
            )
            cmd = (work / "docker.log").read_text(encoding="utf-8")
            self.assertTrue(cmd.startswith("build --provenance=false"))

            # 2. Read-only miss falls back to plain `docker build`.
            cache_dir = work / "cache"
            env_ro = {
                **env,
                "DECANT_DOCKER_CACHE_DIR": str(cache_dir),
            }
            subprocess.run(
                ["bash", "scripts/image/build.sh", "v1.2.3", "decant:test"],
                cwd=work,
                env=env_ro,
                check=True,
            )
            cmd = (work / "docker.log").read_text(encoding="utf-8")
            self.assertTrue(cmd.startswith("build --provenance=false"))

            # 3. Cache write uses `docker buildx build --load --cache-to` and exports to a separate directory.
            env_wr = {
                **env,
                "DECANT_DOCKER_CACHE_DIR": str(cache_dir),
                "DECANT_DOCKER_CACHE_TO": str(work / "export"),
            }
            subprocess.run(
                ["bash", "scripts/image/build.sh", "v1.2.3", "decant:test"],
                cwd=work,
                env=env_wr,
                check=True,
            )
            cmd = (work / "docker.log").read_text(encoding="utf-8")
            self.assertTrue(cmd.startswith("buildx build --load "))
            self.assertIn("--cache-to type=local,dest=", cmd)
            (work / "export").rename(cache_dir)
            self.assertTrue((cache_dir / "index.json").is_file())

            # 4. Read-only hit uses `--cache-from` without `--cache-to`.
            subprocess.run(
                ["bash", "scripts/image/build.sh", "v1.2.3", "decant:test"],
                cwd=work,
                env=env_ro,
                check=True,
            )
            cmd = (work / "docker.log").read_text(encoding="utf-8")
            self.assertTrue(cmd.startswith("buildx build --load "))
            self.assertIn(f"--cache-from type=local,src={cache_dir}", cmd)
            self.assertNotIn("--cache-to", cmd)

    def test_failed_smoke_leaves_import_cache_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            env = self._make_harness(work, fail_smoke=True)
            cache_dir = work / "cache"
            cache_dir.mkdir()
            (cache_dir / "index.json").write_text('{"old":true}', encoding="utf-8")
            env_wr = {
                **env,
                "DECANT_DOCKER_CACHE_DIR": str(cache_dir),
                "DECANT_DOCKER_CACHE_TO": str(work / "export"),
            }
            proc = subprocess.run(
                ["bash", "scripts/image/build.sh", "v1.2.3", "decant:test"],
                check=False,
                cwd=work,
                env=env_wr,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(
                (cache_dir / "index.json").read_text(encoding="utf-8"), '{"old":true}'
            )
            self.assertTrue((work / "export/index.json").is_file())


class GoChecksHelmInstallTests(unittest.TestCase):
    def test_installs_verified_helm_only_when_needed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "scripts/ci").mkdir(parents=True)
            (work / "scripts/oidc-diff").mkdir(parents=True)
            shutil.copy2(
                REPO_ROOT / "scripts/ci/run-go-checks.sh",
                work / "scripts/ci/run-go-checks.sh",
            )

            # Build a fake helm tarball and compute its exact SHA-256.
            tar_path = work / "helm.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tf:
                body = b"#!/usr/bin/env bash\necho fake-helm\n"
                info = tarfile.TarInfo("linux-amd64/helm")
                info.size = len(body)
                info.mode = 0o755
                tf.addfile(info, io.BytesIO(body))
            sha256 = hashlib.sha256(tar_path.read_bytes()).hexdigest()

            gopath = work / "gopath"
            bin_dir = work / "bin"
            bin_dir.mkdir()
            for tool in (
                "bash",
                "cp",
                "gzip",
                "jq",
                "mktemp",
                "sha256sum",
                "tar",
                "install",
                "rm",
                "mkdir",
            ):
                src = shutil.which(tool)
                assert src is not None
                (bin_dir / tool).symlink_to(src)

            for noop in ("gofmt", "govulncheck", "go-licenses"):
                p = bin_dir / noop
                p.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
                p.chmod(0o755)

            (bin_dir / "python3").write_text(
                "#!/usr/bin/env bash\nprintf '%s\\n' \"$FAKE_SELECTION\"\n",
                encoding="utf-8",
            )
            (bin_dir / "python3").chmod(0o755)
            (bin_dir / "curl").write_text(
                f'#!/usr/bin/env bash\ncp "{tar_path}" "$3"\n',
                encoding="utf-8",
            )
            (bin_dir / "curl").chmod(0o755)
            (bin_dir / "go").write_text(
                f"""#!/usr/bin/env bash
set -euo pipefail
if [[ $1 == env && $2 == GOPATH ]]; then
    echo "{gopath}"
    exit 0
fi
if [[ $1 == test ]]; then
    command -v helm > "{work}/helm-seen.txt" || true
fi
""",
                encoding="utf-8",
            )
            (bin_dir / "go").chmod(0o755)

            base_env = {
                "PATH": str(bin_dir),
                "GO_FULL": "false",
                "HELM_SHA256": sha256,
                "HELM_URL": "https://example.invalid/helm.tar.gz",
            }

            # 1. Unrelated package does not install helm.
            subprocess.run(
                ["bash", "scripts/ci/run-go-checks.sh"],
                cwd=work,
                env={
                    **base_env,
                    "FAKE_SELECTION": '{"has_main_go":true,"has_oidc_diff":false,"full_fallback":false,"total_packages":1,"packages":["./internal/core"]}',
                },
                capture_output=True,
                check=True,
            )
            self.assertFalse((gopath / "bin/helm").exists())

            # 2. Bad checksum fails closed.
            bad = subprocess.run(
                ["bash", "scripts/ci/run-go-checks.sh"],
                cwd=work,
                env={
                    **base_env,
                    "HELM_SHA256": "0" * 64,
                    "FAKE_SELECTION": '{"has_main_go":true,"has_oidc_diff":false,"full_fallback":false,"total_packages":1,"packages":["./internal/findings/helm"]}',
                },
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertFalse((gopath / "bin/helm").exists())

            # 3. Matching checksum installs helm into GOPATH/bin before `go test` runs.
            subprocess.run(
                ["bash", "scripts/ci/run-go-checks.sh"],
                cwd=work,
                env={
                    **base_env,
                    "FAKE_SELECTION": '{"has_main_go":true,"has_oidc_diff":false,"full_fallback":false,"total_packages":1,"packages":["./internal/findings/helm"]}',
                },
                capture_output=True,
                check=True,
            )
            self.assertEqual(
                (work / "helm-seen.txt").read_text(encoding="utf-8").strip(),
                str(gopath / "bin/helm"),
            )


class WorkflowInvariantsTests(unittest.TestCase):
    def test_external_actions_are_sha_pinned(self) -> None:
        wf_dir = REPO_ROOT / ".github/workflows"
        uses_re = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
        sha_re = re.compile(r"^[^@]+@[0-9a-f]{40}$")
        found = 0
        for wf in sorted(wf_dir.glob("*.yml")):
            for lineno, line in enumerate(
                wf.read_text(encoding="utf-8").splitlines(), 1
            ):
                m = uses_re.match(line)
                if not m:
                    continue
                target = m.group(1)
                if target.startswith("./"):
                    continue
                found += 1
                self.assertRegex(
                    target,
                    sha_re,
                    f"{wf.name}:{lineno} must pin action by 40-char SHA: {target}",
                )
        self.assertGreaterEqual(found, 10)

    def test_security_and_concurrency_invariants(self) -> None:
        go_yml = (REPO_ROOT / ".github/workflows/go.yml").read_text(encoding="utf-8")
        pr_yml = (REPO_ROOT / ".github/workflows/pr.yml").read_text(encoding="utf-8")
        verify_yml = (REPO_ROOT / ".github/workflows/verify.yml").read_text(
            encoding="utf-8"
        )

        self.assertIn("queue: max", go_yml)
        self.assertIn("needs.verify.result == 'success'", go_yml)
        self.assertNotIn("needs.verify.result == 'skipped'", go_yml)
        self.assertIn("against ${{ github.event.pull_request.base.sha }}", pr_yml)
        self.assertIn("scripts/ci/test_ci.py", verify_yml)
        self.assertIn("  preflight:\n    runs-on: ubuntu-slim", verify_yml)
        self.assertIn(
            "  test:\n    needs: [preflight]\n    if: needs.preflight.outputs.run_go == 'true'\n    runs-on: ubuntu-latest",
            verify_yml,
        )
        self.assertNotIn("matrix:", verify_yml)
        self.assertNotIn("cancel-in-progress: true", go_yml)
        self.assertIn("cancel-in-progress: true", pr_yml)
        self.assertIsNone(re.search(r":\s*write\b", pr_yml))
        self.assertIsNone(re.search(r":\s*write\b", verify_yml))
        self.assertIn("scripts/hooks/gitleaks-pushed.sh", verify_yml)
        self.assertIn("sha256sum --check --strict", verify_yml)
        self.assertIn("needs.verify.outputs.preflight_ok == 'true'", go_yml)


if __name__ == "__main__":
    unittest.main()
