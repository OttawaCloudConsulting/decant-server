#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Select impacted Go packages via `go list` reverse-dependency closure."""

from __future__ import annotations

import argparse
import json
import os
import subprocess

from plan import (
    GO_FULL_FILES,
    changed_paths,
    git_commit_exists,
    is_load_runner_file,
    is_main_go_file,
    is_oidc_diff_file,
    is_severity_probe_file,
    is_workflow_file,
)

# Non-package directories read directly by tests in other packages.
EXTRA_FIXTURE_TO_PKG = (("scripts/slice-e2e/lockfiles/", "internal/lockfile"),)


def load_go_packages(
    cwd: str | None = None,
) -> tuple[str, dict[str, dict[str, object]]]:
    """Run `go list -json ./...` and return (module_path, {import_path: pkg_info})."""
    proc = subprocess.run(
        ["go", "list", "-json", "./..."],
        cwd=cwd,
        text=True,
        capture_output=True,
        check=True,
    )
    dec = json.JSONDecoder()
    pos = 0
    raw = proc.stdout
    pkgs: dict[str, dict[str, object]] = {}
    module_path = ""
    while pos < len(raw):
        while pos < len(raw) and raw[pos].isspace():
            pos += 1
        if pos >= len(raw):
            break
        obj, pos = dec.raw_decode(raw, pos)
        imp = obj["ImportPath"]
        pkgs[imp] = obj
        if not module_path and isinstance(obj.get("Module"), dict):
            module_path = obj["Module"].get("Path", "")
    return module_path, pkgs


def rel_pkg_path(import_path: str, module_path: str) -> str:
    if import_path == module_path:
        return "."
    prefix = f"{module_path}/"
    if import_path.startswith(prefix):
        return import_path[len(prefix) :]
    return import_path


def to_dot_rel(rel_path: str) -> str:
    return "." if rel_path == "." else f"./{rel_path}"


def reverse_closure(
    start_pkgs: set[str], pkgs: dict[str, dict[str, object]]
) -> set[str]:
    rdeps: dict[str, set[str]] = {p: set() for p in pkgs}
    for p, obj in pkgs.items():
        all_imports = (
            set(obj.get("Imports") or [])
            | set(obj.get("TestImports") or [])
            | set(obj.get("XTestImports") or [])
        )
        for imp in all_imports:
            if imp in pkgs:
                rdeps[imp].add(p)

    seen = set(start_pkgs)
    stack = list(start_pkgs)
    while stack:
        cur = stack.pop()
        for nxt in rdeps.get(cur, ()):
            if nxt not in seen:
                seen.add(nxt)
                stack.append(nxt)
    return seen


def select_packages(
    *,
    base_ref: str,
    full: bool,
    cwd: str | None = None,
    changed_files: list[str] | None = None,
    module_and_pkgs: tuple[str, dict[str, dict[str, object]]] | None = None,
) -> dict[str, object]:
    module_path, pkgs = (
        module_and_pkgs if module_and_pkgs is not None else load_go_packages(cwd=cwd)
    )
    all_rel = sorted(rel_pkg_path(p, module_path) for p in pkgs)
    dir_to_imp = {rel_pkg_path(p, module_path): p for p in pkgs}

    if changed_files is None and not full:
        if git_commit_exists(base_ref, cwd=cwd):
            changed_files = changed_paths(base_ref, cwd)
        else:
            full = True

    full_fallback = full or changed_files is None
    has_oidc_diff = full_fallback
    has_severity_probe = full_fallback
    has_load_runner = full_fallback
    has_main_go = full_fallback
    selected_rel: list[str]

    if not full_fallback:
        assert changed_files is not None
        has_oidc_diff = any(is_oidc_diff_file(f) for f in changed_files)
        has_severity_probe = any(is_severity_probe_file(f) for f in changed_files)
        has_load_runner = any(is_load_runner_file(f) for f in changed_files)
        if any(is_workflow_file(f) or f in GO_FULL_FILES for f in changed_files):
            full_fallback = True
            has_main_go = True
            has_oidc_diff = True
            has_severity_probe = True
            has_load_runner = True
        else:
            main_go_files = [f for f in changed_files if is_main_go_file(f)]
            has_main_go = bool(main_go_files)
            if not has_main_go:
                selected_rel = []
            else:
                direct: set[str] = set()
                unmapped_go = False
                for path in main_go_files:
                    matched = False
                    for prefix, target_rel in EXTRA_FIXTURE_TO_PKG:
                        if path.startswith(prefix) and target_rel in dir_to_imp:
                            direct.add(dir_to_imp[target_rel])
                            matched = True
                    parts = path.split("/")
                    for i in range(len(parts) - 1, 0, -1):
                        cand = "/".join(parts[:i])
                        if cand in dir_to_imp:
                            direct.add(dir_to_imp[cand])
                            matched = True
                            break
                    if not matched and "." in dir_to_imp and "/" not in path:
                        direct.add(dir_to_imp["."])
                        matched = True
                    if not matched and path.endswith(".go"):
                        unmapped_go = True
                        break

                if unmapped_go or not direct:
                    full_fallback = True
                else:
                    impacted = reverse_closure(direct, pkgs)
                    archtest = dir_to_imp.get("internal/archtest")
                    if archtest:
                        impacted.add(archtest)
                    selected_rel = sorted(
                        rel_pkg_path(p, module_path) for p in impacted
                    )

    if full_fallback:
        selected_rel = all_rel

    return {
        "has_main_go": has_main_go,
        "has_oidc_diff": has_oidc_diff,
        "has_severity_probe": has_severity_probe,
        "has_load_runner": has_load_runner,
        "full_fallback": full_fallback,
        "total_packages": len(selected_rel),
        "packages": [to_dot_rel(p) for p in selected_rel],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default="", help="Base git ref for changed-file diff")
    parser.add_argument(
        "--full", default="false", help="Set to true to test all packages"
    )
    args = parser.parse_args()

    result = select_packages(
        base_ref=args.base,
        full=args.full.lower() == "true",
        cwd=os.getcwd(),
    )
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
