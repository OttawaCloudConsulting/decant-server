# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read one /debug/vars JSON object per line and emit an array of transitions per sample."""

import argparse
import json
import sys
from collections import Counter, deque


def totals(sample):
    decisions = sample["gateway"]["decisions"]
    identity = sample["identity"]
    return Counter(
        fail_open=sum(
            n
            for mode in decisions.values()
            for key, n in mode.items()
            if key.startswith(("allow.pass_through_", "warn.pass_through_"))
        ),
        block_spike=sum(
            n for key, n in decisions["enforced"].items() if key.startswith("block.")
        ),
        login_failures=identity["sign_in_limited"],
        break_glass=identity["break_glass_sign_ins"],
    )


def sources(findings, stall_seconds):
    for name in (
        "npm",
        "pypi",
        "maven",
        "nuget",
        "go",
        "rubygems",
        "cargo",
        "composer",
    ):
        if name in findings:
            feed = findings[name]
            if not feed["available"] or feed["stale"]:
                yield "stale_" + name
    if "scan" in findings:
        scan = findings["scan"]
        limits = scan["max_data_age_seconds"]
        if (
            not scan["db_available"]
            or scan["db_expired"]
            or scan["db_age_seconds"] > min(limits["oci"], limits["helm"])
        ):
            yield "stale_trivy"
        if scan["pending_jobs"] and scan["oldest_wait_seconds"] >= stall_seconds:
            yield "stalled_queue"


def alerts(samples, stall_seconds):
    thresholds = {
        "fail_open": 1,
        "block_spike": 5,
        "login_failures": 1,
        "break_glass": 1,
    }
    recent = deque(maxlen=5)
    previous = None
    active = set()
    readings = {}
    for sample in samples:
        current = totals(sample)
        if previous is not None:
            recent.append(current - previous)
        previous = current
        counts = sum(recent, Counter())
        findings = sample["findings"]
        if None not in findings.values():
            readings.clear()
        readings.update(
            (name, value) for name, value in findings.items() if value is not None
        )
        firing = set(sources(readings, stall_seconds))
        firing.update(
            name for name, limit in thresholds.items() if counts[name] >= limit
        )
        yield [
            {"alert": name, "status": "firing" if name in firing else "resolved"}
            for name in sorted(active ^ firing)
        ]
        active = firing


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stall-seconds", type=int, default=300)
    args = parser.parse_args()
    for changes in alerts(map(json.loads, sys.stdin), args.stall_seconds):
        print(json.dumps(changes), flush=True)
