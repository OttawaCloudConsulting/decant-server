# SPDX-License-Identifier: AGPL-3.0-or-later
"""The PyPI oracle for scripts/vercmp-crosscheck: packaging.version.Version, as pip vendors it.

It reads one JSON request on stdin and writes one JSON answer on stdout, like oracle.js.

  {"op": "valid", "versions": [s...]}           -> {"valid": [bool...]}
  {"op": "order", "versions": [s...]}           -> {"ranks": [int...]}   s must be valid
  {"op": "sort", "lists": [[s...]...]}          -> {"lists": [[s...]...]} stable sort, valid only
  {"op": "contains", "jobs": [{set, versions}]} -> {"answers": ["TFE..."...]}
  {"op": "probe", "templates": [t...]}          -> {"probe": [[code point...]...]}
  {"op": "literals", "source": text}            -> {"literals": {"versions": [s...], "cases": [s...]}}

A contains answer is T when an exact version or a range holds the version, otherwise E when
the version or a bound that decides a range is not a valid version, otherwise F. Ranges are
compared with Version comparison against their bounds, never SpecifierSet: PEP 440's
exclusive "<2.0" leaves out 2.0rc1, which an OSV range fixed at 2.0 holds.

probe returns, for each template, every code point c outside the surrogates for which
Version(t.replace("{}", chr(c))) is valid.

literals reads packaging's tests/test_version.py as a syntax tree, never running it, and
returns the strings of its VERSIONS list in order, and every string that a parametrize
decorator passes as the argument "version".
"""

import ast
import functools
import json
import sys

import packaging
from packaging.version import InvalidVersion, Version


def parse_uncached(s):
    try:
        return Version(s)
    except (InvalidVersion, ValueError):
        # ValueError: a number longer than Python's int string limit.
        return None


parse = functools.cache(parse_uncached)


def answer(vset, s):
    if vset.get("All"):
        return "T"
    v = parse(s)
    if v is None:
        return "E"
    unknown = False
    for e in vset.get("Exact") or []:
        x = parse(e)
        if x is None:
            unknown = True
        elif v == x:
            return "T"
    for r in vset.get("Ranges") or []:
        got = in_range(v, r)
        if got == "T":
            return "T"
        if got == "E":
            unknown = True
    return "E" if unknown else "F"


def in_range(v, r):
    fixed, last = r.get("Fixed", ""), r.get("LastAffected", "")
    if fixed and last:
        return "E"
    unknown = False
    if r.get("Introduced", ""):
        lo = parse(r["Introduced"])
        if lo is None:
            unknown = True
        elif v < lo:
            return "F"
    hi_text = fixed or last
    if hi_text:
        hi = parse(hi_text)
        if hi is None:
            unknown = True
        elif v > hi or (v == hi and fixed):
            return "F"
    return "E" if unknown else "T"


def must_parse(s):
    v = parse(s)
    if v is None:
        raise ValueError(f"not valid: {s!r}")
    return v


def ranks(versions):
    parsed = [must_parse(s) for s in versions]
    order = sorted(range(len(parsed)), key=lambda i: parsed[i])
    out = [0] * len(parsed)
    rank = 0
    for k, i in enumerate(order):
        if k > 0 and parsed[order[k - 1]] != parsed[i]:
            rank += 1
        out[i] = rank
    return out


def probe(template):
    out = []
    for c in range(0x110000):
        if 0xD800 <= c <= 0xDFFF:
            continue
        if parse_uncached(template.replace("{}", chr(c))) is not None:
            out.append(c)
    return out


def strings(nodes):
    return [
        n.value
        for n in nodes
        if isinstance(n, ast.Constant) and isinstance(n.value, str)
    ]


def literals(source):
    versions, cases = [], []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "VERSIONS" for t in node.targets
        ):
            versions = strings(node.value.elts)
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "parametrize"
        ):
            continue
        names, values = node.args[0], node.args[1]
        names = (
            strings(names.elts) if isinstance(names, ast.Tuple) else strings([names])
        )
        if names[:1] != ["version"] or not isinstance(values, ast.List):
            continue
        cases += strings(
            v.elts[0] if isinstance(v, ast.Tuple) else v for v in values.elts
        )
    return {"versions": versions, "cases": cases}


def handle(req):
    op = req["op"]
    if op == "valid":
        return {"valid": [parse(s) is not None for s in req["versions"]]}
    if op == "order":
        return {"ranks": ranks(req["versions"])}
    if op == "sort":
        return {"lists": [sorted(lst, key=must_parse) for lst in req["lists"]]}
    if op == "contains":
        return {
            "answers": [
                "".join(answer(j["set"], s) for s in j["versions"]) for j in req["jobs"]
            ]
        }
    if op == "probe":
        return {"probe": [probe(t) for t in req["templates"]]}
    if op == "literals":
        return {"literals": literals(req["source"])}
    raise ValueError(f"unknown op {op}")


def main():
    req = json.load(sys.stdin)
    res = handle(req)
    res["packaging"] = packaging.__version__
    res["python"] = sys.version.split()[0]
    json.dump(res, sys.stdout)


main()
