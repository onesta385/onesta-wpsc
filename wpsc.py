# SPDX-License-Identifier: GPL-2.0-or-later
"""ONEsta WP SAFE Core. Inspect a local, explicitly supplied inventory."""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,119}")
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){1,3}")
SHA = re.compile(r"[0-9a-f]{64}")
FLAGS = {"debug_display", "force_ssl_admin", "file_editor_disabled"}


def invalid(kind="schema"):
    raise ValueError(kind)


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            invalid()
        result[key] = value
    return result


def load_document(path):
    with Path(path).open("rb") as stream:
        data = stream.read(1024 * 1024 + 1)
    if len(data) > 1024 * 1024:
        invalid("size")
    return json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique_pairs)


def fields(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        invalid()


def identifier(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        invalid("identifier")
    if any(p in {"", ".", ".."} for p in value.split("/")):
        invalid()
    return value


def version(value):
    if not isinstance(value, str) or not VERSION.fullmatch(value):
        return None
    parts = [int(x) for x in value.split(".")]
    return tuple(parts + [0] * (4 - len(parts)))


def diagnose(snapshot, rules):
    fields(snapshot, {"schema", "components", "flags", "fingerprints"})
    if type(snapshot["schema"]) is not int or snapshot["schema"] != 1:
        invalid()
    components = snapshot["components"]
    flags = snapshot["flags"]
    prints = snapshot["fingerprints"]
    if type(components) is not dict or type(prints) is not dict:
        invalid()
    if type(flags) is not dict or not set(flags) <= FLAGS:
        invalid()
    if any(v is not None and type(v) is not bool for v in flags.values()):
        invalid()
    for name, value in components.items():
        identifier(name)
        if not isinstance(value, str) or len(value) > 80:
            invalid()
    findings = []

    def record(check, subject, status):
        findings.append({"check": check, "subject": subject, "status": status})

    for name, expected in sorted({"debug_display": False, "force_ssl_admin": True,
                                  "file_editor_disabled": True}.items()):
        actual = flags.get(name)
        status = "unknown" if actual is None else ("pass" if actual == expected else "warning")
        record("configuration", name, status)
        findings[-1].update(observed=actual, expected=expected)
    fields(rules, {"schema", "rules"})
    if type(rules["schema"]) is not int or rules["schema"] != 1 or type(rules["rules"]) is not list:
        invalid()
    assessed = set()
    seen_rules = set()
    for rule in rules["rules"]:
        if not isinstance(rule, dict):
            invalid()
        extra = {"from_included","until_included","source","reviewed"}
        fields({k:v for k,v in rule.items() if k not in extra}, {"id","component","from_inclusive","until_exclusive"})
        if any(type(rule.get(k, d)) is not bool for k,d in [("from_included",True),("until_included",False)]):
            invalid()
        for k in ("source","reviewed"):
            if k in rule and (not isinstance(rule[k],str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,96}",rule[k])):
                invalid()
        key = identifier(rule["id"])
        component = identifier(rule["component"])
        low = version(rule["from_inclusive"])
        high = version(rule["until_exclusive"])
        if low is None or high is None or low >= high or key in seen_rules:
            invalid()
        seen_rules.add(key)
        current = version(components.get(component))
        if component not in components:
            status = "not_listed"
        elif current is None:
            status = "unknown"
        else:
            lo = current > low or (current == low and rule.get("from_included",True))
            hi = current < high or (current == high and rule.get("until_included",False))
            status = "warning" if lo and hi else "outside_range"
        record("version_rule", key, status)
        findings[-1].update(component=component,source=rule.get("source"),reviewed=rule.get("reviewed"))
        assessed.add(component)
    for name in sorted(components.keys() - assessed):
        record("version_coverage", name, "not_assessed")
    if not prints:
        record("integrity", "baseline", "not_requested")
    for name, pair in sorted(prints.items()):
        identifier(name)
        fields(pair, {"expected", "observed"})
        for value in pair.values():
            if value is not None and (not isinstance(value, str) or not SHA.fullmatch(value)):
                invalid()
        if None in pair.values():
            status = "unknown"
        else:
            status = "pass" if pair["expected"] == pair["observed"] else "warning"
        record("fingerprint", name, status)
    return findings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot")
    parser.add_argument("--rules", help="Local JSON version intervals from a trusted maintainer")
    args = parser.parse_args()
    try:
        rules = load_document(args.rules) if args.rules else {"schema": 1, "rules": []}
        findings = diagnose(load_document(args.snapshot), rules)
    except (OSError, ValueError, RecursionError) as exc:
        kind = "file" if isinstance(exc,OSError) else "schema"
        if isinstance(exc,UnicodeError): kind="encoding"
        elif isinstance(exc,json.JSONDecodeError): kind="json_syntax"
        elif type(exc) is ValueError and str(exc) in {"size","identifier"}: kind=str(exc)
        print(json.dumps({"error":kind}),file=sys.stderr)
        return 2
    unknown = sum(f["status"] == "unknown" for f in findings)
    inapplicable = sum(f["status"] in {"not_listed","not_requested"} for f in findings)
    pending = sum(f["status"] == "not_assessed" for f in findings)
    warnings = sum(f["status"] == "warning" for f in findings)
    summary = {"not_applicable":inapplicable, "evaluated":len(findings)-unknown-pending-inapplicable, "unknown":unknown,
               "not_assessed":pending, "warnings":warnings}
    print(json.dumps({"schema":1,"tool_version":"0.1.0-rc.5","summary":summary,"findings":findings},indent=2))
    return 1 if warnings else (3 if pending or unknown or not summary["evaluated"] else 0)


if __name__ == "__main__":
    sys.exit(main())
