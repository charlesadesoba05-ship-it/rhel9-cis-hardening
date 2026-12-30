#!/usr/bin/env python3
"""Compare a cis_report JSON file with the results we expect from report_test.yml."""

import json
import sys

EXPECTED = {
    "check": {
        "9.1.1": "would_fix",
        "9.1.2": "pass",
        "9.2.1": "would_fix",
        "9.2.2": "skipped",
        "9.3.1": "review",
        "9.3.2": "pass",
        "9.4.1": "pass",
        "9.4.2": "would_fix",
        "9.5.1": "skipped",
        "9.5.2": "skipped",
        "9.6.1": "skipped",
    },
    "apply": {
        "9.1.1": "fixed",
        "9.1.2": "pass",
        "9.2.1": "fixed",
        "9.2.2": "skipped",
        "9.3.1": "review",
        "9.3.2": "pass",
        "9.4.1": "pass",
        "9.4.2": "fixed",
        "9.5.1": "fixed",
        "9.5.2": "fixed",
        "9.6.1": "skipped",
    },
}


def main():
    if len(sys.argv) != 3 or sys.argv[2] not in EXPECTED:
        print("usage: check_report.py <report.json> check|apply")
        return 2
    with open(sys.argv[1], encoding="utf-8") as handle:
        report = json.load(handle)
    mode = sys.argv[2]
    errors = []
    if report.get("mode") != mode:
        errors.append("mode is %r, expected %r" % (report.get("mode"), mode))
    got = {c["id"]: c["status"] for c in report.get("controls", [])}
    for cid, want in EXPECTED[mode].items():
        if got.get(cid) != want:
            errors.append("%s: got %r, expected %r" % (cid, got.get(cid), want))
    extra = sorted(set(got) - set(EXPECTED[mode]))
    if extra:
        errors.append("unexpected controls in report: %s" % ", ".join(extra))
    review = next((c for c in report["controls"] if c["id"] == "9.3.1"), None)
    if review and "user1" not in json.dumps(review):
        errors.append("9.3.1 should carry the assert message")
    if errors:
        print("FAIL (%s):" % mode)
        for err in errors:
            print("  - " + err)
        return 1
    print("OK: %s report matches (%d controls)" % (mode, len(got)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
