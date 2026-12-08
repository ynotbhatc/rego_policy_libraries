#!/usr/bin/env bash
# Proves the sample still evaluates the way examples/stig_rhel9/README.md says it does.
#   bash examples/stig_rhel9/check.sh   (run from anywhere; needs opa and python3; exits non-zero on any drift)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
opa eval -d "$root/benchmarks/stig/rhel_9" -i "$here/facts.json" -f json 'data.stig.rhel_9.main.compliance_report' |
python3 -c '
import json, sys

EXPECTED_TOTAL = 445
EXPECTED_OPEN = {
    "RHEL-09-211015": "CAT II",
    "RHEL-09-215025": "CAT II",
    "RHEL-09-291020": "CAT II",
    "RHEL-09-412065": "CAT II",
    "RHEL-09-431010": "CAT I",
    "RHEL-09-671010": "CAT I",
}

result = json.load(sys.stdin).get("result")
if not result:
    sys.exit("FAIL: compliance_report is undefined")
r = result[0]["expressions"][0]["value"]
findings = r.get("open_findings", [])
statuses = {}
for row in r.get("rule_results", []):
    statuses[row["status"]] = statuses.get(row["status"], 0) + 1
problems = []
def expect(label, got, want):
    if got != want:
        problems.append(f"{label}: got {got!r}, expected {want!r}")
expect("compliant", r.get("compliant"), False)
expect("facts_supplied", r.get("facts_supplied"), True)
expect("total_controls", r.get("total_controls"), EXPECTED_TOTAL)
expect("failed_controls", r.get("failed_controls"), len(EXPECTED_OPEN))
expect("passed_controls", r.get("passed_controls"), EXPECTED_TOTAL - len(EXPECTED_OPEN))
expect("rule statuses", statuses, {"Not_a_Finding": 435, "Not_Applicable": 4, "Open": 6})
expect("open findings", {f["stig_id"]: f["severity"] for f in findings}, EXPECTED_OPEN)
expect("evidence-missing findings", [f["stig_id"] for f in findings if "evidence missing" in f["detail"]], [])
if problems:
    sys.exit("FAIL: examples/stig_rhel9/facts.json no longer gives the documented result\n  " + "\n  ".join(problems))
print("ok: compliant=false, %d of %d rules open (2 CAT I, 4 CAT II), no evidence missing" % (r["failed_controls"], r["total_controls"]))
'
