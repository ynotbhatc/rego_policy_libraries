# Framework-key entrypoint alias with the fail-closed gate (pattern from
# stig_kubernetes_main.rego / rego PR #52 lineage): an empty input must
# report fully non-compliant with an explicit finding, never a pass.

# METADATA
# title: "Ubuntu 22.04 LTS must implement NIST FIPS-validated cryptography to protect classified information and for the following: To provision digital signatures, to generate cryptographic hashes, and to protect unclassified inf — framework-key entrypoint alias (fail-closed)"
# custom:
#   class: security
#   framework: stig_ubuntu_22_04
#   source: disa
#   domains: [linux, ubuntu]
#   coverage:
#     checks: 0
#     cited: 0
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package stig.ubuntu_22_04.main

import data.stig.ubuntu_22_04
import rego.v1

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_finding := {
	"rule_title": "FAIL-CLOSED: no facts supplied for stig.ubuntu_22_04 — the assessment could not be evaluated. This is NOT a passing result; check that fact collection ran and produced input.",
	"severity": "CAT I",
	"status": "Open",
}

_upstream := ubuntu_22_04.compliance_report

_total_controls := _upstream.total_controls

_upstream_open := [f | some f in _upstream.open_findings]

_open_findings := array.concat(_upstream_open, [_no_facts_finding]) if not _facts_supplied

_open_findings := _upstream_open if _facts_supplied

_failed := _total_controls if not _facts_supplied

_failed := count(_upstream_open) if _facts_supplied

_passed := 0 if not _facts_supplied

_passed := max([0, _total_controls - _failed]) if _facts_supplied

default _percentage := 0

# 100 only when every control passed: round() would report e.g. 392 of 393 controls (99.75 %) as 100
# next to compliant == false, so a partial pass is at most 99.
_percentage := 100 if {
	is_number(_total_controls)
	_total_controls > 0
	_passed == _total_controls
}

_percentage := min([round((_passed * 100) / _total_controls), 99]) if {
	is_number(_total_controls)
	_total_controls > 0
	_passed < _total_controls
}

default _compliant := false

_compliant if {
	_facts_supplied
	count(_open_findings) == 0
	_upstream.compliant == true
}

compliance_report := object.union(_upstream, {
	"compliant": _compliant,
	"passed_controls": _passed,
	"failed_controls": _failed,
	"compliance_percentage": _percentage,
	"open_findings": _open_findings,
	"violations": _open_findings,
	"violation_count": count(_open_findings),
	"facts_supplied": _facts_supplied,
})

compliant := _compliant

violations := _open_findings
