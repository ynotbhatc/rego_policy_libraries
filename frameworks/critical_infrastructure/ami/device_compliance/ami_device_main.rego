# METADATA
# title: "Bridge: expose ami_device under the /v1/data/<framework>/main/compliance_report entrypoint"
# custom:
#   class: ot
#   framework: ami
#   source: nist
#   domains: [ot, energy, smart-grid]
#   coverage:
#     checks: 0
#     cited: 0
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package ami_device.main

# Framework-key entrypoint bridge. The product addresses every framework by key at
# /v1/data/<key>/main/compliance_report; this package maps the key ami_device onto
# ami.device.compliance. Fail-closed: with no facts the report is non-compliant with an
# explicit finding, and the report object is always defined (never {}).

import data.ami.device.compliance as _t
import rego.v1

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_finding := {
	"control": "FAIL-CLOSED",
	"title": "no facts supplied for ami_device — the assessment could not be evaluated; this is not a passing result",
	"severity": "high",
	"status": "open",
}

default _target_compliant := false

_target_compliant if _t.compliant == true

default _target_violations := []

# The module publishes its findings as all_violations (per-device messages
# flattened); it has no `violations` rule, so reading that dropped every
# device finding and a tampered meter reported compliant=false with 0 violations.
_target_violations := [v | some v in _t.all_violations]

_violations := array.concat(_target_violations, [_no_facts_finding]) if not _facts_supplied

_violations := _target_violations if _facts_supplied

default _compliant := false

_compliant if {
	_facts_supplied
	_target_compliant
	count(_violations) == 0
}

default _upstream := {}

_upstream := _t.compliance_report

# Checks evaluated per device: firmware (4), certificate (3), key management
# (2), communications (3), tamper and secure boot (4). Keep in step with the
# module. One control set per device assessed, one set when nothing was, and
# never fewer controls than findings: the store derives passed = total - failed.
_controls_per_device := object.get(_upstream, "checks_per_device", 16)

_devices := object.get(_upstream, "total_devices", 0)

total_controls := max([_controls_per_device * max([_devices, 1]), count(_violations)])

# A check passes only on the evidence its device reported (the module counts them per device); with no device list
# nothing was assessed and every check counts as failed. The finding count is the floor of the failed count.
_passed := min([object.get(_upstream, "passed_checks", 0), total_controls - min([total_controls, count(_violations)])])

_failed := total_controls - _passed

compliance_report := object.union(_upstream, {
	"framework_key": "ami_device",
	"compliant": _compliant,
	"violations": _violations,
	"violation_count": count(_violations),
	"failed_controls": _failed,
	"passed_controls": _passed,
	"total_controls": total_controls,
	"facts_supplied": _facts_supplied,
})

compliant := _compliant

violations := _violations
