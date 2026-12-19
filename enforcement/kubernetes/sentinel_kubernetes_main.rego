# METADATA
# title: "Bridge: expose sentinel_kubernetes under the /v1/data/<framework>/main/compliance_report entrypoint"
# custom:
#   class: enforcement
#   framework: enforcement_kubernetes
#   source: aac
#   domains: [kubernetes]
#   coverage:
#     checks: 0
#     cited: 0
#     density: gate
#     basis: role
#     tested: false
#     entrypoint: compliance_report
#     guard: n/a
#     as_of: v2.4.2
package sentinel_kubernetes.main

# Framework-key entrypoint bridge. The product addresses every framework by key at
# /v1/data/<key>/main/compliance_report; this package maps the key sentinel_kubernetes onto
# sentinel.kubernetes. Fail-closed: with no facts the report is non-compliant with an
# explicit finding, and the report object is always defined (never {}).

import data.sentinel.kubernetes as _t
import rego.v1

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_finding := {
	"control": "FAIL-CLOSED",
	"title": "no facts supplied for sentinel_kubernetes — the assessment could not be evaluated; this is not a passing result",
	"severity": "high",
	"status": "open",
}

default _target_compliant := false

_target_compliant if _t.compliant == true

default _target_violations := []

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

_upstream := {"framework_key": "sentinel_kubernetes"}

# Control universe for the product's passed = total - failed arithmetic: twenty-one checks in sentinel.kubernetes (coverage stamp).
# Never below the finding count, so a fail-closed run cannot report more failures than controls.
_declared_controls := 21

total_controls := _declared_controls

# A gate that could not read its document (SENTINEL-K8S-000) or was given no facts has assessed nothing: every
# control is failed, none is passed. Otherwise a control is failed once, however many findings it raises.
_control_id(v) := id if {
	is_string(v)
	m := regex.find_all_string_submatch_n(`^SENTINEL-[A-Z0-9]+-[0-9]+`, v, 1)
	count(m) > 0
	id := m[0][0]
}

_control_id(v) := v if not regex.match(`^SENTINEL-[A-Z0-9]+-[0-9]+`, sprintf("%v", [v]))

_unreadable if {
	some v in _violations
	startswith(sprintf("%v", [v]), "SENTINEL-K8S-000")
}

_failed := total_controls if not _facts_supplied

_failed := total_controls if _unreadable

_failed := min([total_controls, count({_control_id(v) | some v in _violations})]) if {
	_facts_supplied
	not _unreadable
}

compliance_report := object.union(_upstream, {
	"framework_key": "sentinel_kubernetes",
	"compliant": _compliant,
	"violations": _violations,
	"violation_count": count(_violations),
	"failed_controls": _failed,
	"passed_controls": total_controls - _failed,
	"total_controls": total_controls,
	"facts_supplied": _facts_supplied,
})

compliant := _compliant

violations := _violations
