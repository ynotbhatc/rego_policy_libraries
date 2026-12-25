# METADATA
# title: "Bridge: expose ami_nist_ir7628 under the /v1/data/<framework>/main/compliance_report entrypoint"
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
package ami_nist_ir7628.main

# Framework-key entrypoint bridge. The product addresses every framework by key at
# /v1/data/<key>/main/compliance_report; this package maps the key ami_nist_ir7628 onto
# ami.nist_ir7628.complete. Fail-closed: with no facts the report is non-compliant with an
# explicit finding, and the report object is always defined (never {}).

import data.ami.nist_ir7628.complete as _t
import rego.v1

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

_no_facts_finding := {
	"control": "FAIL-CLOSED",
	"title": "no facts supplied for ami_nist_ir7628 — the assessment could not be evaluated; this is not a passing result",
	"severity": "high",
	"status": "open",
}

default _target_compliant := false

_target_compliant if count(_t.all_violations) == 0

default _target_violations := []

_target_violations := [v | some v in _t.all_violations]

_violations := array.concat(_target_violations, [_no_facts_finding]) if not _facts_supplied

_violations := _target_violations if _facts_supplied

default _assessed_compliant := false

_assessed_compliant if {
	_facts_supplied
	_target_compliant
	count(_violations) == 0
}

# Decision 1 (validation 2026-12-25): compliant only when the whole of Rev 1 is assessed, which it is not (see
# ami.nist_ir7628.complete.families_not_assessed).
default _compliant := false

_compliant if {
	_assessed_compliant
	_t.compliant
}

default _upstream := {}

_upstream := _t.compliance_assessment

# SG.AC (6), SG.AU (6), SG.IA (3), SG.SC (7), SG.CM (5), SG.IR (5) controls across the six family modules: keep in step with the modules.
# The ids are those of NISTIR 7628 Rev 1 Vol. 1 (https://nvlpubs.nist.gov/nistpubs/ir/2014/NIST.IR.7628r1.pdf). Until
# 2026-12-25 most carried the SP 800-53 number with an SG. prefix (SG.AC-2 for account management, which is SG.AC-3
# in Rev 1; SG.IA-7 and SG.IA-8, which do not exist). The FIPS module check of the SG.IA module is SG.SC-12 (Use of NIST
# Approved Cryptography). This is a subset of Rev 1 (32 of its requirements, six of its 19 families).
# Controls are counted per control id, not per finding: one control can carry several findings (the id is the
# text before the first colon), and the no-facts finding stands for none of them. With no facts supplied nothing
# was assessed, so every control is failed and none passed.
_control_ids := {
	"SG.AC-1",
	"SG.AC-3",
	"SG.AC-4",
	"SG.AC-7",
	"SG.AC-12",
	"SG.AC-15",
	"SG.AU-2",
	"SG.AU-4",
	"SG.AU-5",
	"SG.AU-6",
	"SG.AU-9",
	"SG.AU-10",
	"SG.IA-3",
	"SG.IA-4",
	"SG.IA-5",
	"SG.SC-1",
	"SG.SC-7",
	"SG.SC-9",
	"SG.SC-11",
	"SG.SC-12",
	"SG.SC-15",
	"SG.SC-26",
	"SG.CM-2",
	"SG.CM-3",
	"SG.CM-6",
	"SG.CM-7",
	"SG.CM-8",
	"SG.IR-1",
	"SG.IR-3",
	"SG.IR-4",
	"SG.IR-5",
	"SG.IR-7",
}

_finding_ids contains id if {
	some v in _target_violations
	is_string(v)
	id := split(v, ":")[0]
	id in _control_ids
}

_failed_ids := _control_ids if not _facts_supplied

_failed_ids := _finding_ids if _facts_supplied

total_controls := count(_control_ids)

failed_controls := count(_failed_ids)

passed_controls := total_controls - failed_controls

compliance_report := object.union(_upstream, {
	"framework_key": "ami_nist_ir7628",
	"compliant": _compliant,
	"assessed_controls_compliant": _assessed_compliant,
	"assessed_controls": total_controls,
	"standard_total": null,
	"standard_total_source": "not known: the Rev 1 requirements were not counted from the NIST text in this change",
	"violations": _violations,
	"violation_count": count(_violations),
	"failed_controls": failed_controls,
	"passed_controls": passed_controls,
	"total_controls": total_controls,
	"facts_supplied": _facts_supplied,
})

compliant := _compliant

violations := _violations
