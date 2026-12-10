# METADATA
# title: "The post-quantum readiness lane of the 800-53 spine"
# custom:
#   class: compliance
#   framework: crosswalk
#   source: aac
#   domains: [crosswalk, security-controls]
#   coverage:
#     checks: 0
#     cited: 0
#     density: overlay
#     basis: role
#     tested: true
#     entrypoint: report
#     guard: n/a
#     as_of: v2.6.0
package crosswalk.pqc_readiness

import rego.v1

# The post-quantum readiness lane of the 800-53 spine.
#
# pqc.main assesses how far a system has moved to quantum-resistant cryptography. Its findings concern what the
# 800-53 cryptographic and inventory controls protect (SC-8, SC-12, SC-13, SC-28, CM-8 and others), so a framework
# report that inherits those controls can show the finding beside them. This module does that, in a lane of its
# own:
#
#   - It never changes a control's verdict. SP 800-53 Rev. 5 does not require post-quantum algorithms: a system
#     can meet SC-13 in full and hold only quantum-vulnerable algorithms. The federal obligation comes from
#     OMB M-26-15 and EO 14412, which pqc.main cites, not from the control. So the statuses here are
#     "ready" and "not_ready", never "satisfied" and "gap", and the report says `affects_control_verdict: false`.
#   - crosswalk.correlation and crosswalk.framework_overlay never read the map this module uses; their output is
#     unchanged by it. A PQC report in input.reports is this lane's and is not counted there as unreadable.
#   - The direction is one way. A benchmark result never counts towards post-quantum readiness: the STIG rules on
#     SC-13 and SC-8 check for FIPS-validated or approved algorithms, which may be classical: passing them says
#     nothing about post-quantum readiness.
#
# The map (data.crosswalk.editorial_800_53.maps.pqc_readiness) has two steps. NIST CSWP 48 (initial public draft)
# states which 800-53 controls each capability of the NCCoE Migration to PQC project supports. Which capability
# a control of pqc.main belongs to is this library's assignment. The report carries the map's status and basis.
#
# Input: input.reports, the list crosswalk.correlation takes. A report is read here when its `benchmark` is the
# one pqc.main.compliance_report returns and it carries `evaluated_control_ids` and `failed_control_ids` (lists
# of strings), which that report does. Collected with the Ansible PQC collectors of the caller, or a CBOM.
#
# Status of a pqc.main control -> spine row:
#   evaluated and failed      -> Open
#   evaluated and not failed  -> Not_a_Finding
#   not evaluated             -> no row (outside the profile the assessment chose)
# A control of 800-53 is then:
#   not_ready     at least one pqc.main control that speaks to it failed
#   ready         every pqc.main control that speaks to it was evaluated in this assessment and none failed
#   (absent)      no evaluated pqc.main control speaks to it

import data.crosswalk.correlation
import data.crosswalk.framework_overlay

_key := "pqc_readiness"

default _spec := {}

_spec := data.crosswalk.editorial_800_53.maps[_key]

_benchmark := object.get(_spec, "benchmark", "Post-Quantum Cryptography Readiness")

_by_control := object.get(_spec, "by_control", {})

# pqc.main control id -> 800-53 controls
_control_map[id] := row.controls if {
	some id, row in _by_control
}

_pqc_reports := [rep |
	some rep in input.reports
	rep.benchmark == _benchmark
]

_strings(xs) if {
	is_array(xs)
	every x in xs {
		is_string(x)
	}
}

_readable(rep) if {
	_strings(rep.evaluated_control_ids)
	_strings(rep.failed_control_ids)
	count(rep.evaluated_control_ids) > 0
}

_readable_reports := [rep | some rep in _pqc_reports; _readable(rep)]

# A PQC report that names no evaluated control, or whose lists are not lists of strings, says nothing that can be
# placed on a control. It is counted and reported; it is never read as "nothing failed".
unreadable_reports := count(_pqc_reports) - count(_readable_reports)

default evidence_supplied := false

evidence_supplied if count(_readable_reports) > 0

# A failed id that is not among the evaluated ids is still a failure (fail closed).
_failed(rep) := {id | some id in rep.failed_control_ids}

_evaluated(rep) := {id | some id in rep.evaluated_control_ids} | _failed(rep)

_row_status(rep, id) := "Open" if {
	id in _failed(rep)
} else := "Not_a_Finding"

_rule_results := [{"rule": id, "status": _row_status(rep, id)} |
	some rep in _readable_reports
	some id in _evaluated(rep)
]

_spine_input := {"reports": [{"rule_results": _rule_results}]}

_translate := {"satisfied": "ready", "gap": "not_ready", "not_reviewed": "not_reviewed"}

_spine_status := cs if {
	cs := correlation.control_status with input as _spine_input
		with data.crosswalk.stig_800_53 as {"map": _control_map}
}

# An 800-53 control whose spine status has no translation is not ready (fail closed).
control_readiness[ctrl] := object.get(_translate, st, "not_ready") if {
	evidence_supplied
	some ctrl, st in _spine_status
}

# The frameworks that inherit from 800-53, read from this lane's rows. The framework maps are publisher maps; the
# step under them is the map described above. The overlay's result is restated in this lane's words: a framework
# requirement is "ready" or "not ready", never satisfied or a gap, and the requirements no pqc.main control
# reaches are counted, not listed.
default _overlay := {}

_overlay := cov if {
	evidence_supplied
	cov := framework_overlay.coverage with input as _spine_input
		with data.crosswalk.stig_800_53 as {"map": _control_map}
}

framework_readiness[fw] := {
	"requirements_total": object.get(cov, "controls_total", 0),
	"requirements_reached": count(ready) + count(not_ready),
	"requirements_ready": ready,
	"requirements_not_ready": not_ready,
} if {
	some fw, cov in _overlay
	ready := object.get(cov, "satisfied", [])
	not_ready := object.get(cov, "gaps", [])
}

# What each control's result rests on: the pqc.main controls that speak to it, with the NCCoE capability.
pqc_controls_by_control[ctrl] contains {"pqc_control": id, "capability": row.component} if {
	some id, row in _by_control
	some ctrl in row.controls
}

# The failed pqc.main controls behind each control that is not ready.
failed_pqc_controls_by_control[ctrl] contains id if {
	some rep in _readable_reports
	some id in _failed(rep)
	some ctrl in object.get(_control_map, id, [])
}

# Evaluated controls of pqc.main that the map places on no 800-53 control. Those the map lists under not_mapped
# are stated with their reason; any other is a control the map does not know, which is reported, never dropped.
_not_mapped := object.get(_spec, "not_mapped", {})

unmapped_controls := {id |
	some rep in _readable_reports
	some id in _evaluated(rep)
	count(object.get(_control_map, id, [])) == 0
	not id in object.keys(_not_mapped)
}

not_mapped_by_design := {id: reason |
	some rep in _readable_reports
	some id in _evaluated(rep)
	reason := _not_mapped[id]
}

_count(st) := count([c | some c, s in control_readiness; s == st])

map_info := {
	"key": _key,
	"status": object.get(_spec, "status", "missing"),
	"basis": object.get(_spec, "basis", ""),
	"sources": object.get(_spec, "sources", []),
}

default map_loaded := false

map_loaded if count(_by_control) > 0

summary := {
	"controls_reached": count(control_readiness),
	"controls_ready": _count("ready"),
	"controls_not_ready": _count("not_ready"),
	"pqc_controls_supplied": count(_rule_results),
	"pqc_controls_failed": count([r | some r in _rule_results; r.status == "Open"]),
	"unreadable_reports": unreadable_reports,
}

report := {
	"lane": "pqc_readiness",
	"affects_control_verdict": false,
	"benchmark": _benchmark,
	"map": map_info,
	"map_loaded": map_loaded,
	"evidence_supplied": evidence_supplied,
	"systems_reported": count(_readable_reports),
	"control_readiness": control_readiness,
	"pqc_controls_by_control": pqc_controls_by_control,
	"failed_pqc_controls_by_control": failed_pqc_controls_by_control,
	"summary": summary,
	"unmapped_controls": unmapped_controls,
	"not_mapped_by_design": not_mapped_by_design,
	"framework_readiness": framework_readiness,
	"note": "Post-quantum readiness lane: it says whether what an 800-53 control protects is ready for the move to quantum-resistant cryptography. It is not the control's verdict: SP 800-53 Rev. 5 does not require post-quantum algorithms. Report it beside the publisher lane (crosswalk.correlation), never merged into it. Which capability a pqc.main control belongs to is this library's assignment; the capability to control step is NIST CSWP 48 (initial public draft).",
}
