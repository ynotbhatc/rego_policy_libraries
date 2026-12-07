# METADATA
# title: "The editorial lane of the 800-53 spine"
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
#     tested: false
#     entrypoint: report
#     guard: n/a
#     as_of: v2.5.0
package crosswalk.editorial

import rego.v1

# The editorial lane of the 800-53 spine.
#
# crosswalk.correlation reads maps a publisher issued (DISA's CCI list, NIST's own references). Some benchmarks
# have no publisher map to 800-53: SAP issues none for the Security Baseline Template. This module puts such a
# benchmark on the spine through a map the library wrote itself (data.crosswalk.editorial_800_53), and keeps the
# result in its own lane:
#
#   - correlation.rego and framework_overlay.rego never read the editorial data; their output is unchanged by it.
#   - everything this module returns carries "lane": "editorial" and the map's basis.
#   - the combination rule is the publisher lane's own (this module calls crosswalk.correlation with the editorial
#     map in place of the STIG map): one gap among a control's checks is a gap; "satisfied" needs a passing check
#     and no gap and nothing unreviewed; a control no supplied check reaches is not evaluated.
#
# Input: input.reports, the same list crosswalk.correlation takes. A report is read here when its `benchmark` is
# the SAP ABAP Baseline's and it carries `results` ({<SAP check id>: "compliant" | "violation" | "not_assessable"
# | "out_of_profile"}), which is what sap_abap_baseline.main.compliance_report returns. Collected with
# community.sap_libs / ansible.builtin.command on the SAP host (see benchmarks/sap/abap/README.md).
#
# Status translation (SAP check -> spine row):
#   violation       -> Open
#   compliant       -> Not_a_Finding
#   not_assessable  -> Not_Reviewed   (the check exists; no fact was read for it, so the control cannot read satisfied)
#   out_of_profile  -> no row         (outside the profile the assessment chose; counted under out_of_profile_checks)
#   anything else   -> Open           (fail closed)

import data.crosswalk.correlation
import data.crosswalk.framework_overlay
import data.sap_abap_baseline.registry

_key := "sap_abap_baseline"

default _spec := {}

_spec := data.crosswalk.editorial_800_53.maps[_key]

_by_requirement := object.get(_spec, "by_requirement", {})

# SAP check id -> 800-53 controls: the registry's check -> requirement, then the editorial requirement -> controls.
_check_map[id] := ctls if {
	some id, c in registry.checks
	ctls := _by_requirement[c.requirement]
}

_sap_reports := [rep |
	some rep in input.reports
	rep.benchmark == registry.benchmark
	is_object(rep.results)
]

default evidence_supplied := false

evidence_supplied if count(_sap_reports) > 0

_translate := {"violation": "Open", "compliant": "Not_a_Finding", "not_assessable": "Not_Reviewed"}

_row_status(s) := _translate[s] if {
	s in object.keys(_translate)
} else := "Open"

_rule_results := [{"rule": id, "status": _row_status(s)} |
	some rep in _sap_reports
	some id, s in rep.results
	s != "out_of_profile"
]

_spine_input := {"reports": [{"rule_results": _rule_results}]}

control_status := cs if {
	cs := correlation.control_status with input as _spine_input
		with data.crosswalk.stig_800_53 as {"map": _check_map}
}

# The frameworks that inherit from 800-53 (NIST's and the other publishers' maps), read from the editorial lane's
# control status. The framework maps are publisher maps; the SAP -> 800-53 step under them is editorial.
framework_coverage := cov if {
	cov := framework_overlay.coverage with input as _spine_input
		with data.crosswalk.stig_800_53 as {"map": _check_map}
}

# Requirements behind each control, so a reader can see what the verdict rests on.
requirements_by_control[ctrl] contains req if {
	some req, ctls in _by_requirement
	some ctrl in ctls
}

# Registry requirements the editorial map has no row for, and supplied check ids the registry does not know.
# Either one means a result that reached this module speaks to no control; both are reported, never dropped.
unmapped_requirements := {c.requirement |
	some _, c in registry.checks
	count(object.get(_by_requirement, c.requirement, [])) == 0
}

unknown_checks := {id |
	some rep in _sap_reports
	some id, _ in rep.results
	count(object.get(registry.checks, id, {})) == 0
}

out_of_profile_checks := count([id |
	some rep in _sap_reports
	some id, s in rep.results
	s == "out_of_profile"
])

_count(st) := count([c | some c, s in control_status; s == st])

map_info := {
	"key": _key,
	"status": object.get(_spec, "status", "missing"),
	"basis": object.get(_spec, "basis", ""),
	"sources": object.get(_spec, "sources", []),
}

summary := {
	"controls_evaluated": count(control_status),
	"controls_satisfied": _count("satisfied"),
	"controls_with_gaps": _count("gap"),
	"controls_not_reviewed": _count("not_reviewed"),
	"checks_supplied": count(_rule_results),
	"out_of_profile_checks": out_of_profile_checks,
}

report := {
	"lane": "editorial",
	"benchmark": registry.benchmark,
	"map": map_info,
	"evidence_supplied": evidence_supplied,
	"systems_reported": count(_sap_reports),
	"control_status": control_status,
	"requirements_by_control": requirements_by_control,
	"summary": summary,
	"unmapped_requirements": unmapped_requirements,
	"unknown_checks": unknown_checks,
	"framework_coverage": framework_coverage,
	"note": "Editorial lane: the SAP requirement to 800-53 assignment is this library's reading, not a publisher's. Report it beside the publisher lane (crosswalk.correlation), never merged into it.",
}
