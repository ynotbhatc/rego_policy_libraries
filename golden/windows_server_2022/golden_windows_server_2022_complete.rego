# METADATA
# title: "AAC Golden Benchmark, Windows Server 2022 - roll-up"
# custom:
#   class: security
#   framework: golden_windows_server_2022
#   source: aac
#   domains: [windows]
#   coverage:
#     checks: 1
#     cited: 1
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package golden.windows_server_2022

# The golden benchmark for Windows Server 2022: every control module of golden/windows_server_2022, in one report.
# Benchmarks compared: DISA STIG for Windows Server 2022 V2R11, CIS Microsoft Windows Server 2022 Benchmark v5.1.0.
#
# This is the library's own benchmark, organised by NIST SP 800-53 Rev. 5 base control. It is not a DISA or a CIS
# publication, and a pass here is not a STIG or a CIS result (docs/GOLDEN_BENCHMARK.md).
#
# Endpoint: POST /v1/data/golden_windows_server_2022/main/compliance_report (fail-closed gate) or data.golden.windows_server_2022.compliance_report
# Input: the facts of the control modules (each module's header lists its own), and optionally
#   parameters.<name>: a value that replaces a golden default. Every override that is looser than the default, that
#   replaces a text, that cannot be used or that no parameter has the name of is listed in parameter_exceptions.
# Data: data.golden.parameters.windows_server_2022 (golden/parameters/windows_server_2022/data.json) must be loaded beside the policies.
#
# A control module that is not loaded is a finding, never a shorter report.

import data.golden.windows_server_2022.ac_11
import data.golden.windows_server_2022.ac_12
import data.golden.windows_server_2022.ac_17
import data.golden.windows_server_2022.ac_7
import data.golden.windows_server_2022.ac_8
import data.golden.windows_server_2022.au_12
import data.golden.windows_server_2022.cm_7
import data.golden.windows_server_2022.ia_5
import data.golden.windows_server_2022.sc_13
import data.golden.windows_server_2022.sc_8
import rego.v1

CONTROLS := ["AC-7", "AC-8", "AC-11", "AC-12", "AC-17", "AU-12", "CM-7", "IA-5", "SC-8", "SC-13"]

_reports["AC-7"] := ac_7.compliance_report

_reports["AC-8"] := ac_8.compliance_report

_reports["AC-11"] := ac_11.compliance_report

_reports["AC-12"] := ac_12.compliance_report

_reports["AC-17"] := ac_17.compliance_report

_reports["AU-12"] := au_12.compliance_report

_reports["CM-7"] := cm_7.compliance_report

_reports["IA-5"] := ia_5.compliance_report

_reports["SC-8"] := sc_8.compliance_report

_reports["SC-13"] := sc_13.compliance_report

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

default _specs := {}

_specs := data.golden.parameters.windows_server_2022

_not_loaded := [ctl | some ctl in CONTROLS; not ctl in object.keys(_reports)]

_load_findings := [sprintf("%s (golden): FAIL-CLOSED — the control module is not loaded, so the control was not assessed", [ctl]) | some ctl in _not_loaded]

_parameter_findings := ["golden_windows_server_2022: FAIL-CLOSED — the golden parameters are not loaded (data.golden.parameters.windows_server_2022); no check that uses one was decided"] if {
	count(_specs) == 0
} else := []

control_results := [r | some ctl in CONTROLS; some r in _reports[ctl].control_results]

CONTROL_STATUSES := ["pass", "fail", "evidence_missing", "not_attested", "not_applicable"]

control_result_counts := {s: n |
	some s in CONTROL_STATUSES
	n := count([r | some r in control_results; r.status == s])
}

violations := array.concat(
	array.concat(_parameter_findings, _load_findings),
	[v | some ctl in CONTROLS; some v in _reports[ctl].violations],
)

# one line per spine control. `satisfied` says that every golden check of the control passed on this host; it does not
# say that the 800-53 control is met, which also takes policy, process and people.
control_summary[ctl] := row if {
	some ctl, r in _reports
	row := {
		"status": _control_status(r),
		"total_controls": r.total_controls,
		"passed_controls": r.passed_controls,
		"failed_controls": r.failed_controls,
		"not_applicable_controls": r.not_applicable_controls,
	}
}

_control_status(r) := "satisfied" if {
	r.compliant == true
} else := "gap" if {
	some row in r.control_results
	row.status == "fail"
} else := "not_reviewed"

# parameters.<name> that no golden parameter is called: a misspelt override would otherwise be ignored in silence
_unknown_parameters := [{
	"parameter": name,
	"control": null,
	"relation": "unknown",
	"golden": null,
	"given": input.parameters[name],
	"in_force": null,
	"message": sprintf("parameter %s: no golden parameter has this name; the override has no effect", [name]),
} |
	is_object(input.parameters)
	some name in sort(object.keys(input.parameters))
	count(_specs) > 0
	not name in object.keys(_specs)
]

parameter_exceptions := array.concat([e | some ctl in CONTROLS; some e in _reports[ctl].parameter_exceptions], _unknown_parameters)

parameters := {name: p | some r in _reports; some name, p in r.parameters}

# golden: every check ran at the golden default or stricter. tailored: at least one override is in parameter_exceptions,
# so the result is the adopting organisation's own standard and is to be read with that list.
baseline := "golden" if {
	count(parameter_exceptions) == 0
} else := "tailored"

default compliant := false

compliant if {
	_facts_supplied
	count(_not_loaded) == 0
	count(violations) == 0
	count(control_results) > 0
	every r in control_results { r.status in {"pass", "not_applicable"} }
}

compliance_report := {
	"framework": "golden_windows_server_2022",
	"benchmark": "AAC Golden Benchmark for Windows Server 2022",
	"platform": "windows_server_2022",
	"compared_benchmarks": ["DISA STIG for Windows Server 2022 V2R11", "CIS Microsoft Windows Server 2022 Benchmark v5.1.0"],
	"baseline": baseline,
	"compliant": compliant,
	"facts_supplied": _facts_supplied,
	"total_controls": count(control_results),
	"passed_controls": control_result_counts.pass,
	"failed_controls": control_result_counts.fail + control_result_counts.evidence_missing,
	"not_applicable_controls": control_result_counts.not_applicable,
	"violations": violations,
	"violation_count": count(violations),
	"control_results": control_results,
	"control_result_counts": control_result_counts,
	"control_summary": control_summary,
	"parameters": parameters,
	"parameter_exceptions": parameter_exceptions,
}
