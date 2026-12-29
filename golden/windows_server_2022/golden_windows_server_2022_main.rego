# METADATA
# title: "AAC Golden Benchmark, Windows Server 2022 - entry point"
# custom:
#   class: security
#   framework: golden_windows_server_2022
#   source: aac
#   domains: [windows]
#   coverage:
#     checks: 2
#     cited: 1
#     density: orchestrator
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package golden_windows_server_2022.main

# Entry point by framework key: POST /v1/data/golden_windows_server_2022/main/compliance_report. The report is
# data.golden.windows_server_2022.compliance_report behind a fail-closed gate: no facts, or a roll-up that is not loaded, is a
# finding and never an empty or passing report.

import data.golden.windows_server_2022 as bench
import rego.v1

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

default _upstream := {}

_upstream := bench.compliance_report

_gate_findings contains "golden_windows_server_2022: FAIL-CLOSED — no facts supplied; the assessment could not be evaluated. This is not a passing result" if not _facts_supplied

_gate_findings contains "golden_windows_server_2022: FAIL-CLOSED — the roll-up data.golden.windows_server_2022 is not loaded; nothing was assessed" if count(_upstream) == 0

violations := array.concat(sort(_gate_findings), object.get(_upstream, "violations", []))

default compliant := false

compliant if {
	count(violations) == 0
	_upstream.compliant == true
}

_total := object.get(_upstream, "total_controls", 0)

_passed := object.get(_upstream, "passed_controls", 0)

_in_scope := _total - object.get(_upstream, "not_applicable_controls", 0)

# 100 only for a compliant report
default _percentage := 0

_percentage := 100 if compliant

_percentage := min([round((_passed * 100) / _in_scope), 99]) if {
	not compliant
	is_number(_in_scope)
	_in_scope > 0
}

compliance_report := object.union(_upstream, {
	"framework": "golden_windows_server_2022",
	"compliant": compliant,
	"facts_supplied": _facts_supplied,
	"total_controls": _total,
	"compliance_percentage": _percentage,
	"violations": violations,
	"violation_count": count(violations),
})
