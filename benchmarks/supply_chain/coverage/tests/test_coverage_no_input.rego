package supply_chain.coverage_no_input_test

import rego.v1

import data.supply_chain.coverage

# OPA queried with no input document at all (not {}): the triage report is defined, exactly as on {}.
test_report_defined_without_input_document if {
	e := coverage.report with input as {}
	coverage.report == e
	coverage.report.artifact == "(unnamed)"
	coverage.report.coverage_score == 0
	coverage.report.evaluation_depth == "light"
}
