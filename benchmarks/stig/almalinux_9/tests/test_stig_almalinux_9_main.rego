package stig.almalinux_9.main_test

import data.stig.almalinux_9
import data.stig.almalinux_9.main
import rego.v1

# The uniform key set every stig.<platform>.main.compliance_report emits.
expected_keys := {
	"rule_results",
	"control_results",
	"control_result_counts",
	"total_controls",
	"open_findings",
	"passed_controls",
	"failed_controls",
	"compliant",
	"compliance_percentage",
	"violations",
	"violation_count",
	"facts_supplied",
	"assessed_controls",
	"standard_total",
}

# Phase 1 contract smoke test: the live orchestrator endpoint
# (data.stig.almalinux_9.main.compliance_report) must return a well-formed
# object on empty input, never collapse to undefined or {}.
test_report_wellformed_on_empty_input if {
	report := main.compliance_report with input as {}
	is_object(report)
	count(report) > 0
	is_boolean(report.compliant)
	object.keys(report) == expected_keys
}

# total_controls is derived from the module finding arrays, not hard-coded,
# and every one of the 9 AlmaLinux OS 9 modules contributes to it.
test_total_controls_derived_from_modules if {
	report := main.compliance_report with input as {}
	report.total_controls == count(almalinux_9.all_findings)
	report.total_controls > 0
}

# No facts => fully non-compliant with a zero score: never a partial pass.
test_fails_closed_on_empty_input if {
	report := main.compliance_report with input as {}
	report.compliant == false
	report.facts_supplied == false
	report.compliance_percentage == 0
	report.passed_controls == 0
	report.failed_controls == report.total_controls
	report.violation_count > 0
}

test_no_facts_finding_is_explicit if {
	report := main.compliance_report with input as {}
	some f in report.violations
	contains(f.rule_title, "FAIL-CLOSED: no facts supplied for stig.almalinux_9")
}

# The gate must be transparent once real facts arrive: a genuine assessment
# must still score normally, not stay pinned at zero.
test_gate_transparent_when_facts_supplied if {
	report := main.compliance_report with input as {"sshd_runtime": {"usepam": "yes", "permitrootlogin": "no"}}
	report.facts_supplied == true
	report.compliance_percentage > 0
	report.passed_controls > 0
	not contains(concat(" ", [f.rule_title | some f in report.violations]), "FAIL-CLOSED")
}

# Seeded violation: PermitRootLogin yes must surface ALMA-09-034780
# as an Open CAT II finding in the aggregated violations.
test_seeded_violation_surfaces_in_report if {
	report := main.compliance_report with input as {"sshd_runtime": {"permitrootlogin": "yes"}}
	report.facts_supplied == true
	report.compliant == false
	some f in report.violations
	f.stig_id == "ALMA-09-034780"
	f.vuln_id == "V-269376"
	f.severity == "CAT II"
	f.status == "Open"
}

# One Open finding among 393 controls is 99.75 %: the score must not round up to 100 (it did, so every badly typed
# fact that opened one rule still read as a full score).
test_one_open_rule_scores_99_not_100 if {
	g := data.stig.almalinux_9.green_test.green_fixture
	report := main.compliance_report with input as object.union(g, {"password_policy": {"maxdays": "180"}})
	report.compliant == false
	report.failed_controls == 1
	report.compliance_percentage == 99
}

test_green_fixture_scores_100 if {
	report := main.compliance_report with input as data.stig.almalinux_9.green_test.green_fixture
	report.failed_controls == 0
	report.compliance_percentage == 100

	# 393 of the 439 rules are implemented: not compliant until the whole release is assessed (decision 1)
	report.compliant == false
}
