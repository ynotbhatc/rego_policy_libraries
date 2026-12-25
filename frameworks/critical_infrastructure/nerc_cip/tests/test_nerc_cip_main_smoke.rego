package nerc_cip_main_test

import rego.v1

# Generated smoke test for frameworks/critical_infrastructure/nerc_cip/nerc_cip_main.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_nerc_cip_main_loads_on_empty_input if {
	m := data.nerc_cip_main with input as {}
	is_object(m)
}

test_nerc_cip_main_report_wellformed_on_empty_input if {
	report := data.nerc_cip_main.report with input as {}
	is_object(report)
	count(report) > 0
}

test_nerc_cip_main_fail_closed_on_empty_input if {
	report := data.nerc_cip_main.report with input as {}
	not object.get(report, "compliant", false) == true
}

# Every standard that is not met has a finding in all_violations, also on empty input (each standard is then not
# assessed, and that is a finding, not a pass).
test_every_standard_has_a_finding_on_empty_input if {
	v := data.nerc_cip_main.all_violations with input as {}
	{f.standard | some f in v} == {sprintf("CIP-%03d", [n]) | some n in numbers.range(2, 15)}
}

test_noncompliant_never_has_empty_violations if {
	not data.nerc_cip_main.nerc_cip_compliant with input as {}
	count(data.nerc_cip_main.all_violations) > 0 with input as {}
	r := data.nerc_cip.main.compliance_report with input as {"bes_cyber_systems": []}
	r.compliant == false
	r.violation_count > 0
	r.failed_controls <= r.total_controls
}

# The control universe is the 14 CIP standards (round 3; it was 48, the rule count, raised to the finding count).
test_declared_controls_cover_the_no_facts_findings if {
	r := data.nerc_cip.main.compliance_report with input as {"bes_cyber_systems": []}
	r.total_controls == 14
	r.failed_controls <= r.total_controls
	(r.passed_controls + r.failed_controls) + r.not_applicable_controls == r.total_controls
}
