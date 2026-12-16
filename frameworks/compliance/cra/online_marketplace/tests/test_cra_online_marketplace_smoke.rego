package cra.online_marketplace_test

import rego.v1

# Generated smoke test for frameworks/compliance/cra/online_marketplace/cra_online_marketplace.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_cra_online_marketplace_loads_on_empty_input if {
	m := data.cra.online_marketplace with input as {}
	is_object(m)
}

test_cra_online_marketplace_report_wellformed_on_empty_input if {
	report := data.cra.online_marketplace.compliance_report with input as {}
	is_object(report)
	count(report) > 0
}

# Review 2026-12-16 (defect 10): this module holds good-practice checks only. `violation` is empty and `compliant`
# is the regulation's verdict, which no marketplace finding can change; the rules that asserted
# `compliant == false` and `count(violation) > 0` on empty input are replaced by the verdict the module does
# give on empty input, `good_practice_met`, which fails closed.
test_cra_online_marketplace_good_practice_fails_closed_on_empty_input if {
	data.cra.online_marketplace.compliance_report.good_practice_met == false with input as {}
	data.cra.online_marketplace.good_practice_met == false with input as {}
	count(data.cra.online_marketplace.good_practice_applicability) > 0 with input as {}
}

test_cra_online_marketplace_has_no_violation_on_empty_input if {
	count(data.cra.online_marketplace.violation) == 0 with input as {}
	data.cra.online_marketplace.compliance_report.controls_evaluated == 0 with input as {}
}
