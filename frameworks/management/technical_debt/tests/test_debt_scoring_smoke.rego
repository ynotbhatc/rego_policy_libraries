package technical_debt.scoring_test

import rego.v1

# Generated smoke test for frameworks/management/technical_debt/debt_scoring.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_debt_scoring_loads_on_empty_input if {
	m := data.technical_debt.scoring with input as {}
	is_object(m)
}

# A scorer of findings another policy made: it has no verdict, only the debt those findings carry.
test_debt_scoring_reports_no_debt_without_findings if {
	data.technical_debt.scoring.debt_report == {} with input as {}
	data.technical_debt.scoring.total_effort_hours == 0 with input as {}
}

test_debt_scoring_scores_a_finding if {
	facts := {"hostname": "h", "framework": "cis_rhel9", "violations": ["CIS 5.4.1: x"], "debt_age_days": 0}
	r := data.technical_debt.scoring.debt_report with input as facts
	r.total_violations == 1
	r.critical_count == 1
	r.total_effort_hours == 3
	r.by_category.security.item_count == 1
}
