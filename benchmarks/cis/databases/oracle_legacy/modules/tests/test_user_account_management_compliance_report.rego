package cis_oracle.user_account_management_compliance_report_test

import rego.v1

import data.cis_oracle.user_account_management as c

# compliance_report is the entrypoint name every module exposes; `report` stays, and compliance_report is `report`
# plus numeric control counts (audit 2026-12-14, entrypoint name).

test_compliance_report_defined_and_fails_closed_on_empty_input if {
	r := c.compliance_report with input as {}
	r.compliant == false
	count(r.violations) > 0
	is_number(r.total_controls)
	r.total_controls == 6
	r.failed_controls == r.total_controls
	r.passed_controls == 0
}

test_compliance_report_defined_without_input_document if {
	c.compliance_report.compliant == false
	is_number(c.compliance_report.total_controls)
	c.compliance_report.failed_controls == c.compliance_report.total_controls
}

test_compliance_report_keeps_report if {
	r := c.compliance_report with input as {}
	old := c.report with input as {}
	every k, v in old {
		r[k] == v
	}
}

# Facts supplied but none that satisfies a check: the failed controls are the ids the findings carry, each one a
# declared id, and never zero while the report is not compliant.
test_compliance_report_counts_with_facts if {
	r := c.compliance_report with input as {"unrelated_fact": true}
	r.compliant == false
	r.failed_controls > 0
	r.failed_controls <= r.total_controls
	r.passed_controls == r.total_controls - r.failed_controls
	ids := c._failed_ids with input as {"unrelated_fact": true}
	count(ids) == r.failed_controls
	every id in ids {
		id in c._control_ids
	}
}

# Every finding carries a recommendation id, so none is left out of the failed count.
test_every_finding_carries_a_declared_id if {
	vs := c.violations with input as {"unrelated_fact": true}
	every v in vs {
		some id in c._control_ids
		startswith(v, sprintf("CIS %s:", [id]))
	}
}

test_compliance_report_zero_failed_when_compliant if {
	r := c.compliance_report with input as {"some_fact": true} with c.violations as [] with c.compliant as true
	r.failed_controls == 0
	r.passed_controls == r.total_controls
}

test_compliance_report_one_failed_when_finding_has_no_id if {
	r := c.compliance_report with input as {"some_fact": true} with c.violations as ["a finding without an id"] with c.compliant as false
	r.failed_controls == 1
}
