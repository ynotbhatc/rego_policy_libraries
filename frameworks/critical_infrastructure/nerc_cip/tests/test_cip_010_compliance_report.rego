package nerc_cip.cip_010_compliance_report_test

import rego.v1

import data.nerc_cip.cip_010 as c

# compliance_report is the entrypoint name every module exposes; `report` stays, and compliance_report is `report`
# plus numeric control counts (audit 2026-12-14, entrypoint name).

test_compliance_report_defined_and_fails_closed_on_empty_input if {
	r := c.compliance_report with input as {}
	r.compliant == false
	count(r.violations) > 0
	is_number(r.total_controls)
	r.total_controls > 0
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
	r.total_controls == count([k | some k, _ in old.requirements; not contains(k, "advisory")])
}

# Facts supplied but nothing that satisfies a requirement: failed controls are the requirement checks that are not
# true, never zero while the report is not compliant.
test_compliance_report_counts_with_facts if {
	r := c.compliance_report with input as {"unrelated_fact": true}
	r.compliant == false
	r.failed_controls > 0
	r.failed_controls <= r.total_controls
	r.passed_controls == r.total_controls - r.failed_controls
}

# The count rules alone, on a stand-in report: every requirement met and compliant is zero failed; every
# requirement met but not compliant (a per-item finding) is one failed, never zero.
_stub := {"compliant": true, "requirements": {"a": true, "b": true}, "violations": set(), "violation_count": 0}

test_compliance_report_zero_failed_when_compliant if {
	r := c.compliance_report with input as {"some_fact": true} with c.report as _stub with c.compliant as true
	r.total_controls == 2
	r.failed_controls == 0
	r.passed_controls == 2
}

test_compliance_report_one_failed_when_not_compliant_with_requirements_met if {
	r := c.compliance_report with input as {"some_fact": true} with c.report as _stub with c.compliant as false
	r.failed_controls == 1
	r.passed_controls == 1
}

# CIP-010 reports one advisory entry (R3 authenticated scanning, "where possible"): it does not feed `compliant`,
# so it is not a control and a false value there is not a failed control.
test_advisory_requirement_is_not_a_control if {
	old := c.report with input as {}
	"R3_advisory_authenticated_scanning" in object.keys(old.requirements)
	r := c.compliance_report with input as {}
	r.total_controls == count(old.requirements) - 1
	stub := {"compliant": true, "requirements": {"R1_a": true, "R3_advisory_x": false}, "violations": set(), "violation_count": 0}
	s := c.compliance_report with input as {"some_fact": true} with c.report as stub with c.compliant as true
	s.total_controls == 1
	s.failed_controls == 0
}
