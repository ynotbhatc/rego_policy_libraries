# data.cmmc.compliance_report is the library's standard entrypoint name for the CMMC report (audit 2026-12-14,
# finding L3). It is the same object as cmmc_compliance_report on every input: passing, failing and empty.
package cmmc_compliance_report_entrypoint_test

import rego.v1

import data.cmmc
import data.cmmc_level_2_pass_test.level_2_facts

test_compliance_report_is_the_cmmc_report_on_a_passing_level_2_input if {
	r := cmmc.compliance_report with input as level_2_facts
	r == cmmc.cmmc_compliance_report with input as level_2_facts
	r.compliant == true
	r.total_violations == 0
}

test_compliance_report_fails_with_the_cmmc_report_when_a_practice_fails if {
	inp := json.patch(level_2_facts, [{"op": "replace", "path": "/access_controls/least_privilege_enforced", "value": false}])
	r := cmmc.compliance_report with input as inp
	r == cmmc.cmmc_compliance_report with input as inp
	r.compliant == false
	r.total_violations > 0
}

test_compliance_report_is_defined_and_fails_closed_on_empty_input if {
	r := cmmc.compliance_report with input as {}
	is_object(r)
	r == cmmc.cmmc_compliance_report with input as {}
	r.compliant == false
	r.total_violations > 0
}
