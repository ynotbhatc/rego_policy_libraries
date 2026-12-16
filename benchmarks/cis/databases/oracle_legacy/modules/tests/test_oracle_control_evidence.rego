package cis_oracle.control_evidence_test

import rego.v1

import data.cis_oracle.database_parameters as dp
import data.cis_oracle.installation_patches as ip
import data.cis_oracle.listener_configuration as lc
import data.cis_oracle.user_account_management as uam

# Verification of 2026-12-16 (items 3 and 4). A control is passed only when its own fact was collected and passes;
# a control without its fact has an evidence-missing finding under its own id; the reports stay defined on input
# that is not an object.

dp_good := data.cis_oracle.database_parameters_test.good_input

lc_good := data.cis_oracle.bool_facts_test.lc_base

# item 3: one fact sent, twelve controls counted as passed (14 / 1 / 13 until the fix)
test_one_parameter_does_not_pass_the_other_controls if {
	r := dp.compliance_report with input as {"parameters": {"SEC_MAX_FAILED_LOGIN_ATTEMPTS": "3"}}
	r.compliant == false
	r.total_controls == 14
	r.failed_controls == 13
	r.passed_controls == 1
	ids := dp._failed_ids with input as {"parameters": {"SEC_MAX_FAILED_LOGIN_ATTEMPTS": "3"}}
	not "2.2.10" in ids
}

test_unrelated_input_passes_no_control if {
	d := dp.compliance_report with input as {"x": 1}
	[d.failed_controls, d.passed_controls] == [14, 0]
	l := lc.compliance_report with input as {"x": 1}
	[l.failed_controls, l.passed_controls] == [7, 0]
	u := uam.compliance_report with input as {"x": 1}
	[u.failed_controls, u.passed_controls] == [6, 0]
	i := ip.compliance_report with input as {"x": 1}
	[i.failed_controls, i.passed_controls] == [1, 0]
}

test_every_parameter_control_has_its_own_evidence_finding if {
	vs := dp.violations with input as {"x": 1}
	every key, id in dp._parameter_control {
		sprintf("CIS %s: evidence missing — parameter %s not collected", [id, key]) in vs
	}
}

test_each_missing_parameter_fails_its_own_control_only if {
	every key, id in dp._parameter_control {
		inp := json.remove(dp_good, [sprintf("/parameters/%s", [key])])
		r := dp.compliance_report with input as inp
		r.failed_controls == 1
		r.passed_controls == 13
		ids := dp._failed_ids with input as inp
		ids == {id}
	}
}

test_all_parameters_collected_and_good_passes_every_control if {
	r := dp.compliance_report with input as dp_good
	r.compliant == true
	[r.failed_controls, r.passed_controls] == [0, 14]
}

test_listener_controls_need_a_listener if {
	inp := json.remove(lc_good, ["/listeners"])
	vs := lc.violations with input as inp
	every id in ["2.1.1", "2.1.2", "2.1.3", "2.1.4", "2.1.5", "2.1.6"] {
		sprintf("CIS %s: evidence missing — listeners not collected", [id]) in vs
	}
	r := lc.compliance_report with input as inp
	[r.failed_controls, r.passed_controls] == [7, 0]
}

test_listener_extproc_facts_are_required if {
	no_services := json.remove(lc_good, ["/listeners/0/services"])
	v1 := lc.violations with input as no_services
	"CIS 2.1.1: Listener 'L1' evidence missing — services not collected" in v1
	no_flag := json.remove(lc_good, ["/listener_ora/contains_extproc"])
	v2 := lc.violations with input as no_flag
	"CIS 2.1.1: evidence missing — listener_ora.contains_extproc is not a boolean (got null)" in v2
	str_flag := json.patch(lc_good, [{"op": "replace", "path": "/listener_ora/contains_extproc", "value": "false"}])
	not lc.compliant with input as str_flag
	r := lc.compliance_report with input as lc_good
	r.compliant == true
	[r.failed_controls, r.passed_controls] == [0, 7]
}

test_anonymous_account_control_needs_all_accounts if {
	vs := uam.violations with input as {"x": 1}
	"CIS 3.5: evidence missing — all_accounts not collected" in vs
}

# item 4: null, a list or a scalar as the input document leaves every report defined and fully failed
test_reports_stay_defined_on_input_that_is_not_an_object if {
	every inp in [null, [], "x", 3, true] {
		d := dp.compliance_report with input as inp
		[d.compliant, d.failed_controls, d.passed_controls] == [false, 14, 0]
		l := lc.compliance_report with input as inp
		[l.compliant, l.failed_controls, l.passed_controls] == [false, 7, 0]
		u := uam.compliance_report with input as inp
		[u.compliant, u.failed_controls, u.passed_controls] == [false, 6, 0]
		i := ip.compliance_report with input as inp
		[i.compliant, i.failed_controls, i.passed_controls] == [false, 1, 0]
	}
}
