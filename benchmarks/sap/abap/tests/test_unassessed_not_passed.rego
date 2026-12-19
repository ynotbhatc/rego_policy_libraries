package sap_abap_baseline.unassessed_test

import rego.v1

test_empty_and_null_stores_pass_nothing if {
	every inp in [{}, {"sap": {"abap": {"profile_parameters": null}}}, {"sap": {"abap": {"profile_parameters": {"login/x": null}}}}] {
		r := data.sap_abap_baseline.main.compliance_report with input as inp
		r.passed_controls == 0
	}
}

test_parameter_absent_is_positive_only_in_a_collected_store if {
	r := data.sap_abap_baseline.main.compliance_report with input as {"sap": {"abap": {"profile_parameters": {"login/min_password_lng": "14"}}}}
	r.results["PWDPOL-A_j.5a"] == "compliant"
}
