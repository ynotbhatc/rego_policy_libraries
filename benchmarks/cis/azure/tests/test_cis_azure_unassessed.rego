# No control counts as passed without evidence (CIS Azure Foundations v7.0.0): a list whose every field is null says
# nothing, so the controls that read it are failed, not passed.

package cis_azure.unassessed_test

import rego.v1

_null_roles := {"role_definitions": [{"roleType": null, "permissions": [{"actions": [null]}], "assignableScopes": [null]}]}

_null_gateways := {"application_gateways": [{"sslPolicy": {"minProtocolVersion": null}, "sslProfiles": [{"sslPolicy": null}]}]}

test_5_4_roles_of_nulls_fail if {
	"5.4" in data.cis_azure.failing_controls with input as _null_roles
}

test_7_2_2_gateway_without_ssl_policy_fails if {
	"7.2.2" in data.cis_azure.failing_controls with input as _null_gateways
}

test_7_2_2_gateway_with_policy_name_is_judged if {
	gw := {"application_gateways": [{"sslPolicy": {"policyType": "Predefined", "policyName": "AppGwSslPolicy20220101"}, "sslProfiles": []}]}
	not "7.2.2" in data.cis_azure.failing_controls with input as gw
}

test_no_facts_passes_no_control if {
	data.cis_azure.main.compliance_report.passed_controls == 0 with input as {}
}

test_every_fact_null_fails_the_controls_it_reads if {
	r := data.cis_azure.main.compliance_report with input as object.union(_null_roles, _null_gateways)
	r.compliant == false
	r.failed_controls >= 2
}
