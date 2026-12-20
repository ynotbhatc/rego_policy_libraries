package cis_gcp.unassessed_test

import rego.v1

# A resource list whose rows hold only null is not evidence: no automated control counts as passed on it.
test_rows_of_nulls_count_nothing_passed if {
	inp := {
		"iam_policy": {"bindings": [{"role": null, "members": [null]}]},
		"kms_keys": [{"name": null, "purpose": null, "iam_policy": {"bindings": [{"role": null, "members": [null]}]}}],
		"service_accounts": [{"email": null, "keys": [{"name": null}]}],
		"firewall_rules": [null],
		"sql_instances": [{"name": null, "settings": {"databaseFlags": [{"name": null, "value": null}]}}],
		"compute_project": {"commonInstanceMetadata": null},
	}
	r := data.cis_gcp.main.compliance_report with input as inp
	r.passed_controls == 0
	r.failed_controls == r.total_controls
}

test_empty_list_is_still_evidence_of_no_resources if {
	r := data.cis_gcp.main.compliance_report with input as {"kms_keys": [], "firewall_rules": []}
	data.cis_gcp_foundations.controls["1.10"]
	not "1.10: evidence missing — kms_keys not collected" in r.violations
}
