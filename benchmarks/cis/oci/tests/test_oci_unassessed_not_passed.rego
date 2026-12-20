# No recommendation counts as passed when the facts it reads are missing or hold nothing.
package cis_oci.unassessed_test

import rego.v1

# every list the module reads, each holding v (written out: OPA 1.10.0 does not type a union built from a table)
_doc(v) := {"oci": {
	"iam": {"users": v, "policies": v, "dynamic_groups": v, "compartments": v, "root_compartment_resources": v},
	"network": {"security_lists": v, "security_groups": v, "subnets": v},
	"compute": {"instances": v}, "tagging": {"default_tags": v}, "notifications": {"topics": v}, "events": {"rules": v},
	"kms": {"keys": v}, "object_storage": {"buckets": v}, "block_storage": {"volumes": v, "boot_volumes": v},
	"file_storage": {"file_systems": v}, "integration_instances": v, "analytics_instances": v, "autonomous_databases": v,
}}

test_nothing_passes_on_absent_null_or_empty_entries if {
	every doc in [{"oci": {}}, {"oci": null}, _doc(null), _doc([null]), _doc([{}]), _doc([{"name": null}]), _doc([true])] {
		r := data.cis_oci.main.compliance_report with input as doc
		r.compliant == false
		r.passed_controls == 0
		r.failed_controls == 54
	}
}

test_unreadable_nested_values_fail_every_recommendation_that_reads_them if {
	r := data.cis_oci.main.compliance_report with input as {"oci": {
		"iam": {"policies": [{"name": "p", "statements": [null]}], "users": [{"name": "u", "api_keys": [{"age_days": null}]}]},
		"network": {"security_lists": [{"ingress": [null]}], "security_groups": [{"ingress": [{"source": null}]}]},
	}}
	every id in ["1.1", "1.2", "1.3", "1.15", "1.17", "2.1", "2.2", "2.3", "2.4"] {
		some v in r.violations
		startswith(v, concat("", [id, ": "]))
	}
}
