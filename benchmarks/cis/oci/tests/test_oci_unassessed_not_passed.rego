# No recommendation counts as passed when the facts it reads are missing or hold nothing.
package cis_oci.unassessed_test

import rego.v1

_lists := {
	"iam": ["users", "policies", "dynamic_groups", "compartments", "root_compartment_resources"],
	"network": ["security_lists", "security_groups", "subnets"], "compute": ["instances"], "tagging": ["default_tags"],
	"notifications": ["topics"], "events": ["rules"], "kms": ["keys"], "object_storage": ["buckets"],
	"block_storage": ["volumes", "boot_volumes"], "file_storage": ["file_systems"],
}

_top := ["integration_instances", "analytics_instances", "autonomous_databases"]

_doc(v) := {"oci": object.union({s: {l: v | some l in ls} | some s, ls in _lists}, {l: v | some l in _top})}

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
