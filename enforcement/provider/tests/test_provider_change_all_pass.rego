# All-pass fixture for the provider change gate (provider_change.main).
#
# `allowed_change` is one planned change the gate lets through: a private, tagged S3 bucket that is
# created (an all-pass input of a change gate is an allowed change). It holds every field the policy
# reads. The JSON documents under tests/fixtures cover each rule; this one is the single object the
# input-schema generator and the bad-input harness mutate.
package provider_change.main_test

import data.provider_change.main
import rego.v1

allowed_change := {
	"kind": "provider_change",
	"version": 1,
	"environment": "lab",
	"address": "aws_s3_bucket.evidence",
	"resource_type": "aws_s3_bucket",
	"provider": {"source": "registry.terraform.io/hashicorp/aws", "version": "6.70.0", "protocol": 6},
	"action": "create",
	"requires_replace": [],
	"prior_state": null,
	"planned_state": {
		"acl": "private",
		"tags": {"owner": "platform-team", "environment": "lab", "protected": "false"},
		"tags_all": {"owner": "platform-team", "environment": "lab"},
	},
	"config": {
		"acl": "private",
		"bucket": "example-evidence-bucket",
		"tags": {"owner": "platform-team", "environment": "lab"},
	},
	"changes": [{"path": "acl", "before": null, "after": "private", "unknown": false}],
	"unknown_paths": [],
	"sensitive_paths": [],
	"tainted": false,
	"options": {},
	"context": {},
}

test_all_pass_change_is_allowed if {
	r := main.compliance_report with input as allowed_change
	r.compliant == true
	r.violations == []
	r.violation_count == 0
	r.evaluated_rules > 0
}

# Shallow replacement of top-level keys (object.union would merge planned_state recursively).
_changed(overrides) := object.union(object.remove(allowed_change, object.keys(overrides)), overrides)

test_all_pass_public_acl_is_denied if {
	doc := _changed({"planned_state": {"acl": "public-read", "tags": {"owner": "a", "environment": "lab"}}, "config": {"acl": "public-read"}})
	r := main.compliance_report with input as doc
	r.compliant == false
	some v in r.violations
	startswith(v, "PC-001:")
}

test_all_pass_missing_owner_tag_is_denied if {
	doc := _changed({"planned_state": {"acl": "private", "tags": {"environment": "lab"}}, "config": {"acl": "private"}})
	r := main.compliance_report with input as doc
	r.compliant == false
	some v in r.violations
	startswith(v, "PC-005:")
}

test_all_pass_wrong_type_action_is_denied if {
	r := main.compliance_report with input as _changed({"action": 7})
	r.compliant == false
	some v in r.violations
	startswith(v, "PC-000:")
}
