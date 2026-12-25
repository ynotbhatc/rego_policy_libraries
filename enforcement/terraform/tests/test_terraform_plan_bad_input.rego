package enforcement.terraform.plan_bad_input_test

import rego.v1

import data.enforcement.terraform.plan

# A malformed plan is refused (issue #301): a resource change the rules cannot read is a finding (AAC-TF-000) that
# names its position, and a yes/no attribute passes only as a boolean.

_tags := {"Environment": "prod", "Owner": "team", "CostCenter": "cc-1"}

# (No format_version: the plan is recognised by resource_changes alone, so removing the list is "not a plan".)
plan_pass := {
	"resource_changes": [
		{
			"address": "aws_s3_bucket.logs", "type": "aws_s3_bucket",
			"change": {"actions": ["create"], "after": {
				"acl": "private",
				"server_side_encryption_configuration": [{"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms"}]}]}],
				"tags": _tags,
			}},
		},
		{
			"address": "aws_ebs_volume.data", "type": "aws_ebs_volume",
			"change": {"actions": ["create"], "after": {"encrypted": true, "tags": _tags}},
		},
		{
			"address": "aws_db_instance.main", "type": "aws_db_instance",
			"change": {"actions": ["create"], "after": {"storage_encrypted": true, "publicly_accessible": false, "tags": _tags}},
		},
		{
			"address": "aws_instance.app", "type": "aws_instance",
			"change": {"actions": ["create"], "after": {
				"associate_public_ip_address": false,
				"metadata_options": [{"http_tokens": "required"}],
				"tags": _tags,
			}},
		},
		{
			"address": "aws_security_group.app", "type": "aws_security_group",
			"change": {"actions": ["update"], "after": {
				"ingress": [{"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": ["0.0.0.0/0"]}],
				"tags": _tags,
			}},
		},
		{"address": "aws_instance.old", "type": "aws_instance", "change": {"actions": ["delete"], "after": null}},
	],
}

_ids(findings) := {f.control_id | some f in findings}

_described(findings, id, description) if {
	some f in findings
	f.control_id == id
	f.description == sprintf("%s: %s", [id, description])
}

test_plan_pass_fixture if {
	r := plan.compliance_report with input as plan_pass
	r.allow == true
	r.compliant == true
	r.violation_count == 0
}

# no `with input`: no input document at all
test_report_defined_without_input_document if {
	plan.compliance_report.allow == false
	plan.compliance_report.compliant == false
	_ids(plan.findings) == {"AAC-TF-000"}
}

test_resource_changes_that_is_not_an_array_is_refused if {
	every bad in [null, "true", "1", 7, true, {"address": "aws_s3_bucket.logs"}] {
		inp := json.patch(plan_pass, [{"op": "replace", "path": "/resource_changes", "value": bad}])
		not plan.allow with input as inp
		not plan.compliant with input as inp
		_described(plan.findings, "AAC-TF-000", sprintf("evidence invalid: resource_changes is not an array (got %s), no resource was evaluated", [type_name(bad)])) with input as inp
	}
}

test_no_change_plan_is_still_allowed if {
	plan.allow with input as {"format_version": "1.2", "terraform_version": "1.9.0", "planned_values": {"root_module": {}}}
	plan.allow with input as {"resource_changes": []}
}

test_unreadable_resource_change_is_refused if {
	cases := [
		[[{"op": "replace", "path": "/resource_changes/1", "value": "aws_ebs_volume.data"}], "is not an object (got string)"],
		[[{"op": "replace", "path": "/resource_changes/1", "value": null}], "is not an object (got null)"],
		[[{"op": "remove", "path": "/resource_changes/1/type"}], "has no type (a non-empty string)"],
		[[{"op": "replace", "path": "/resource_changes/1/type", "value": false}], "has no type (a non-empty string)"],
		[[{"op": "replace", "path": "/resource_changes/1/type", "value": null}], "has no type (a non-empty string)"],
		[[{"op": "remove", "path": "/resource_changes/1/address"}], "has no address (a non-empty string)"],
		[[{"op": "replace", "path": "/resource_changes/1/address", "value": 7}], "has no address (a non-empty string)"],
		[[{"op": "remove", "path": "/resource_changes/1/change"}], "has no change object"],
		[[{"op": "replace", "path": "/resource_changes/1/change", "value": null}], "has no change object"],
		[[{"op": "remove", "path": "/resource_changes/1/change/actions"}], "has a change.actions that is not a non-empty list of strings"],
		[[{"op": "replace", "path": "/resource_changes/1/change/actions", "value": "create"}], "has a change.actions that is not a non-empty list of strings"],
		[[{"op": "replace", "path": "/resource_changes/1/change/actions", "value": []}], "has a change.actions that is not a non-empty list of strings"],
		[[{"op": "replace", "path": "/resource_changes/1/change/actions", "value": [false]}], "has a change.actions that is not a non-empty list of strings"],
		[[{"op": "replace", "path": "/resource_changes/1/change/actions", "value": [""]}], "has an action Terraform does not write (one of create, delete, forget, no-op, read, update)"],
		[[{"op": "replace", "path": "/resource_changes/1/change/actions", "value": ["delete", "banana"]}], "has an action Terraform does not write (one of create, delete, forget, no-op, read, update)"],
		[[{"op": "remove", "path": "/resource_changes/1/change/after"}], "has a change.after that is not an object"],
		[[{"op": "replace", "path": "/resource_changes/1/change/after", "value": null}], "has a change.after that is not an object"],
		[[{"op": "replace", "path": "/resource_changes/1/change/after", "value": "encrypted"}], "has a change.after that is not an object"],
	]
	every c in cases {
		inp := json.patch(plan_pass, c[0])
		not plan.allow with input as inp
		_described(plan.findings, "AAC-TF-000", sprintf("evidence invalid: resource_changes[1] %s, the resource was not evaluated", [c[1]])) with input as inp
	}
}

# An unencrypted volume without an address used to leave its own finding undefined and pass the gate.
# every action Terraform writes is read as before
test_actions_terraform_writes_are_judged if {
	every actions in [["create"], ["update"], ["delete", "create"], ["create", "delete"], ["read"], ["no-op"], ["delete"], ["forget"], ["create", "forget"]] {
		inp := json.patch(plan_pass, [{"op": "replace", "path": "/resource_changes/1/change/actions", "value": actions}])
		not "AAC-TF-000" in _ids(plan.findings) with input as inp
	}
}

test_change_without_address_no_longer_slips_through if {
	inp := {"resource_changes": [{"type": "aws_ebs_volume", "change": {"actions": ["create"], "after": {"encrypted": false, "tags": _tags}}}]}
	not plan.allow with input as inp
}

test_encryption_flags_pass_only_as_boolean_true if {
	every bad in [false, "true", "false", 1, null] {
		ebs := json.patch(plan_pass, [{"op": "replace", "path": "/resource_changes/1/change/after/encrypted", "value": bad}])
		_ids(plan.findings) == {"AAC-TF-003"} with input as ebs
		rds := json.patch(plan_pass, [{"op": "replace", "path": "/resource_changes/2/change/after/storage_encrypted", "value": bad}])
		_ids(plan.findings) == {"AAC-TF-004"} with input as rds
	}
	_ids(plan.findings) == {"AAC-TF-003"} with input as json.remove(plan_pass, ["/resource_changes/1/change/after/encrypted"])
	_ids(plan.findings) == {"AAC-TF-004"} with input as json.remove(plan_pass, ["/resource_changes/2/change/after/storage_encrypted"])
}

test_public_exposure_flags_must_be_booleans if {
	every bad in ["true", "false", "no", 1, 0] {
		rds := json.patch(plan_pass, [{"op": "replace", "path": "/resource_changes/2/change/after/publicly_accessible", "value": bad}])
		_described(plan.findings, "AAC-TF-005", sprintf("RDS instance \"aws_db_instance.main\": evidence invalid, publicly_accessible is not a boolean (got %s)", [type_name(bad)])) with input as rds
		not plan.allow with input as rds
		ec2 := json.patch(plan_pass, [{"op": "replace", "path": "/resource_changes/3/change/after/associate_public_ip_address", "value": bad}])
		_described(plan.findings, "AAC-TF-008", sprintf("EC2 instance \"aws_instance.app\": evidence invalid, associate_public_ip_address is not a boolean (got %s)", [type_name(bad)])) with input as ec2
		not plan.allow with input as ec2
	}
	_ids(plan.findings) == {"AAC-TF-005"} with input as json.patch(plan_pass, [{"op": "replace", "path": "/resource_changes/2/change/after/publicly_accessible", "value": true}])
	_ids(plan.findings) == {"AAC-TF-008"} with input as json.patch(plan_pass, [{"op": "replace", "path": "/resource_changes/3/change/after/associate_public_ip_address", "value": true}])

	# unset (the provider default is false) is not a finding
	plan.allow with input as json.patch(plan_pass, [{"op": "replace", "path": "/resource_changes/2/change/after/publicly_accessible", "value": null}])
	plan.allow with input as json.remove(plan_pass, ["/resource_changes/3/change/after/associate_public_ip_address"])
}

test_s3_encryption_block_must_hold_something if {
	every bad in [null, [], {}, false, "false", "true", {"rule": [{}]}, [{}], [{"rule": []}], [null]] {
		inp := json.patch(plan_pass, [{"op": "replace", "path": "/resource_changes/0/change/after/server_side_encryption_configuration", "value": bad}])
		_ids(plan.findings) == {"AAC-TF-001"} with input as inp
	}
	_ids(plan.findings) == {"AAC-TF-001"} with input as json.remove(plan_pass, ["/resource_changes/0/change/after/server_side_encryption_configuration"])
}

test_required_tags_need_a_tag_map_of_strings if {
	every bad in [null, "Environment=prod", ["Environment"], false] {
		inp := json.patch(plan_pass, [{"op": "replace", "path": "/resource_changes/1/change/after/tags", "value": bad}])
		_ids(plan.findings) == {"AAC-TF-010"} with input as inp
		count(plan.findings) == 3 with input as inp
	}
	every bad in [null, false, true, 7] {
		inp := json.patch(plan_pass, [{"op": "replace", "path": "/resource_changes/1/change/after/tags/Owner", "value": bad}])
		_described(plan.findings, "AAC-TF-010", "Resource \"aws_ebs_volume.data\" (aws_ebs_volume) is missing required tag \"Owner\"") with input as inp
		count(plan.findings) == 1 with input as inp
	}
}

test_open_ingress_written_as_a_single_cidr_string_is_flagged if {
	inp := json.patch(plan_pass, [{"op": "replace", "path": "/resource_changes/4/change/after/ingress/0", "value": {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": "0.0.0.0/0"}}])
	_ids(plan.findings) == {"AAC-TF-000", "AAC-TF-006"} with input as inp
}
