# Both Terraform gates on a document that lost something: no document at all, a plan without its list of changes, a rule
# without its source, marks that do not match the values. Each case has the ordinary plan next to it.
package enforcement.terraform.lost_evidence_test

import rego.v1

import data.enforcement.terraform.plan
import data.sentinel.terraform as sentinel
import data.sentinel_terraform.main

_tags := {"Environment": "prod", "Owner": "platform", "CostCenter": "cc-1"}

_plan(type, after, unknown, expressions) := {
	"format_version": "1.2",
	"resource_changes": [{
		"address": "t.x", "mode": "managed", "type": type,
		"change": {"actions": ["create"], "after": object.union({"tags": _tags}, after), "after_unknown": unknown},
	}],
	"configuration": {"root_module": {"resources": [{"address": "t.x", "provider_config_key": "aws", "expressions": expressions}]}},
}

# the ids of both gates: [enforcement.terraform.plan, sentinel.terraform]
_ids(doc) := [{f.control_id | some f in a}, {split(v, ":")[0] | some v in b}] if {
	a := plan.findings with input as doc
	b := sentinel.violations with input as doc
}

_unreadable := [{"AAC-TF-000"}, {"SENTINEL-TF-000"}]

_clean := [set(), set()]

# ── no plan ──────────────────────────────────────────────────────────────────
test_no_input_document_is_denied if {
	not sentinel.allow
	not sentinel.result.allow
	not plan.allow
	not plan.compliant
	not main.compliant
	not main.compliance_report.allow
}

test_input_that_is_not_an_object_is_denied if {
	every bad in [null, [], "", true, 1, [{}], {}] {
		sentinel.allow == false with input as bad
		sentinel.result.allow == false with input as bad
		plan.allow == false with input as bad
		main.compliance_report.compliant == false with input as bad
		main.compliance_report.allow == false with input as bad
	}
}

_no_changes := {"format_version": "1.2", "terraform_version": "1.5.7", "planned_values": {"root_module": {}}, "configuration": {"root_module": {}}}

_planned := {"root_module": {"child_modules": [{"resources": [{"address": "module.a.aws_instance.x"}]}]}}

test_plan_without_resource_changes if {
	_ids(_no_changes) == _clean
	_ids(object.union(_no_changes, {"planned_values": {"outputs": {"o": {"value": 1}}, "root_module": {}}})) == _clean
	every key in ["format_version", "terraform_version", "planned_values"] {
		_ids(object.remove(_no_changes, [key])) == _unreadable
		_ids(object.union(object.remove(_no_changes, [key]), {key: null})) == _unreadable
	}

	# an output may be called "resources"
	_ids(json.patch(_no_changes, [{"op": "add", "path": "/planned_values/outputs", "value": {"resources": {"value": ["a"]}, "o": {"value": {"resources": ["a"]}}}}])) == _clean
	_ids(object.union(object.remove(_no_changes, ["planned_values"]), {"planned_values": {"outputs": {}}})) == _unreadable

	# planned_values shows what the list should have
	_ids(object.union(_no_changes, {"planned_values": _planned})) == _unreadable
	_ids(object.union(_no_changes, {"planned_values": _planned, "resource_changes": []})) == _unreadable
}

# ── ingress rules ────────────────────────────────────────────────────────────
# as Terraform renders a block: every argument is there, the unset lists are empty
_rule := {"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": ["10.0.0.0/8"], "ipv6_cidr_blocks": [], "prefix_list_ids": [], "security_groups": [], "self": false}

_no_source := object.union(_rule, {"cidr_blocks": null})

_group(rule, marks) := _plan("aws_security_group", {"ingress": [rule]}, {"ingress": [marks]}, {})

test_ingress_rule_names_a_source if {
	_ids(_group(_rule, {})) == _clean
	every source in [{"security_groups": ["sg-1"]}, {"self": true}, {"prefix_list_ids": ["pl-1"]}, {"ipv6_cidr_blocks": ["fd00::/8"]}] {
		_ids(_group(object.union(_no_source, source), {})) == _clean
		_ids(_group(object.remove(object.union(_no_source, source), ["cidr_blocks"]), {})) == _clean
	}
	_ids(_group(object.remove(_no_source, ["security_groups"]), {"security_groups": true})) == _clean
	_ids(_group(_no_source, {})) == _unreadable

	# every list there and empty: the rule admits nobody
	_ids(_group(object.union(_rule, {"cidr_blocks": []}), {})) == _clean
	every field in ["cidr_blocks", "ipv6_cidr_blocks", "prefix_list_ids", "security_groups"] {
		empty := object.union(_rule, {"cidr_blocks": []})
		_ids(_group(object.remove(empty, [field]), {})) == _unreadable
		_ids(_group(object.union(empty, {field: null}), {})) == _unreadable
	}
	_ids(_group(object.remove(_rule, ["cidr_blocks"]), {})) == _unreadable
	every bad in ["false", "true", 1] {
		_ids(_group(object.union(_rule, {"self": bad}), {})) == _unreadable
	}
	"AAC-TF-000" in _ids(_group({}, {}))[0]
	"SENTINEL-TF-000" in _ids(_group({}, {}))[1]
}

test_ingress_rule_argument_that_is_missing_or_unreadable_is_denied if {
	every field in ["protocol", "from_port", "to_port"] {
		_ids(_group(object.remove(_rule, [field]), {})) == _unreadable
		_ids(_group(object.union(_rule, {field: null}), {})) == _unreadable
		_ids(_group(object.remove(_rule, [field]), {field: true})) == _clean
	}
	every bad in [true, 6, {}, ["tcp"]] {
		_ids(_group(object.union(_rule, {"protocol": bad}), {})) == _unreadable
	}
	every bad in ["10.0.0.0/8", [""], [" "], ["any"], ["10.0.0.0"]] {
		"AAC-TF-000" in _ids(_group(object.union(_rule, {"cidr_blocks": bad}), {}))[0]
		"SENTINEL-TF-000" in _ids(_group(object.union(_rule, {"cidr_blocks": bad}), {}))[1]
	}
	open := object.union(_rule, {"protocol": "unreadable", "cidr_blocks": ["0.0.0.0/0"]})
	_ids(_group(open, {})) == [{"AAC-TF-006"}, {"SENTINEL-TF-002"}]
}

test_stand_alone_rules if {
	rule := {"ip_protocol": "-1", "cidr_ipv4": "10.0.0.0/8", "from_port": null, "to_port": null}
	type := "aws_vpc_security_group_ingress_rule"
	_ids(_plan(type, rule, {}, {})) == _clean
	_ids(_plan(type, object.union(rule, {"cidr_ipv4": null, "referenced_security_group_id": "sg-1"}), {}, {})) == _clean
	_ids(_plan(type, object.union(rule, {"cidr_ipv4": null}), {}, {})) == _unreadable
	_ids(_plan(type, object.union(rule, {"cidr_ipv4": ""}), {}, {})) == _unreadable
	_ids(_plan(type, object.union(rule, {"ip_protocol": null}), {}, {})) == _unreadable
	old := {"type": "ingress", "protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": null, "self": false}
	_ids(_plan("aws_security_group_rule", old, {}, {})) == _unreadable
	_ids(_plan("aws_security_group_rule", object.union(old, {"source_security_group_id": "sg-1"}), {}, {})) == _clean
	computed := {"source_security_group_id": true}
	_ids(_plan("aws_security_group_rule", old, computed, {"source_security_group_id": {"references": ["aws_security_group.a.id"]}})) == _clean
	_ids(object.remove(_plan("aws_security_group_rule", old, computed, {}), ["configuration"])) == _clean

	# the provider computes it beside a CIDR that was lost
	_ids(_plan("aws_security_group_rule", old, computed, {"cidr_blocks": {"references": ["var.cidrs"]}})) == _unreadable
}

# ── marks, configuration and values that do not agree ────────────────────────
test_marks_of_another_shape_are_denied if {
	every marks in [{"ingress": {"0": {}}}, {"ingress": [[]]}, {"ingress": [{"cidr_blocks": {}}]}, {"ingress": [{"cidr_blocks": [{}]}]}, {"ingress": [{"from_port": []}]}, {"ingress": [{"prefix_list_ids": [{}]}]}] {
		_ids(_plan("aws_security_group", {"ingress": [_rule]}, marks, {})) == _unreadable
	}

	# the format leaves out what is known
	every marks in [{}, {"ingress": [{}]}, {"ingress": [{"cidr_blocks": []}]}, {"ingress": [{"cidr_blocks": [false]}]}, {"ingress": false}] {
		_ids(_plan("aws_security_group", {"ingress": [_rule]}, marks, {})) == _clean
	}
}

test_argument_the_configuration_sets_and_the_plan_lost_is_denied if {
	_ids(_plan("aws_ebs_volume", {"encrypted": true, "region": null}, {}, {"region": {"constant_value": "us-east-1"}})) == _unreadable
	block := {"ingress": [{"cidr_blocks": {"constant_value": ["0.0.0.0/0"]}}]}
	_ids(_plan("aws_security_group", {}, {}, block)) == _unreadable
	_ids(_plan("aws_security_group", {"ingress": []}, {}, block)) == _unreadable

	# nobody set it, set it to nothing, or the plan shows it
	every expression in [{}, {"ingress": {"constant_value": null}}, {"ingress": {"constant_value": []}}, {"ingress": {"references": ["var.rules"]}}] {
		_ids(_plan("aws_security_group", {"ingress": null}, {}, expression)) == _clean
	}
	_ids(_plan("aws_security_group", {"ingress": [_rule]}, {}, block)) == _clean
}

test_expressions_of_another_shape_are_denied if {
	every bad in [null, [{}], "x"] {
		_ids(_plan("aws_security_group", {"ingress": [_rule]}, {}, bad)) == _unreadable
	}
	doc := _plan("aws_security_group", {"ingress": [_rule]}, {}, {})
	_ids(json.remove(doc, ["/configuration/root_module/resources/0/expressions"])) == _clean
}

_update(before, after, actions) := json.patch(
	_plan("aws_s3_bucket", after, {}, {"acl": {"constant_value": "private"}}),
	[
		{"op": "add", "path": "/resource_changes/0/change/before", "value": before},
		{"op": "replace", "path": "/resource_changes/0/change/actions", "value": actions},
		{"op": "add", "path": "/resource_changes/0/change/after/server_side_encryption_configuration", "value": [{"rule": [{}]}]},
	],
)

# lifecycle { ignore_changes = [acl] }: the update leaves what is there
test_update_that_leaves_a_value_lost_nothing if {
	_ids(_update({"acl": null}, {"acl": null}, ["update"])) == _clean
	_ids(_update({}, {}, ["update"])) == _clean
	_ids(_update({"acl": "private"}, {"acl": null}, ["update"])) == _unreadable
	_ids(_update(null, {"acl": null}, ["create"])) == _unreadable
	_ids(_update({"acl": null}, {"acl": null}, ["delete", "create"])) == _unreadable

	# what stays in place is judged
	_ids(_update({"acl": "public-read"}, {"acl": "public-read"}, ["update"])) == [{"AAC-TF-002"}, {"SENTINEL-TF-004"}]
}

# ── buckets ──────────────────────────────────────────────────────────────────
test_bucket_acl_states_whom_it_admits if {
	acl := "aws_s3_bucket_acl"
	_ids(_plan(acl, {"acl": "private"}, {"access_control_policy": true}, {})) == _clean
	every lost in [{}, {"acl": null}, {"acl": null, "access_control_policy": []}, {"acl": ""}] {
		_ids(_plan(acl, lost, {}, {})) == _unreadable
	}
	owner := {"owner": [{"id": "abc"}]}
	_ids(_plan(acl, {"access_control_policy": [owner]}, {}, {})) == _clean
	_ids(_plan(acl, {"access_control_policy": [object.union(owner, {"grant": [{"permission": "READ", "grantee": [{"type": "CanonicalUser", "id": "abc", "uri": ""}]}]})]}, {}, {})) == _clean
	every grant in [{}, {"permission": "READ"}, {"permission": "READ", "grantee": null}, {"permission": "READ", "grantee": [{}]}, {"permission": "READ", "grantee": [{"type": "Group"}]}, {"permission": "READ", "grantee": [{"type": "Group", "uri": ""}]}] {
		_ids(_plan(acl, {"access_control_policy": [object.union(owner, {"grant": [grant]})]}, {}, {})) == _unreadable
	}
}

# ── the region of the provider configuration ─────────────────────────────────
_in_region(type, expression) := object.union(
	_plan(type, {"encrypted": true}, {}, {}),
	{"variables": {"region": {"value": "ap-south-1"}}, "configuration": {"root_module": {"resources": [{"address": "t.x", "provider_config_key": "aws"}]}, "provider_config": {"aws": {"expressions": {"region": expression}}}}},
)

test_region_of_the_provider_is_judged_when_the_resource_has_none if {
	found := [{"AAC-TF-011"}, {"SENTINEL-TF-003"}]
	_ids(_in_region("aws_ebs_volume", {"constant_value": "ap-south-1"})) == found
	_ids(_in_region("aws_ebs_volume", {"references": ["var.region"]})) == found
	_ids(_in_region("aws_ebs_volume", {"constant_value": "us-east-1"})) == _clean
	every type in ["aws_iam_role", "aws_ecrpublic_repository", "aws_route53recoverycontrolconfig_cluster", "aws_s3_account_public_access_block", "aws_dx_gateway", "google_compute_network", "azurerm_managed_disk"] {
		_ids(_in_region(type, {"constant_value": "ap-south-1"})) == _clean
	}
	_ids(_in_region("aws_wafregional_web_acl", {"constant_value": "ap-south-1"})) == found
	stated := json.patch(_in_region("aws_ebs_volume", {"constant_value": "ap-south-1"}), [{"op": "add", "path": "/resource_changes/0/change/after/region", "value": "us-east-1"}])
	_ids(stated) == _clean

	# provider 6 writes region on every regional resource: beside one, a type without the argument is global
	other := {"address": "t.y", "type": "aws_example", "change": {"actions": ["create"], "after": {"tags": _tags, "region": "us-east-1"}}}
	_ids(json.patch(_in_region("aws_example_global", {"constant_value": "ap-south-1"}), [{"op": "add", "path": "/resource_changes/-", "value": other}, {"op": "add", "path": "/configuration/root_module/resources/-", "value": {"address": "t.y", "provider_config_key": "aws"}}])) == _clean
}

# ── other providers ──────────────────────────────────────────────────────────
_other(type, after) := json.patch(_plan(type, after, {}, {}), [{"op": "replace", "path": "/resource_changes/0/change/after", "value": after}])

_labels := {"environment": "prod", "owner": "platform", "cost_center": "cc-1"}

_untagged := [{"AAC-TF-010"}, {"SENTINEL-TF-001"}]

test_google_resources_are_judged_by_their_labels if {
	every after in [
		{"labels": _labels, "tags": ["web"], "region": "europe-west1"},
		{"labels": null, "effective_labels": _labels},
		{"labels": {"costcenter": "c", "owner": "o"}, "terraform_labels": {"environment": "prod"}},
		{"resource_labels": object.union(object.remove(_labels, ["cost_center"]), {"cost-center": "c"})},
		{"settings": [{"tier": "x", "user_labels": _labels}]},
		{"node_config": [{"resource_labels": _labels}]},
		{"name": "a type without labels", "region": "europe-west1", "tags": ["web"]},
	] {
		_ids(_other("google_example", after)) == _clean
	}
	every after in [{"labels": null}, {"labels": {"owner": "o"}}, {"labels": object.union(_labels, {"owner": null})}, {"settings": [{"user_labels": null}]}, {"labels": null, "tags": ["environment", "owner", "cost_center"]}] {
		_ids(_other("google_example", after)) == _untagged
	}
	_ids(_other("google_example", {"labels": {"environments": "x", "owner": "o", "cost_center": "c"}})) == _untagged
}

test_azure_tag_names_have_no_case if {
	_ids(_other("azurerm_example", {"location": "westeurope", "tags": {"environment": "p", "OWNER": "o", "costCenter": "c"}})) == _clean
	_ids(_other("azurerm_example", {"location": "westeurope", "tags": _tags})) == _clean
	_ids(_other("azurerm_example", {"location": "westeurope", "tags": {"cost_center": "c", "owner": "o", "environment": "p"}})) == _untagged
	_ids(_other("azurerm_example", {"location": "westeurope", "tags": null})) == _untagged

	# an AWS tag is written as the rule writes it
	_ids(_other("aws_example", {"region": "us-east-1", "tags": {"environment": "p", "owner": "o", "costcenter": "c"}})) == _untagged
	_ids(_other("aws_example", {"region": "europe-west1", "tags": _tags})) == [{"AAC-TF-011"}, {"SENTINEL-TF-003"}]
}
