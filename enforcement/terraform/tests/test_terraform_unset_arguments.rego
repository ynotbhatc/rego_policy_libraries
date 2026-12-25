# What a plan says about an argument that is unknown: nobody set it, or somebody did and the value is missing. The shapes
# are those of `terraform show -json` (Terraform 1.5.7, hashicorp/aws 6.75.0), reduced to what the gates read.
package enforcement.terraform.unset_test

import rego.v1

import data.enforcement.terraform.plan
import data.sentinel.terraform as sentinel

_tags := {"Environment": "prod", "Owner": "platform", "CostCenter": "cc-1"}

_change(address, type, after, unknown) := {
	"address": address, "mode": "managed", "type": type,
	"change": {"actions": ["create"], "before": null, "after": object.union({"tags": _tags}, after), "after_unknown": unknown},
}

_plan(changes, root) := {"format_version": "1.2", "resource_changes": changes, "configuration": {"root_module": root}}

_ids(doc) := [plans, sentinels] if {
	a := plan.findings with input as doc
	b := sentinel.violations with input as doc
	plans := {f.control_id | some f in a}
	sentinels := {split(v, ":")[0] | some v in b}
}

# ── ingress: what dynamic blocks look like ───────────────────────────────────
_group(ingress, unknown, expressions) := _plan(
	[_change("aws_security_group.x", "aws_security_group", {"ingress": ingress}, {"ingress": unknown})],
	{"resources": [{"address": "aws_security_group.x", "expressions": expressions}]},
)

_lists := {"description": "", "ipv6_cidr_blocks": [], "prefix_list_ids": [], "security_groups": [], "self": false}

_no_lists := {"ipv6_cidr_blocks": [], "prefix_list_ids": [], "security_groups": []}

# for_each = toset(split(",", <unknown>)), <unknown> == "x" ? [1] : [], a map, or an unknown module output: each gives
# one element, also when its content holds only constants. The block itself is not in the configuration.
test_dynamic_ingress_over_an_unknown_value_is_denied if {
	doc := _group([_lists], [object.union(_no_lists, {"cidr_blocks": true, "from_port": true, "to_port": true, "protocol": true})], {"name": {}})
	_ids(doc) == [{"AAC-TF-012"}, {"SENTINEL-TF-005"}]
}

# for_each over a set of known size with unknown members
test_dynamic_ingress_over_a_known_number_of_elements if {
	rule := object.union(_lists, {"protocol": "tcp", "from_port": 22, "to_port": 22})
	_ids(_group([rule], [object.union(_no_lists, {"cidr_blocks": true})], {})) == [{"AAC-TF-012"}, {"SENTINEL-TF-005"}]
	open := object.union(rule, {"cidr_blocks": ["0.0.0.0/0"]})
	_ids(_group([open], [object.union(_no_lists, {"cidr_blocks": [false]})], {})) == [{"AAC-TF-006"}, {"SENTINEL-TF-002"}]
	https := object.union(open, {"from_port": 443, "to_port": 443})
	_ids(_group([https], [object.union(_no_lists, {"cidr_blocks": [false]})], {})) == [set(), set()]
}

# ingress as a whole is unknown only when nobody wrote a rule, or when it is an attribute with an unknown value
test_wholly_unknown_ingress if {
	_ids(_group(null, true, {"name": {"constant_value": "web"}})) == [set(), set()]
	_ids(_group(null, true, {"ingress": {"constant_value": null}})) == [set(), set()]
	_ids(_group(null, true, {"ingress": {"references": ["aws_eip.e.id", "aws_eip.e"]}})) == [{"AAC-TF-012"}, {"SENTINEL-TF-005"}]
	_ids(_group(null, true, {"ingress": {}})) == [{"AAC-TF-012"}, {"SENTINEL-TF-005"}]
	_ids(object.remove(_group(null, true, {}), ["configuration"])) == [{"AAC-TF-012"}, {"SENTINEL-TF-005"}]
}

# ── arguments made of values a plan always knows ─────────────────────────────
_instance := {"tags": _tags, "metadata_options": [{"http_tokens": "required"}]}

# one instance in module.a.module.b, whose argument is the input of b, which is the input of a, which is `passed`
_nested(passed, declared) := _plan(
	[_change("module.a[\"k\"].module.b.aws_instance.x[0]", "aws_instance", _instance, {"associate_public_ip_address": true})],
	{
		"variables": {"pub": {"default": null}, "net": {}},
		"module_calls": {"a": {"expressions": passed, "module": {
			"variables": {"public": declared},
			"module_calls": {"b": {"expressions": {"public": {"references": ["var.public"]}}, "module": {
				"variables": {"public": {}},
				"resources": [{"address": "aws_instance.x", "expressions": {"associate_public_ip_address": {"references": ["var.public.associate", "var.public"]}}}],
			}}},
		}}},
	},
)

# The plan knows each of these, so an unknown result means null.
test_argument_made_of_known_values_is_unset if {
	every doc in [
		_nested({}, {"default": null}),
		_nested({}, {"default": {"associate": null}}),
		_nested({"public": {"references": ["var.pub"]}}, {"default": null}),
		_nested({"public": {"references": ["var.net.public", "var.net", "var.pub"]}}, {}),
		_nested({"public": {"constant_value": {"name": "x"}}}, {}),
		_nested({"public": {"constant_value": null}}, {"default": true}),
	] {
		_ids(doc) == [set(), set()]
	}
}

test_argument_that_depends_on_something_else_is_set if {
	every doc in [
		_nested({"public": {"references": ["terraform_data.z.id", "terraform_data.z"]}}, {"default": null}),
		_nested({"public": {"references": ["local.p"]}}, {"default": null}),
		_nested({"public": {"references": ["each.value.public", "each.value"]}}, {"default": null}),
		_nested({"public": {"references": ["var.pub", "local.p"]}}, {"default": null}),
		_nested({"public": {"references": ["var.undeclared"]}}, {"default": null}),
		_nested({"public": {}}, {"default": null}), # uuid(): no reference
		_nested({}, {}),
	] {
		_ids(doc)[0] == {"AAC-TF-012"}
	}
}

# a variable of the root module, whole or a part of it, in each argument the rule was reported for
test_root_variable_in_every_judged_argument if {
	cases := [
		["aws_rds_cluster_instance", "publicly_accessible", {}],
		["aws_instance", "associate_public_ip_address", _instance],
		["aws_s3_bucket", "acl", {"server_side_encryption_configuration": [{"rule": [{}]}]}],
	]
	every c in cases {
		every references, want in {["var.v"]: set(), ["var.v.x", "var.v", "var.v.x", "var.v"]: set(), ["var.v", "aws_eip.e.id", "aws_eip.e"]: {"AAC-TF-012"}} {
			doc := _plan(
				[_change(sprintf("%s.x", [c[0]]), c[0], c[2], {c[1]: true})],
				{"variables": {"v": {"default": null}}, "resources": [{"address": sprintf("%s.x", [c[0]]), "expressions": {c[1]: {"references": references}}}]},
			)
			_ids(doc)[0] == want
		}
	}
}

# A null acl leaves room for a dynamic access_control_policy, which the configuration does not show.
test_null_acl_does_not_hide_an_unknown_access_control_policy if {
	doc := _plan(
		[_change("aws_s3_bucket_acl.x", "aws_s3_bucket_acl", {"acl": null}, {"access_control_policy": true})],
		{"variables": {"v": {"default": null}}, "resources": [{"address": "aws_s3_bucket_acl.x", "expressions": {"acl": {"references": ["var.v"]}}}]},
	)
	_ids(doc) == [{"AAC-TF-012"}, {"SENTINEL-TF-005"}]
}

# an address stated twice (no plan has that) used to make the whole report an evaluation error
test_address_stated_twice_is_still_judged if {
	rows := [{"address": "aws_security_group.x", "expressions": {}}, {"address": "aws_security_group.x", "expressions": {"ingress": {}}}]
	doc := _plan([_change("aws_security_group.x", "aws_security_group", {}, {"ingress": true})], {"resources": rows})
	_ids(doc) == [{"AAC-TF-012"}, {"SENTINEL-TF-005"}]
}

# ── IAM policy through data.aws_iam_policy_document ──────────────────────────
_document(statements, unknown, other) := {
	"address": "data.aws_iam_policy_document.d", "mode": "data", "type": "aws_iam_policy_document",
	"change": {
		"actions": ["read"],
		"after": object.union({"statement": statements, "source_policy_documents": null, "override_policy_documents": null}, other),
		"after_unknown": {"json": true, "statement": unknown},
	},
}

_policy_of(references) := {"address": "aws_iam_policy.p", "expressions": {"policy": {"references": references}}}

_refs := ["data.aws_iam_policy_document.d.json", "data.aws_iam_policy_document.d"]

_iam(read, references) := _plan(
	[_change("aws_iam_policy.p", "aws_iam_policy", {}, {"policy": true}), read],
	{"resources": [_policy_of(references)]},
)

_statement(changes) := object.union({"effect": null, "actions": ["s3:GetObject"], "not_actions": null, "resources": [null], "not_resources": null}, changes)

_arn_unknown := {"actions": [false], "resources": [true]}

_judged(statements, unknown) := _ids(_iam(_document(statements, unknown, {}), _refs))[0]

test_data_document_with_readable_statements_is_judged if {
	_judged([_statement({})], [_arn_unknown]) == set()
	_judged([_statement({"effect": "Allow", "actions": ["s3:*", "ec2:*"]})], [_arn_unknown]) == set()
	_judged([_statement({"effect": "Deny", "actions": ["*"]})], [_arn_unknown]) == set()
	_judged([_statement({"actions": ["*"], "resources": ["arn:aws:s3:::example/*"]})], [{"actions": [false], "resources": [false]}]) == set()
	_judged([_statement({"actions": ["*"], "resources": ["*"]})], [{}]) == {"AAC-TF-009"}
	_judged([_statement({}), _statement({"actions": ["*"], "resources": ["*", null]})], [_arn_unknown, {"resources": [false, true]}]) == {"AAC-TF-009"}
	_judged([_statement({"actions": null, "not_actions": ["iam:*"], "resources": ["*"]})], [{}]) == {"AAC-TF-009"}
}

test_data_document_that_cannot_be_read_is_denied if {
	_judged([_statement({"actions": ["*"]})], [_arn_unknown]) == {"AAC-TF-012"}
	_judged([_statement({"actions": null, "not_actions": ["iam:*"]})], [_arn_unknown]) == {"AAC-TF-012"}
	_judged([_statement({"actions": [null]})], [{"actions": [true]}]) == {"AAC-TF-012"}
	_judged([_statement({"effect": null})], [{"effect": true}]) == {"AAC-TF-012"}
	_judged([_statement({}), _statement({"actions": null})], [_arn_unknown, {"actions": true}]) == {"AAC-TF-012"}
	_judged(null, true) == {"AAC-TF-012"}
	_judged([], []) == {"AAC-TF-012"}
	_judged([_statement({}), null], [_arn_unknown, true]) == {"AAC-TF-012"}
	_judged([_statement({"effect": "Maybe"})], [_arn_unknown]) == {"AAC-TF-012"}
	every other in [{"source_policy_documents": ["{}"]}, {"override_policy_documents": [null]}, {"source_json": "{}"}, {"override_json": "{}"}] {
		_ids(_iam(_document([_statement({})], [_arn_unknown], other), _refs))[0] == {"AAC-TF-012"}
	}
}

test_unknown_policy_that_is_not_one_document_is_denied_with_the_way_out if {
	read := _document([_statement({})], [_arn_unknown], {})
	every references in [["aws_s3_bucket.b.arn", "aws_s3_bucket.b"], array.concat(_refs, ["data.aws_iam_policy_document.other.json"]), ["data.aws_iam_policy_document.other.json", "data.aws_iam_policy_document.other"], []] {
		doc := _iam(read, references)
		_ids(doc)[0] == {"AAC-TF-012"}
		some v in plan.violation with input as doc
		contains(v, "data.aws_iam_policy_document")
	}
}

# with count or for_each every instance is judged
test_every_instance_of_the_document_is_judged if {
	good := object.union(_document([_statement({})], [_arn_unknown], {}), {"address": "data.aws_iam_policy_document.d[0]"})
	bad := object.union(_document([_statement({"actions": ["*"], "resources": ["*"]})], [{}], {}), {"address": "data.aws_iam_policy_document.d[1]"})
	base := _iam(good, ["data.aws_iam_policy_document.d[0].json", "data.aws_iam_policy_document.d[0]", "data.aws_iam_policy_document.d"])
	_ids(base)[0] == set()
	_ids(json.patch(base, [{"op": "add", "path": "/resource_changes/-", "value": bad}]))[0] == {"AAC-TF-009"}

	# data.aws_iam_policy_document.d[each.key].json and d[count.index].json name the document without its instance
	every which in ["each.key", "count.index"] {
		by_key := _iam(good, ["data.aws_iam_policy_document.d", which])
		_ids(by_key)[0] == set()
		_ids(json.patch(by_key, [{"op": "add", "path": "/resource_changes/-", "value": bad}]))[0] == {"AAC-TF-009"}
	}
	_ids(_iam(good, ["data.aws_iam_policy_document.d", "each.value"]))[0] == {"AAC-TF-012"}
}

# The plan does not show a function around the document (replace(), jsonencode(concat(jsondecode(...)))). The report
# names every policy that was judged by a document, and the note changes no decision.
test_policy_judged_by_its_document_has_an_advisory_note if {
	visible := plan.compliance_report with input as _iam(_document([_statement({})], [_arn_unknown], {}), _refs)
	visible.allow == true
	visible.compliant == true
	visible.violations == []
	count(visible.advisory_notes) == 1
	startswith(visible.advisory_notes[0], "aws_iam_policy.p was judged by the statements of data.aws_iam_policy_document.d.")

	denied := plan.compliance_report with input as _iam(_document(null, true, {}), _refs)
	denied.allow == false
	denied.advisory_notes == []

	known := plan.compliance_report with input as {"format_version": "1.2", "resource_changes": []}
	known.advisory_notes == []
}

# ── bucket encryption by a resource with for_each ────────────────────────────
_bucket(address) := _change(address, "aws_s3_bucket", {}, {"bucket": true, "acl": true})

_encryption(address) := _change(address, "aws_s3_bucket_server_side_encryption_configuration", {"rule": [{}]}, {"bucket": true})

_for_each(references, each_references) := {"resources": [
	{"address": "aws_s3_bucket.c", "expressions": {}},
	{"address": "aws_s3_bucket.other", "expressions": {}},
	{"address": "aws_s3_bucket_server_side_encryption_configuration.e", "expressions": {"bucket": {"references": references}}, "for_each_expression": {"references": each_references}},
]}

test_encryption_for_each_over_the_buckets if {
	changes := [_bucket("aws_s3_bucket.c[\"a\"]"), _encryption("aws_s3_bucket_server_side_encryption_configuration.e[\"a\"]")]
	each := ["each.value.id", "each.value"]
	_ids(_plan(changes, _for_each(each, ["aws_s3_bucket.c"]))) == [set(), set()]
	_ids(_plan(changes, _for_each(each, ["aws_s3_bucket.other"])))[0] == {"AAC-TF-001"}

	# a local value hides which bucket is meant
	_ids(_plan(changes, _for_each(each, ["local.buckets"])))[0] == {"AAC-TF-001"}

	# a choice between two buckets encrypts one of them
	_ids(_plan(changes, _for_each(["aws_s3_bucket.c", "aws_s3_bucket.other"], [])))[0] == {"AAC-TF-001"}
	more := array.concat(changes, [_bucket("aws_s3_bucket.c[\"b\"]")])
	_ids(_plan(more, _for_each(each, ["aws_s3_bucket.c"])))[0] == {"AAC-TF-001"}
}

# ── actions that propose nothing ─────────────────────────────────────────────
test_forget_and_no_op_are_not_judged if {
	forget := {"address": "aws_vpc.x", "mode": "managed", "type": "aws_vpc", "change": {"actions": ["forget"], "before": {}, "after": null, "after_unknown": {}}}
	_ids(_plan([forget], {})) == [set(), set()]
	_ids(_plan([_untagged(["no-op"])], {})) == [set(), set()]
	every actions in [["create"], ["update"], ["delete", "create"], ["create", "forget"]] {
		_ids(_plan([_untagged(actions)], {"resources": [{"address": "aws_vpc.x", "expressions": {}}]})) == [{"AAC-TF-010"}, {"SENTINEL-TF-001"}]
	}
}

_untagged(actions) := {"address": "aws_vpc.x", "mode": "managed", "type": "aws_vpc", "change": {"actions": actions, "before": {}, "after": {"tags": null}, "after_unknown": {}}}
