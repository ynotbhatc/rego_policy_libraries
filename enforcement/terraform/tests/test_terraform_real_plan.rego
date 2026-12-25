# Both Terraform gates on a plan that Terraform itself wrote, and on one change at a time to it.
#
# `real_plan` is the output of `terraform show -json` (Terraform 1.5.7, hashicorp/aws 6.75.0) for an ordinary
# configuration, reduced to the attributes the gates read: buckets in a module with count and for_each, encrypted by
# the separate resource, default_tags, a security group with inline rules, an IAM policy with one statement as an
# object. Both gates must allow it: a gate that denies ordinary plans gets switched off.
package enforcement.terraform.real_plan_test

import rego.v1

import data.enforcement.terraform.plan
import data.sentinel.terraform as sentinel

# (Held in a list, so that scripts/check_bad_input_fails.py does not take it for an all-pass fixture: such a fixture may
# hold only facts the gates read, and a whole plan holds many they do not. plan_pass and good_plan are the fixtures.)
_plans := [{
	"format_version": "1.2",
	"terraform_version": "1.5.7",
	"resource_changes": [
		{
			"address": "data.aws_security_group.read",
			"mode": "data",
			"type": "aws_security_group",
			"change": {
				"actions": ["read"],
				"before": null,
				"after": {},
				"after_unknown": {
					"name": true,
					"region": true,
					"tags": true,
				},
			},
		},
		{
			"address": "aws_db_instance.main",
			"mode": "managed",
			"type": "aws_db_instance",
			"change": {
				"actions": ["create"],
				"before": null,
				"after": {
					"publicly_accessible": false,
					"region": "us-east-1",
					"storage_encrypted": true,
					"tags": null,
					"tags_all": {
						"CostCenter": "cc-1",
						"Environment": "prod",
						"Owner": "platform",
					},
				},
				"after_unknown": {"tags_all": {}},
			},
		},
		{
			"address": "aws_iam_role.app",
			"mode": "managed",
			"type": "aws_iam_role",
			"change": {
				"actions": ["create"],
				"before": null,
				"after": {
					"tags": null,
					"tags_all": {
						"CostCenter": "cc-1",
						"Environment": "prod",
						"Owner": "platform",
					},
				},
				"after_unknown": {
					"inline_policy": true,
					"name": true,
					"tags_all": {},
				},
			},
		},
		{
			"address": "aws_iam_role_policy.app",
			"mode": "managed",
			"type": "aws_iam_role_policy",
			"change": {
				"actions": ["create"],
				"before": null,
				"after": {"policy": "{\"Version\":\"2012-10-17\",\"Statement\":{\"Action\":\"s3:GetObject\",\"Effect\":\"Allow\",\"Resource\":\"arn:aws:s3:::example/*\"}}"},
				"after_unknown": {"name": true},
			},
		},
		{
			"address": "aws_instance.app",
			"mode": "managed",
			"type": "aws_instance",
			"change": {
				"actions": ["create"],
				"before": null,
				"after": {
					"metadata_options": [{
						"http_endpoint": "enabled",
						"http_protocol_ipv6": "disabled",
						"http_tokens": "required",
					}],
					"region": "us-east-1",
					"tags": null,
					"tags_all": {
						"CostCenter": "cc-1",
						"Environment": "prod",
						"Owner": "platform",
					},
				},
				"after_unknown": {
					"associate_public_ip_address": true,
					"metadata_options": [{
						"http_put_response_hop_limit": true,
						"instance_metadata_tags": true,
					}],
					"tags_all": {},
				},
			},
		},
		{
			"address": "aws_security_group.db",
			"mode": "managed",
			"type": "aws_security_group",
			"change": {
				"actions": ["create"],
				"before": null,
				"after": {
					"ingress": [{
						"cidr_blocks": ["10.0.0.0/8"],
						"description": "",
						"from_port": 5432,
						"ipv6_cidr_blocks": [],
						"prefix_list_ids": [],
						"protocol": "tcp",
						"security_groups": [],
						"self": false,
						"to_port": 5432,
					}],
					"name": "db",
					"region": "us-east-1",
					"tags": null,
					"tags_all": {
						"CostCenter": "cc-1",
						"Environment": "prod",
						"Owner": "platform",
					},
				},
				"after_unknown": {
					"ingress": [{
						"cidr_blocks": [false],
						"ipv6_cidr_blocks": [],
						"prefix_list_ids": [],
						"security_groups": [],
					}],
					"tags_all": {},
				},
			},
		},
		{
			"address": "aws_vpc_security_group_ingress_rule.https",
			"mode": "managed",
			"type": "aws_vpc_security_group_ingress_rule",
			"change": {
				"actions": ["create"],
				"before": null,
				"after": {
					"cidr_ipv4": null,
					"cidr_ipv6": "::/0",
					"from_port": 443,
					"ip_protocol": "tcp",
					"region": "us-east-1",
					"tags": {
						"CostCenter": "cc-1",
						"Environment": "prod",
						"Owner": "platform",
					},
					"tags_all": {
						"CostCenter": "cc-1",
						"Environment": "prod",
						"Owner": "platform",
					},
					"to_port": 443,
				},
				"after_unknown": {
					"tags": {},
					"tags_all": {},
				},
			},
		},
		{
			"address": "module.logs[\"eu\"].aws_s3_bucket.logs[0]",
			"mode": "managed",
			"type": "aws_s3_bucket",
			"change": {
				"actions": ["create"],
				"before": null,
				"after": {
					"region": "us-east-1",
					"tags": null,
					"tags_all": {
						"CostCenter": "cc-1",
						"Environment": "prod",
						"Owner": "platform",
					},
				},
				"after_unknown": {
					"acl": true,
					"bucket": true,
					"grant": true,
					"policy": true,
					"server_side_encryption_configuration": true,
					"tags_all": {},
				},
			},
		},
		{
			"address": "module.logs[\"eu\"].aws_s3_bucket.logs[1]",
			"mode": "managed",
			"type": "aws_s3_bucket",
			"change": {
				"actions": ["create"],
				"before": null,
				"after": {
					"region": "us-east-1",
					"tags": null,
					"tags_all": {
						"CostCenter": "cc-1",
						"Environment": "prod",
						"Owner": "platform",
					},
				},
				"after_unknown": {
					"acl": true,
					"bucket": true,
					"grant": true,
					"policy": true,
					"server_side_encryption_configuration": true,
					"tags_all": {},
				},
			},
		},
		{
			"address": "module.logs[\"eu\"].aws_s3_bucket_acl.logs",
			"mode": "managed",
			"type": "aws_s3_bucket_acl",
			"change": {
				"actions": ["create"],
				"before": null,
				"after": {
					"acl": "private",
					"region": "us-east-1",
				},
				"after_unknown": {
					"access_control_policy": true,
					"bucket": true,
				},
			},
		},
		{
			"address": "module.logs[\"eu\"].aws_s3_bucket_server_side_encryption_configuration.logs[0]",
			"mode": "managed",
			"type": "aws_s3_bucket_server_side_encryption_configuration",
			"change": {
				"actions": ["create"],
				"before": null,
				"after": {
					"region": "us-east-1",
					"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}]}],
				},
				"after_unknown": {
					"bucket": true,
					"rule": [{
						"apply_server_side_encryption_by_default": [{"kms_master_key_id": true}],
						"blocked_encryption_types": true,
						"bucket_key_enabled": true,
					}],
				},
			},
		},
		{
			"address": "module.logs[\"eu\"].aws_s3_bucket_server_side_encryption_configuration.logs[1]",
			"mode": "managed",
			"type": "aws_s3_bucket_server_side_encryption_configuration",
			"change": {
				"actions": ["create"],
				"before": null,
				"after": {
					"region": "us-east-1",
					"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}]}],
				},
				"after_unknown": {
					"bucket": true,
					"rule": [{
						"apply_server_side_encryption_by_default": [{"kms_master_key_id": true}],
						"blocked_encryption_types": true,
						"bucket_key_enabled": true,
					}],
				},
			},
		},
	],
	"configuration": {"root_module": {
		"resources": [
			{
				"address": "aws_db_instance.main",
				"mode": "managed",
				"type": "aws_db_instance",
				"name": "main",
				"expressions": {"storage_encrypted": {"constant_value": true}},
			},
			{
				"address": "aws_iam_role.app",
				"mode": "managed",
				"type": "aws_iam_role",
				"name": "app",
				"expressions": {},
			},
			{
				"address": "aws_iam_role_policy.app",
				"mode": "managed",
				"type": "aws_iam_role_policy",
				"name": "app",
				"expressions": {"policy": {}},
			},
			{
				"address": "aws_instance.app",
				"mode": "managed",
				"type": "aws_instance",
				"name": "app",
				"expressions": {"metadata_options": [{"http_tokens": {"constant_value": "required"}}]},
			},
			{
				"address": "aws_security_group.db",
				"mode": "managed",
				"type": "aws_security_group",
				"name": "db",
				"expressions": {
					"ingress": {"constant_value": [{
						"cidr_blocks": ["10.0.0.0/8"],
						"description": null,
						"from_port": 5432,
						"ipv6_cidr_blocks": null,
						"prefix_list_ids": null,
						"protocol": "tcp",
						"security_groups": null,
						"self": null,
						"to_port": 5432,
					}]},
					"name": {"constant_value": "db"},
				},
			},
			{
				"address": "aws_vpc_security_group_ingress_rule.https",
				"mode": "managed",
				"type": "aws_vpc_security_group_ingress_rule",
				"name": "https",
				"expressions": {
					"cidr_ipv6": {"constant_value": "::/0"},
					"from_port": {"constant_value": 443},
					"ip_protocol": {"constant_value": "tcp"},
					"tags": {"constant_value": {
						"CostCenter": "cc-1",
						"Environment": "prod",
						"Owner": "platform",
					}},
					"to_port": {"constant_value": 443},
				},
			},
			{
				"address": "data.aws_security_group.read",
				"mode": "data",
				"type": "aws_security_group",
				"name": "read",
				"expressions": {},
			},
		],
		"module_calls": {"logs": {
			"source": "./logs",
			"module": {"resources": [
				{
					"address": "aws_s3_bucket.logs",
					"mode": "managed",
					"type": "aws_s3_bucket",
					"name": "logs",
					"expressions": {},
				},
				{
					"address": "aws_s3_bucket_acl.logs",
					"mode": "managed",
					"type": "aws_s3_bucket_acl",
					"name": "logs",
					"expressions": {
						"acl": {"constant_value": "private"},
						"bucket": {"references": [
							"aws_s3_bucket.logs[0].id",
							"aws_s3_bucket.logs[0]",
							"aws_s3_bucket.logs",
						]},
					},
				},
				{
					"address": "aws_s3_bucket_server_side_encryption_configuration.logs",
					"mode": "managed",
					"type": "aws_s3_bucket_server_side_encryption_configuration",
					"name": "logs",
					"expressions": {
						"bucket": {"references": [
							"aws_s3_bucket.logs",
							"count.index",
						]},
						"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": {"constant_value": "AES256"}}]}],
					},
				},
			]},
		}},
	}},
}]

_tags := {"Environment": "prod", "Owner": "platform", "CostCenter": "cc-1"}

_empty_plan := {"format_version": "1.2", "resource_changes": [], "configuration": {"root_module": {"resources": []}}}

# a plan of one resource; `args` are the argument names its configuration shows
_with(type, after, unknown, args) := json.patch(_empty_plan, [
	{"op": "add", "path": "/resource_changes/-", "value": {
		"address": sprintf("%s.x", [type]), "mode": "managed", "type": type,
		"change": {"actions": ["create"], "before": null, "after": object.union({"tags": _tags}, after), "after_unknown": unknown},
	}},
	{"op": "add", "path": "/configuration/root_module/resources/-", "value": {
		"address": sprintf("%s.x", [type]), "mode": "managed", "type": type, "name": "x",
		"expressions": {a: {} | some a in args},
	}},
])

_plan_ids(doc) := ids if {
	found := plan.findings with input as doc
	ids := {f.control_id | some f in found; startswith(f.resource, "aws_")}
}

_sentinel_ids(doc) := ids if {
	found := sentinel.violations with input as doc
	ids := {split(v, ":")[0] | some v in found}
}

# the ids each gate reports for the added resource: [enforcement.terraform.plan, sentinel.terraform]
_ids(doc) := [_plan_ids(doc), _sentinel_ids(doc)]

_allowed(doc) if {
	plan.allow with input as doc
	sentinel.allow with input as doc
}

test_real_plan_is_allowed if _allowed(_plans[0])

# ── IAM: one value or a list, in Statement, Action and Resource ──────────────
_admin_documents := [
	{"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}},
	{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}]},
	{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*:*", "Resource": "arn:aws:*"}]},
	{"Version": "2012-10-17", "Statement": {"Effect": "Allow", "NotAction": "iam:DeleteUser", "Resource": "*"}},
	{"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": "*", "NotResource": "arn:aws:s3:::x"}},
]

test_admin_policy_is_denied_in_every_shape_and_type if {
	every doc in _admin_documents {
		every type in ["aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"] {
			_plan_ids(_with(type, {"policy": json.marshal(doc)}, {}, ["policy"])) == {"AAC-TF-009"}
		}
		inline := _with("aws_iam_role", {"inline_policy": [{"name": "x", "policy": json.marshal(doc)}]}, {"inline_policy": [{}]}, ["inline_policy"])
		_plan_ids(inline) == {"AAC-TF-009"}
	}
}

test_ordinary_iam_policies_are_allowed if {
	every doc in [
		{"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}},
		{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::example/*"}]},
		{"Version": "2012-10-17", "Statement": {"Effect": "Deny", "Action": "*", "Resource": "*"}},
		{"Version": "2012-10-17", "Statement": {"Effect": "Deny", "NotAction": "sts:*", "Resource": "*"}},
	] {
		_allowed(_with("aws_iam_policy", {"policy": json.marshal(doc)}, {}, ["policy"]))
	}
	every none in [{}, {"name": "", "policy": ""}, {"name": null, "policy": null}] {
		_allowed(_with("aws_iam_role", {"inline_policy": [none]}, {"inline_policy": [{}]}, ["inline_policy"]))
	}
	_plan_ids(_with("aws_iam_role", {"inline_policy": [{"name": "x", "policy": ""}]}, {}, ["inline_policy"])) == {"AAC-TF-009"}
}

test_unreadable_iam_policy_is_denied if {
	every raw in ["not json", "{}", "[]", "", null, 7, "{\"Statement\":[]}", "{\"Statement\":\"*\"}", "{\"Statement\":[{\"Effect\":\"allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"] {
		_plan_ids(_with("aws_iam_policy", {"policy": raw}, {}, ["policy"])) == {"AAC-TF-009"}
	}
}

# ── values that are unknown at plan time ─────────────────────────────────────
test_unknown_judged_attribute_is_denied_and_named if {
	cases := [
		["aws_iam_policy", {}, {"policy": true}, "policy"],
		["aws_db_instance", {"storage_encrypted": true}, {"publicly_accessible": true}, "publicly_accessible"],
		["aws_rds_cluster_instance", {}, {"publicly_accessible": true}, "publicly_accessible"],
		["aws_instance", {"metadata_options": [{"http_tokens": "required"}]}, {"associate_public_ip_address": true}, "associate_public_ip_address"],
		["aws_iam_role", {}, {"inline_policy": true}, "inline_policy"],
		["aws_iam_role", {"inline_policy": [{"name": "x"}]}, {"inline_policy": [{"policy": true}]}, "inline_policy"],
	]
	every c in cases {
		doc := _with(c[0], c[1], c[2], [c[3]])
		_plan_ids(doc) == {"AAC-TF-012"}
		found := plan.findings with input as doc
		some f in found
		contains(f.description, sprintf("%s is not known until apply", [c[3]]))
	}
}

test_unknown_attribute_of_both_gates_is_denied if {
	cases := [
		["aws_security_group", {}, {"ingress": true}, "ingress"],
		["aws_security_group", {"ingress": [null]}, {"ingress": [true]}, "ingress"],
		["aws_security_group", {"ingress": [{"protocol": "tcp", "from_port": 22, "to_port": 22}]}, {"ingress": [{"cidr_blocks": true}]}, "ingress"],
		["aws_security_group", {"ingress": [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": ["10.0.0.0/8", null]}]}, {"ingress": [{"cidr_blocks": [false, true]}]}, "ingress"],
		["aws_security_group", {"ingress": [{}]}, {"ingress": [{"cidr_blocks": true, "from_port": true, "to_port": true, "protocol": true}]}, "dynamic blocks are not in the configuration"],
		["aws_security_group_rule", {"type": "ingress", "protocol": "tcp", "from_port": 22, "to_port": 22}, {"cidr_blocks": true}, "cidr_blocks"],
		["aws_security_group_rule", {"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": ["10.0.0.0/8"]}, {"type": true}, "type"],
		["aws_vpc_security_group_ingress_rule", {"ip_protocol": "tcp", "from_port": 22, "to_port": 22}, {"cidr_ipv4": true}, "cidr_ipv4"],
		["aws_s3_bucket_acl", {}, {"acl": true, "access_control_policy": true}, "acl"],
		["aws_s3_bucket_acl", {}, {"access_control_policy": true}, "dynamic blocks are not in the configuration"],
		["aws_s3_bucket_acl", {"access_control_policy": [{"grant": [{"grantee": [{"type": "Group"}]}]}]}, {"access_control_policy": [{"grant": [{"grantee": [{"uri": true}]}]}]}, "access_control_policy"],
		["aws_vpc", {}, {"region": true}, "region"],
	]
	every c in cases {
		_ids(_with(c[0], c[1], c[2], [c[3]])) == [{"AAC-TF-012"}, {"SENTINEL-TF-005"}]
	}
}

# a plan without its configuration cannot show that nobody set the argument
test_unknown_attribute_without_configuration_is_denied if {
	doc := object.remove(_with("aws_security_group", {}, {"ingress": true}, []), ["configuration"])
	"AAC-TF-012" in _plan_ids(doc)
	"SENTINEL-TF-005" in _sentinel_ids(doc)
}

# arguments nobody set, computed by the provider: the ordinary new bucket, instance and role
test_unknown_attribute_nobody_set_is_allowed if {
	_allowed(_with("aws_instance", {"metadata_options": [{"http_tokens": "required"}]}, {"associate_public_ip_address": true}, ["metadata_options"]))
	_allowed(_with("aws_iam_role", {}, {"inline_policy": true}, []))
	_allowed(_with("aws_s3_bucket_acl", {"acl": "private"}, {"access_control_policy": true}, ["acl"]))
	bucket := _with("aws_s3_bucket", {"server_side_encryption_configuration": [{"rule": [{}]}]}, {"acl": true, "grant": true, "region": true}, [])
	_allowed(bucket)

	# an unknown source on a port that is not sensitive, and a rule whose source is another security group
	_allowed(_with("aws_security_group", {"ingress": [{"protocol": "tcp", "from_port": 443, "to_port": 443}]}, {"ingress": [{"cidr_blocks": true}]}, ["ingress"]))
	_allowed(_with("aws_security_group", {"ingress": [{"protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_blocks": []}]}, {"ingress": [{"cidr_blocks": [], "security_groups": true}]}, ["ingress"]))
	_allowed(_with("aws_vpc_security_group_ingress_rule", {"ip_protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_ipv4": null}, {"referenced_security_group_id": true}, []))
}

# A new group whose rules are resources of their own. Terraform marks the whole ingress unknown only when nobody wrote
# one; see test_terraform_unset_arguments.rego for what a dynamic block looks like.
test_security_group_without_inline_rules_is_allowed if {
	_allowed(_with("aws_security_group", {}, {"ingress": true}, ["name"]))
	_allowed(_with("aws_default_security_group", {}, {"ingress": true}, []))
}

# ── the whole internet, in both address families and every rule type ─────────
_open_rules := [
	["aws_security_group", {"ingress": [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": [], "ipv6_cidr_blocks": ["::/0"]}]}],
	["aws_security_group", {"ingress": {"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}}],
	["aws_default_security_group", {"ingress": [{"protocol": "-1", "from_port": 0, "to_port": 0, "cidr_blocks": ["0.0.0.0/0"]}]}],
	["aws_security_group_rule", {"type": "ingress", "protocol": "tcp", "from_port": 22, "to_port": 22, "ipv6_cidr_blocks": ["0:0:0:0:0:0:0:0/0"]}],
	["aws_vpc_security_group_ingress_rule", {"ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv4": "0.0.0.0/0"}],
	["aws_vpc_security_group_ingress_rule", {"ip_protocol": "tcp", "from_port": 20, "to_port": 30, "cidr_ipv6": "::/0"}],
	["aws_vpc_security_group_ingress_rule", {"ip_protocol": "-1", "cidr_ipv4": "0.0.0.0/0"}],
	["aws_vpc_security_group_ingress_rule", {"ip_protocol": "TCP", "cidr_ipv4": "0.0.0.0/0"}],
	["aws_security_group", {"ingress": [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/1", "128.0.0.0/1"]}]}],
	["aws_vpc_security_group_ingress_rule", {"ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv4": "128.0.0.0/1"}],
	["aws_vpc_security_group_ingress_rule", {"ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv6": "2000::/3"}],
	["aws_vpc_security_group_ingress_rule", {"ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv6": "::ffff:0:0/96"}],
	["aws_security_group", {"ingress": [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"]}]}],
]

test_world_open_ingress_is_denied_in_every_shape if {
	every c in _open_rules {
		_ids(_with(c[0], c[1], {}, ["ingress"])) == [{"AAC-TF-006"}, {"SENTINEL-TF-002"}]
	}
}

test_egress_and_scoped_rules_are_allowed if {
	_allowed(_with("aws_security_group_rule", {"type": "egress", "protocol": "-1", "from_port": 0, "to_port": 0, "cidr_blocks": ["0.0.0.0/0"]}, {}, []))
	_allowed(_with("aws_vpc_security_group_ingress_rule", {"ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv4": "10.0.0.0/8", "cidr_ipv6": null}, {}, []))
	_allowed(_with("aws_vpc_security_group_ingress_rule", {"ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv6": "fd00::/8"}, {}, []))
	_allowed(_with("aws_vpc_security_group_ingress_rule", {"ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv6": "::ffff:10.0.0.0/104"}, {}, []))
	_allowed(_with("aws_vpc_security_group_ingress_rule", {"ip_protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_ipv4": "10.0.0.0/30"}, {}, []))

	# protocols without ports: ESP, GRE, ICMP
	every rule in [{"ip_protocol": "50"}, {"ip_protocol": "47"}, {"ip_protocol": "icmp", "from_port": -1, "to_port": -1}, {"ip_protocol": "icmpv6", "from_port": -1, "to_port": -1}] {
		_allowed(_with("aws_vpc_security_group_ingress_rule", object.union({"cidr_ipv4": "0.0.0.0/0"}, rule), {}, []))
	}
}

test_unreadable_ingress_is_denied if {
	every ingress in ["open", [7], [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": [7]}], [{"protocol": "tcp", "from_port": 22, "to_port": 22, "cidr_blocks": {"a": 1}}]] {
		_denied(_with("aws_security_group", {"ingress": ingress}, {}, ["ingress"]))
	}
}

_denied(doc) if {
	count(_plan_ids(doc)) > 0
	count(_sentinel_ids(doc)) > 0
}

# ── public buckets ───────────────────────────────────────────────────────────
test_public_bucket_is_denied if {
	every acl in ["public-read", "public-read-write", "authenticated-read"] {
		_ids(_with("aws_s3_bucket_acl", {"acl": acl}, {}, ["acl"])) == [{"AAC-TF-002"}, {"SENTINEL-TF-004"}]
	}
	everyone := "http://acs.amazonaws.com/groups/global/AllUsers"
	_ids(_with("aws_s3_bucket_acl", {"acl": null, "access_control_policy": [{"grant": [{"permission": "READ", "grantee": [{"type": "Group", "uri": everyone}]}]}]}, {}, [])) == [{"AAC-TF-002"}, {"SENTINEL-TF-004"}]
	_ids(_with("aws_s3_bucket", {"server_side_encryption_configuration": [{"rule": [{}]}], "grant": [{"type": "Group", "uri": everyone}]}, {}, [])) == [{"AAC-TF-002"}, {"SENTINEL-TF-004"}]
	_denied(_with("aws_s3_bucket_acl", {"acl": ["public-read"]}, {}, ["acl"]))
}

# ── bucket encryption by the separate resource ───────────────────────────────
_module := "module.logs[\"eu\"]."

_without(address) := object.union(object.remove(_plans[0], ["resource_changes"]), {"resource_changes": [c | some c in _plans[0].resource_changes; c.address != address]})

test_bucket_without_its_encryption_resource_is_denied if {
	# two buckets, one encryption resource: which one is missing cannot be told, both are findings
	# (the document is the whole plan, held in a list for the reason given at _plans)
	some doc in [_without(concat("", [_module, "aws_s3_bucket_server_side_encryption_configuration.logs[1]"]))]
	found := plan.findings with input as doc
	{f.control_id | some f in found} == {"AAC-TF-001"}

	# an encryption resource that belongs to another bucket does not count
	other := _with("aws_s3_bucket", {}, {}, [])
	_plan_ids(other) == {"AAC-TF-001"}
}

test_encryption_resource_with_the_same_known_bucket_name_counts if {
	sse := _with("aws_s3_bucket_server_side_encryption_configuration", {"bucket": "example-logs", "rule": [{}]}, {}, [])
	bucket := {"address": "aws_s3_bucket.y", "mode": "managed", "type": "aws_s3_bucket", "change": {"actions": ["create"], "after": {"bucket": "example-logs", "tags": _tags}, "after_unknown": {}}}
	row := {"op": "add", "path": "/configuration/root_module/resources/-", "value": {"address": "aws_s3_bucket.y", "mode": "managed", "type": "aws_s3_bucket", "name": "y", "expressions": {}}}
	_allowed(json.patch(sse, [{"op": "add", "path": "/resource_changes/-", "value": bucket}, row]))
	_plan_ids(json.patch(sse, [{"op": "add", "path": "/resource_changes/-", "value": json.patch(bucket, [{"op": "replace", "path": "/change/after/bucket", "value": "other"}])}, row])) == {"AAC-TF-001"}
}

# ── tags, sensitive values, failed plans ─────────────────────────────────────
test_untagged_taggable_resource_is_denied if {
	doc := json.patch(_plans[0], [
		{"op": "add", "path": "/resource_changes/-", "value": {"address": "aws_vpc.x", "mode": "managed", "type": "aws_vpc", "change": {"actions": ["create"], "after": {"tags": null, "tags_all": {}}, "after_unknown": {"tags_all": {}}}}},
		{"op": "add", "path": "/configuration/root_module/resources/-", "value": {"address": "aws_vpc.x", "mode": "managed", "type": "aws_vpc", "name": "x", "expressions": {}}},
	])
	_ids(doc) == [{"AAC-TF-010"}, {"SENTINEL-TF-001"}]

	# a document that is not a whole plan does not prove that the type has no tags
	partial := {"resource_changes": [{"address": "aws_vpc.x", "type": "aws_vpc", "change": {"actions": ["create"], "after": {}, "after_unknown": {}}}]}
	_ids(partial) == [{"AAC-TF-010"}, {"SENTINEL-TF-001"}]
}

# an Auto Scaling group has tag blocks and no tags argument
_group(blocks) := {"format_version": "1.2", "resource_changes": [{
	"address": "aws_autoscaling_group.x", "type": "aws_autoscaling_group",
	"change": {"actions": ["create"], "after": {"tag": blocks}, "after_unknown": {"id": true}},
}]}

test_auto_scaling_group_tags_are_blocks if {
	_allowed(_group([{"key": k, "value": v, "propagate_at_launch": true} | some k, v in _tags]))
	_ids(_group([{"key": "Owner", "value": "platform"}])) == [{"AAC-TF-010"}, {"SENTINEL-TF-001"}]
	_ids(_group([])) == [{"AAC-TF-010"}, {"SENTINEL-TF-001"}]
}

test_sensitive_value_is_judged_and_not_printed if {
	masked := json.patch(_with("aws_vpc", {"region": "hidden-region-1"}, {}, ["region"]), [{"op": "add", "path": "/resource_changes/0/change/after_sensitive", "value": {"region": true}}])
	_ids(masked) == [{"AAC-TF-011"}, {"SENTINEL-TF-003"}]
	every v in plan.violation {
		not contains(v, "hidden-region-1")
	} with input as masked
	every v in sentinel.violations {
		not contains(v, "hidden-region-1")
	} with input as masked
}

test_errored_plan_is_denied if {
	every bad in [true, "false", 1] {
		doc := object.union(_with("aws_vpc", {}, {}, []), {"errored": bad})
		not plan.allow with input as doc
		not sentinel.allow with input as doc
	}
	_allowed(object.union(_with("aws_vpc", {}, {}, []), {"errored": false}))
}

test_after_unknown_leaf_that_is_not_a_boolean_is_denied if {
	every bad in [null, "true", 1] {
		_ids(_with("aws_iam_policy", {}, {"policy": bad}, ["policy"]))[1] == {"SENTINEL-TF-000"}
		found := plan.findings with input as _with("aws_iam_policy", {}, {"policy": bad}, ["policy"])
		"AAC-TF-000" in {f.control_id | some f in found}
	}
}

test_after_unknown_of_the_wrong_type_is_denied if {
	every bad in [null, true, "ingress", []] {
		doc := json.patch(_with("aws_vpc", {}, {}, []), [{"op": "replace", "path": "/resource_changes/0/change/after_unknown", "value": bad}])
		not plan.allow with input as doc
		not sentinel.allow with input as doc
	}
}

# ── the configuration that tells unset from unknown ──────────────────────────
# both gates, every finding (the plan gate's configuration findings name the plan, not a resource)
_all_ids(doc) := [{f.control_id | some f in plan.findings with input as doc}, _sentinel_ids(doc)]

# both gates deny, and each says that the document is malformed (unknown values it then cannot clear come beside it)
_refused(doc) if {
	[plans, sentinels] := _all_ids(doc)
	"AAC-TF-000" in plans
	"SENTINEL-TF-000" in sentinels
	not plan.allow with input as doc
	not sentinel.allow with input as doc
}

test_configuration_of_another_shape_is_refused if {
	every path, value in {
		"/configuration": "banana",
		"/configuration/root_module": [],
		"/configuration/root_module/resources": "banana",
		"/configuration/root_module/resources/0": "banana",
		"/configuration/root_module/module_calls": [],
		"/configuration/root_module/module_calls/logs": "banana",
		"/configuration/root_module/module_calls/logs/module/resources/0": {},
	} {
		_refused(json.patch(_plans[0], [{"op": "replace", "path": path, "value": value}]))
	}
	every path in ["/configuration/root_module", "/configuration/root_module/module_calls/logs/module"] {
		_refused(json.patch(_plans[0], [{"op": "remove", "path": path}]))
	}
	_refused(json.patch(_plans[0], [{"op": "replace", "path": "/configuration", "value": null}]))
}

# Terraform leaves out a module's resources when it has none; a resource the plan changes is then not in it
test_changed_resource_missing_from_the_configuration_is_refused if {
	root := object.remove(_plans[0].configuration.root_module, ["resources"])
	doc := json.patch(_plans[0], [{"op": "replace", "path": "/configuration/root_module", "value": root}])
	_refused(doc)
	some v in sentinel.violations with input as doc
	contains(v, "'aws_db_instance.main' is not in the plan's configuration")

	# a module without resources, beside resources that are all in their modules, is a plan like any other
	empty_module := {"module_calls": {"none": {"source": "./none", "module": {}}}}
	_allowed(json.patch(_plans[0], [{"op": "add", "path": "/configuration/root_module/module_calls/none", "value": empty_module.module_calls.none}]))

	# a resource that is deleted has left the configuration
	deleted := {"address": "aws_vpc.gone", "mode": "managed", "type": "aws_vpc", "change": {"actions": ["delete"], "before": {}, "after": null}}
	_allowed(json.patch(_plans[0], [{"op": "add", "path": "/resource_changes/-", "value": deleted}]))
}

# Terraform leaves an unknown value out of change.after and marks it in after_unknown: a resource whose every argument is
# unknown has an empty after, and its marks still show that the type has no tags. With both halves empty nothing does.
_attachment(after, unknown) := json.patch(_plans[0], [
	{"op": "add", "path": "/resource_changes/-", "value": {"address": "aws_iam_role_policy_attachment.p", "mode": "managed", "type": "aws_iam_role_policy_attachment", "change": {"actions": ["create"], "before": null, "after": after, "after_unknown": unknown}}},
	{"op": "add", "path": "/configuration/root_module/resources/-", "value": {"address": "aws_iam_role_policy_attachment.p", "mode": "managed", "type": "aws_iam_role_policy_attachment", "name": "p", "expressions": {"role": {"references": ["aws_iam_role.app.name", "aws_iam_role.app"]}, "policy_arn": {"references": ["aws_iam_policy.p.arn", "aws_iam_policy.p"]}}}},
])

test_resource_of_unknown_arguments_without_tags_is_allowed if {
	_allowed(_attachment({}, {"id": true, "role": true, "policy_arn": true}))
	_allowed(_attachment({"role": "app", "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}, {"id": true}))
}

test_resource_with_nothing_rendered_does_not_prove_a_type_without_tags if {
	_ids(_attachment({}, {})) == [{"AAC-TF-010"}, {"SENTINEL-TF-001"}]
}
