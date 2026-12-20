# A value a rule needs and cannot read (missing prior state, masked, mistyped, unknown) is a deny with a reason that
# names it; the valid documents next to each case are allowed.
package provider_change.main_unreadable_test

import rego.v1

import data.provider_change.main

_tags := {"owner": "platform-team", "environment": "test"}

_doc(type, action, rest) := object.union({"kind": "provider_change", "version": 1, "address": "r.x", "resource_type": type, "action": action}, rest)

_create(type, state) := _doc(type, "create", {"prior_state": null, "planned_state": object.union({"tags": _tags}, state)})

_allowed(doc) if {
	d := main.decision with input as doc
	d.allow == true
	d.reasons == []
}

_denied(doc, needle) if {
	d := main.decision with input as doc
	d.allow == false
	some r in d.reasons
	contains(r, needle)
	every reason in d.reasons {
		not contains(reason, "__SENSITIVE__")
	}
}

# ── H2: delete and replace need the prior state ──────────────────────────────
test_delete_and_replace_without_prior_state_are_denied if {
	every action, planned in {"delete": null, "replace": {"tags": _tags}} {
		every prior in [null, {}, "state", [], true] {
			_denied(_doc("aws_instance", action, {"prior_state": prior, "planned_state": planned}), "prior_state must be a non-empty object")
		}
		_denied(_doc("aws_instance", action, {"planned_state": planned}), "prior_state must be a non-empty object")
	}
}

test_prior_tags_that_cannot_be_read_are_denied if {
	every field in ["tags", "tags_all", "labels"] {
		every bad in ["__SENSITIVE__", "protected=true", ["protected"], true] {
			doc := _doc("aws_instance", "delete", {"planned_state": null, "prior_state": object.union({"id": "i-1", "tags": _tags}, {field: bad})})
			_denied(doc, sprintf("prior_state.%s is masked or is not a map", [field]))
		}
	}
	_denied(_doc("aws_instance", "delete", {"planned_state": null, "prior_state": {"id": "i-1"}}), "shows none of its tag arguments")
	_denied(_doc("google_compute_instance", "delete", {"planned_state": null, "prior_state": {"id": "i-1", "tags": ["web"]}}), "shows none of its tag arguments")
}

test_ordinary_delete_and_replace_are_allowed if {
	_allowed(_doc("aws_instance", "delete", {"planned_state": null, "prior_state": {"id": "i-1", "tags": null, "tags_all": {}}}))
	_allowed(_doc("aws_instance", "delete", {"planned_state": null, "prior_state": {"id": "i-1", "tags": {"owner": "__SENSITIVE__"}}}))
	_allowed(_doc("aws_s3_bucket_versioning", "delete", {"planned_state": null, "prior_state": {"id": "example"}}))
	_allowed(_doc("aws_instance", "replace", {"planned_state": {"tags": _tags}, "prior_state": {"id": "i-1", "tags": _tags}}))
	_allowed(_doc("google_compute_instance", "delete", {"planned_state": null, "prior_state": {"id": "i-1", "tags": ["web"], "labels": null}}))
}

# Types whose tags have another name or shape. `protected` counts in each, and an untagged one can be deleted.
test_tags_are_read_where_the_type_carries_them if {
	every c in [
		["aws_autoscaling_group", {"tag": [{"key": "protected", "value": "true", "propagate_at_launch": true}]}, {"tag": []}],
		["google_container_cluster", {"resource_labels": {"protected": "true"}}, {"resource_labels": null}],
		["google_container_node_pool", {"node_config": [{"resource_labels": {"protected": "true"}}]}, {"node_config": [{"resource_labels": null}]}],
		["google_sql_database_instance", {"settings": [{"user_labels": {"protected": "true"}}]}, {"settings": [{"user_labels": {}}]}],
		["google_compute_disk", {"labels": null, "effective_labels": {"protected": "true"}}, {"labels": null, "effective_labels": {}}],
		["aws_instance", {"tags": {"protected": "true"}, "tags_all": {"protected": "false"}}, {"tags": {"protected": "false"}}],
	] {
		_denied(_doc(c[0], "delete", {"planned_state": null, "prior_state": object.union({"id": "x"}, c[1])}), "is tagged protected=true")
		_allowed(_doc(c[0], "delete", {"planned_state": null, "prior_state": object.union({"id": "x"}, c[2])}))
	}
	_denied(_doc("aws_autoscaling_group", "delete", {"planned_state": null, "prior_state": {"id": "x", "tag": [{"key": "__SENSITIVE__", "value": "true"}]}}), "prior_state.tag is masked or is not a map")
	_allowed(_doc("aws_autoscaling_group", "create", {"planned_state": {"tag": [{"key": "owner", "value": "a"}, {"key": "environment", "value": "test"}]}}))
	_allowed(_doc("google_container_cluster", "create", {"planned_state": {"resource_labels": _tags}}))
}

# ── M5: masked, mistyped, missing ────────────────────────────────────────────
_azure(rule) := object.union({"direction": "Inbound", "access": "Allow", "source_address_prefix": "10.0.0.0/8"}, rule)

_unreadable := [
	["aws_s3_bucket", {"acl": "__SENSITIVE__"}, "acl is masked"],
	["aws_s3_bucket", {"acl": ["public-read"]}, "acl has a type the rule cannot read"],
	["aws_s3_bucket_acl", {"access_control_policy": "__SENSITIVE__"}, "access_control_policy is masked"],
	["aws_s3_bucket_acl", {"access_control_policy": [{"grant": "__SENSITIVE__"}]}, "access_control_policy grant is masked"],
	["aws_s3_bucket_acl", {"access_control_policy": [{"grant": [{"grantee": [{"uri": "__SENSITIVE__"}]}]}]}, "access_control_policy grantee uri is masked"],
	["aws_security_group", {"ingress": "__SENSITIVE__"}, "ingress is masked"],
	["aws_security_group", {"ingress": ["__SENSITIVE__"]}, "ingress is masked"],
	["aws_security_group", {"ingress": "0.0.0.0/0"}, "ingress has a type"],
	["aws_security_group", {"ingress": [{"cidr_blocks": "__SENSITIVE__"}]}, "ingress.0.cidr_blocks is masked"],
	["aws_security_group", {"ingress": [{"cidr_blocks": ["10.0.0.0/8", "__SENSITIVE__"]}]}, "ingress.0.cidr_blocks is masked"],
	["aws_security_group", {"ingress": [{"cidr_blocks": [null]}]}, "ingress.0.cidr_blocks has a type"],
	["aws_security_group_rule", {"cidr_blocks": ["10.0.0.0/8"]}, "type is missing"],
	["aws_vpc_security_group_ingress_rule", {"cidr_ipv4": "__SENSITIVE__"}, "cidr_ipv4 is masked"],
	["aws_vpc_security_group_ingress_rule", {"cidr_ipv6": ["::/0"]}, "cidr_ipv6 has a type"],
	["azurerm_network_security_rule", {"access": "Allow", "source_address_prefix": "*"}, "direction is missing"],
	["azurerm_network_security_rule", {"direction": "Inbound", "source_address_prefix": "*"}, "access is missing"],
	["azurerm_network_security_rule", {"direction": "Inbound", "access": "Allow", "source_address_prefix": "__SENSITIVE__"}, "source_address_prefix is masked"],
	["google_compute_firewall", {"allow": [{"protocol": "tcp"}], "source_ranges": "__SENSITIVE__"}, "source_ranges is masked"],
	["google_compute_firewall", {"allow": "__SENSITIVE__", "source_ranges": ["0.0.0.0/0"]}, "allow is masked"],
	["google_compute_firewall", {"allow": [{"protocol": "tcp"}], "disabled": "true", "source_ranges": ["10.0.0.0/8"]}, "disabled has a type"],
]

test_governing_attribute_that_cannot_be_read_is_denied if {
	every c in _unreadable {
		_denied(_create(c[0], c[1]), sprintf("cannot evaluate: %s", [c[2]]))
	}
}

test_unknown_paths_must_be_a_list_of_strings if {
	every bad in ["acl", {"acl": true}, [7], [null], true] {
		_denied(object.union(_create("aws_s3_bucket", {"acl": "private"}), {"unknown_paths": bad}), "unknown_paths must be a list of strings")
	}
	every ok in [null, [], ["arn"]] {
		_allowed(object.union(_create("aws_s3_bucket", {"acl": "private"}), {"unknown_paths": ok}))
	}
}

test_unknown_path_in_either_notation_is_denied if {
	state := {"ingress": [{"from_port": 22, "to_port": 22, "cidr_blocks": null}]}
	every path in ["ingress", "ingress[0]", "ingress.0", "ingress[0].cidr_blocks", "ingress.0.cidr_blocks", "ingress[0].ipv6_cidr_blocks[1]", "ingress[\"a\"].cidr_blocks"] {
		_denied(object.union(_create("aws_security_group", state), {"unknown_paths": [path]}), "ingress unknown at plan time")
	}
}

# Values no rule reads may be unknown or masked: a source security group made in the same run, a computed name.
test_unknown_or_masked_parts_no_rule_reads_are_allowed if {
	sg := _create("aws_security_group", {"ingress": [{"from_port": 5432, "to_port": 5432, "cidr_blocks": [], "security_groups": null, "description": "__SENSITIVE__"}]})
	_allowed(object.union(sg, {"unknown_paths": ["id", "ingress.0.security_groups", "ingress[0].security_groups[0]"], "sensitive_paths": ["ingress.0.description"]}))
	grant := _create("aws_s3_bucket_acl", {"access_control_policy": [{"grant": [{"permission": "READ", "grantee": [{"id": "abc", "type": "CanonicalUser", "uri": null}]}]}]})
	_allowed(object.union(grant, {"unknown_paths": ["access_control_policy.0.grant.0.grantee.0.display_name", "access_control_policy.0.owner.0.display_name"]}))
}

# An egress, outbound or deny rule admits nobody, so its source does not matter.
test_unknown_source_on_a_rule_that_admits_nobody_is_allowed if {
	_allowed(object.union(_create("aws_security_group_rule", {"type": "egress", "cidr_blocks": null}), {"unknown_paths": ["cidr_blocks"]}))
	_allowed(object.union(_create("azurerm_network_security_rule", {"direction": "outbound", "access": "Allow"}), {"unknown_paths": ["source_address_prefix"]}))
	_allowed(object.union(_create("azurerm_network_security_rule", {"direction": "Inbound", "access": "Deny"}), {"unknown_paths": ["source_address_prefix"]}))
	_allowed(object.union(_create("google_compute_firewall", {"direction": "EGRESS", "allow": [{"protocol": "tcp"}]}), {"unknown_paths": ["source_ranges"]}))
}

# ── the same setting in other spellings and resource types ───────────────────
test_world_open_ingress_in_every_shape_is_denied if {
	every c in [
		["aws_default_security_group", {"ingress": [{"cidr_blocks": ["0.0.0.0/0"]}]}],
		["aws_security_group", {"ingress": {"ipv6_cidr_blocks": "0:0:0:0:0:0:0:0/0"}}],
		["aws_security_group_rule", {"type": "ingress", "ipv6_cidr_blocks": ["::0/0"]}],
		["azurerm_network_security_rule", _azure({"direction": "inbound", "access": "allow", "source_address_prefix": "INTERNET"})],
		["azurerm_network_security_group", {"security_rule": [_azure({}), _azure({"source_address_prefixes": ["::/0"]})]}],
		["google_compute_firewall", {"allow": [{"protocol": "tcp"}], "source_ranges": ["::0/0"]}],
	] {
		_denied(_create(c[0], c[1]), "from the whole internet")
	}
}

test_scoped_rules_are_allowed if {
	every c in [
		["aws_default_security_group", {"ingress": []}],
		["aws_security_group", {"ingress": {"cidr_blocks": ["10.0.0.0/8"], "ipv6_cidr_blocks": null}}],
		["azurerm_network_security_rule", _azure({})],
		["azurerm_network_security_group", {"security_rule": [_azure({}), _azure({"access": "Deny", "source_address_prefix": "*"})]}],
		["azurerm_network_security_group", {"security_rule": null}],
	] {
		_allowed(_create(c[0], c[1]))
	}
}
