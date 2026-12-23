# A value a rule needs and cannot read (missing prior state, masked, mistyped, unknown) is a deny with a reason that
# names it; the valid documents next to each case are allowed.
package provider_change.main_unreadable_test

import rego.v1

import data.provider_change.main

_tags := {"owner": "platform-team", "environment": "test"}

_doc(type, action, rest) := object.union({"kind": "provider_change", "version": 1, "address": "r.x", "resource_type": type, "action": action, "unknown_paths": []}, rest)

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
	every bad in ["acl", {"acl": true}, [7], [null], true, null, [""], [" "]] {
		_denied(object.union(_create("aws_s3_bucket", {"acl": "private"}), {"unknown_paths": bad}), "unknown_paths must be a list of strings")
	}
	_denied(object.remove(_create("aws_s3_bucket", {"acl": "private"}), ["unknown_paths"]), "unknown_paths must be a list of strings")
	every action, prior in {"delete": {"tags": _tags}, "no-op": null} {
		_allowed(_doc("aws_s3_bucket", action, {"prior_state": prior, "planned_state": null, "unknown_paths": null}))
	}
	every ok in [[], ["arn"]] {
		_allowed(object.union(_create("aws_s3_bucket", {"acl": "private"}), {"unknown_paths": ok}))
	}
}

# `config` holds every argument the author set. One it does not hold is computed by the provider: the acl of a new
# bucket, the ingress of a new security group, the rules of a new network security group.
test_unknown_attribute_nobody_set_is_the_provider_default if {
	cases := [
		["aws_s3_bucket", "acl"], ["aws_s3_bucket", "grant"], ["aws_security_group", "ingress"],
		["azurerm_network_security_group", "security_rule"], ["aws_vpc_security_group_ingress_rule", "cidr_ipv6"],
	]
	others := {"tags": _tags, "cidr_ipv4": "10.0.0.0/8"}
	every c in cases {
		doc := object.union(_create(c[0], {c[1]: null, "cidr_ipv4": "10.0.0.0/8"}), {"unknown_paths": ["id", c[1]]})
		_allowed(object.union(doc, {"config": others}))
		_allowed(object.union(doc, {"config": object.union(others, {c[1]: null})}))

		# the author set it, or nobody can tell
		_denied(object.union(doc, {"config": {"tags": _tags, c[1]: "x"}}), sprintf("%s unknown at plan time", [c[1]]))
		every config in [null, "x", [], {}] {
			_denied(object.union(doc, {"config": config}), sprintf("%s unknown at plan time", [c[1]]))
		}
		_denied(doc, sprintf("%s unknown at plan time", [c[1]]))
	}
}

# config and planned state contradict each other, or the rule says nothing about its source: the document lost what the
# author wrote.
test_unknown_attribute_that_was_lost_from_config_is_denied if {
	partly := _create("aws_security_group", {"name": "web", "ingress": [{"from_port": 22, "cidr_blocks": null}]})
	_denied(object.union(partly, {"config": {"name": "web"}, "unknown_paths": ["ingress.0.cidr_blocks"]}), "ingress unknown at plan time")
	every c in [
		["aws_vpc_security_group_ingress_rule", {"ip_protocol": "tcp"}, "cidr_ipv4", {"referenced_security_group_id": "sg-1"}],
		["aws_security_group_rule", {"type": "ingress"}, "cidr_blocks", {"source_security_group_id": "sg-1"}],
		["azurerm_network_security_rule", {"direction": "Inbound", "access": "Allow"}, "source_address_prefix", {"source_address_prefixes": ["10.0.0.0/8"]}],
	] {
		doc := object.union(_create(c[0], c[1]), {"unknown_paths": [c[2]]})
		_denied(object.union(doc, {"config": c[1]}), sprintf("%s unknown at plan time", [c[2]]))
		_allowed(object.union(doc, {"config": object.union(c[1], c[3]), "planned_state": c[3]}))

		# arguments that name nobody are no source
		every nothing in [{"self": false}, {"prefix_list_ids": []}, {"ipv6_cidr_blocks": []}, {"source_address_prefixes": []}, {"prefix_list_id": ""}, {c[2]: []}] {
			_denied(object.union(doc, {"config": object.union(c[1], nothing)}), sprintf("%s unknown at plan time", [c[2]]))
		}
	}
}

# GCP: no direction is INGRESS, whether the provider lists it as unknown or not
_firewall(ranges) := {"allow": [{"protocol": "tcp"}], "source_ranges": ranges}

test_gcp_firewall_without_direction_is_judged_as_ingress if {
	every extra in [{}, {"unknown_paths": ["direction"], "config": _firewall(["x"])}] {
		_denied(object.union(_create("google_compute_firewall", _firewall(["0.0.0.0/0"])), extra), "from the whole internet")
		_allowed(object.union(_create("google_compute_firewall", _firewall(["10.0.0.0/8"])), extra))
	}
}

# PC-001 reads the grant blocks of the bucket itself too
test_bucket_grant_to_everyone_is_denied if {
	every group in ["AllUsers", "AuthenticatedUsers"] {
		_denied(_create("aws_s3_bucket", {"grant": [{"type": "Group", "permissions": ["READ"], "uri": concat("", ["http://acs.amazonaws.com/groups/global/", group])}]}), "grants public access through an ACL grant")
	}
	_denied(_create("aws_s3_bucket", {"grant": "__SENSITIVE__"}), "grant is masked")
	_denied(_create("aws_s3_bucket", {"grant": [{"uri": "__SENSITIVE__"}]}), "grant grantee uri is masked")
	_allowed(_create("aws_s3_bucket", {"grant": [{"type": "CanonicalUser", "permissions": ["FULL_CONTROL"], "id": "abc", "uri": ""}, {"type": "Group", "permissions": ["WRITE"], "uri": "http://acs.amazonaws.com/groups/s3/LogDelivery"}]}))
	partly := _create("aws_s3_bucket", {"grant": [{"type": "CanonicalUser", "permissions": ["READ"], "id": null}]})
	_allowed(object.union(partly, {"config": partly.planned_state, "unknown_paths": ["grant.0.id"]}))
	_denied(object.union(partly, {"config": partly.planned_state, "unknown_paths": ["grant.0.uri"]}), "grant unknown at plan time")
}

# A tag key written twice ended the decision in an evaluation error.
_twice(second) := [{"key": "protected", "value": "false"}, {"key": "protected", "value": second}]

# one block may arrive as an object
test_auto_scaling_tag_as_a_single_block if {
	_denied(_doc("aws_autoscaling_group", "delete", {"planned_state": null, "prior_state": {"tag": {"key": "protected", "value": "true"}}}), "is tagged protected=true")
	_denied(_doc("aws_autoscaling_group", "delete", {"planned_state": null, "prior_state": {"tag": {"key": "protected", "value": "__SENSITIVE__"}}}), "protected tag is masked")
	_denied(_doc("aws_autoscaling_group", "delete", {"planned_state": null, "prior_state": {"tag": "__SENSITIVE__"}}), "prior_state.tag is masked")
	_allowed(_doc("aws_autoscaling_group", "delete", {"planned_state": null, "prior_state": {"tag": {"key": "protected", "value": "false"}}}))
}

test_auto_scaling_tag_written_twice if {
	_allowed(_doc("aws_autoscaling_group", "delete", {"planned_state": null, "prior_state": {"tag": _twice("no")}}))
	_denied(_doc("aws_autoscaling_group", "delete", {"planned_state": null, "prior_state": {"tag": _twice("true")}}), "is tagged protected=true")
	_allowed(_doc("aws_autoscaling_group", "create", {"planned_state": {"tag": [{"key": "Owner", "value": "a"}, {"key": "Owner", "value": "b"}, {"key": "Environment", "value": "test"}]}}))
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
		["aws_security_group", {"ingress": [{"cidr_blocks": ["0.0.0.0/1", "128.0.0.0/1"]}]}],
		["aws_vpc_security_group_ingress_rule", {"cidr_ipv6": "2000::/3"}],
		["aws_vpc_security_group_ingress_rule", {"cidr_ipv4": "64.0.0.0/2"}],
		["aws_vpc_security_group_ingress_rule", {"cidr_ipv6": "::ffff:0:0/96"}],
		["aws_vpc_security_group_ingress_rule", {"cidr_ipv6": "0:0:0:0:0:FFFF:0.0.0.0/96"}],
		["azurerm_network_security_rule", _azure({"source_address_prefixes": ["0.0.0.0/1", "128.0.0.0/1"]})],
	] {
		_denied(_create(c[0], c[1]), "from the whole internet")
	}
}

test_scoped_rules_are_allowed if {
	every c in [
		["aws_default_security_group", {"ingress": []}],
		["aws_security_group", {"ingress": {"cidr_blocks": ["10.0.0.0/8", "192.0.2.0/31"], "ipv6_cidr_blocks": ["fc00::/7", "2001:db8::/32", "2600::/12", "::ffff:10.0.0.0/104", "2001:db8:1::/120"]}}],
		["azurerm_network_security_rule", _azure({})],
		["azurerm_network_security_group", {"security_rule": [_azure({}), _azure({"access": "Deny", "source_address_prefix": "*"})]}],
		["azurerm_network_security_group", {"security_rule": null}],
	] {
		_allowed(_create(c[0], c[1]))
	}
}

# ── 1.2.0: what the document lost ────────────────────────────────────────────
# every fixture-like document states the same value in config and planned_state
_both(type, state) := object.union(_create(type, state), {"config": object.union({"tags": _tags}, state)})

# [type, the state, the argument the planned state loses]. `config` still has it, and is not read in its place.
_lost := [
	["aws_s3_bucket", {"acl": "private"}, "acl"],
	["aws_s3_bucket_acl", {"access_control_policy": [{"owner": [{"id": "abc"}]}]}, "access_control_policy"],
	["aws_security_group", {"ingress": [{"cidr_blocks": ["10.0.0.0/8"]}]}, "ingress"],
	["aws_security_group_rule", {"type": "egress", "cidr_blocks": ["0.0.0.0/0"]}, "type"],
	["aws_vpc_security_group_ingress_rule", {"cidr_ipv4": "10.0.0.0/8", "referenced_security_group_id": "sg-1"}, "cidr_ipv4"],
	["azurerm_network_security_rule", {"direction": "Inbound", "access": "Deny", "source_address_prefix": "10.0.0.0/8"}, "access"],
	["azurerm_network_security_rule", {"direction": "Outbound", "access": "Allow", "source_address_prefix": "10.0.0.0/8"}, "direction"],
	["google_compute_firewall", {"allow": [{"protocol": "tcp"}], "source_ranges": ["10.0.0.0/8"]}, "source_ranges"],
	["google_compute_firewall", {"allow": [{"protocol": "tcp"}], "source_ranges": ["10.0.0.0/8"]}, "allow"],
]

test_config_does_not_stand_in_for_a_value_the_planned_state_lost if {
	every c in _lost {
		doc := _both(c[0], c[1])
		_allowed(doc)
		every planned in [object.remove(doc.planned_state, [c[2]]), object.union(doc.planned_state, {c[2]: null}), object.union(doc.planned_state, {c[2]: []})] {
			_denied(object.union(object.remove(doc, ["planned_state"]), {"planned_state": planned}), "missing")
		}
	}
	flags := {"block_public_acls": true, "block_public_policy": true, "ignore_public_acls": true, "restrict_public_buckets": true}
	_allowed(_both("aws_s3_bucket_public_access_block", flags))
	every flag, _ in flags {
		_denied(object.union(_both("aws_s3_bucket_public_access_block", flags), {"planned_state": {flag: null}}), sprintf("%s is false or not set", [flag]))
		_denied(object.union(_both("aws_s3_bucket_public_access_block", flags), {"config": {flag: false}}), sprintf("%s is false or not set", [flag]))
	}
	_denied(object.union(_both("aws_s3_bucket", {}), {"planned_state": {"tags": null}}), "missing required tag")
}

# Where the two halves say different things, the open one is judged.
test_contradicting_halves_are_denied if {
	every c in [
		["aws_s3_bucket", {"acl": "private"}, {"acl": "public-read"}],
		["aws_security_group", {"ingress": [{"cidr_blocks": ["10.0.0.0/8"]}]}, {"ingress": [{"cidr_blocks": ["0.0.0.0/0"]}]}],
		["aws_security_group_rule", {"type": "egress", "cidr_blocks": ["0.0.0.0/0"]}, {"type": "ingress"}],
		["aws_vpc_security_group_ingress_rule", {"cidr_ipv4": "10.0.0.0/8"}, {"cidr_ipv4": "0.0.0.0/0"}],
		["azurerm_network_security_rule", _azure({"direction": "Outbound", "source_address_prefix": "*"}), {"direction": "Inbound"}],
		["google_compute_firewall", {"allow": [{"protocol": "tcp"}], "direction": "EGRESS", "source_ranges": ["0.0.0.0/0"]}, {"direction": "INGRESS"}],
	] {
		_allowed(_both(c[0], c[1]))
		every half in ["config", "planned_state"] {
			_denied(object.union(_both(c[0], c[1]), {half: c[2]}), c[0])
		}
	}
}

# A value that cannot be read is a finding in either half; one that config leaves out is the provider's.
test_unreadable_value_in_config_is_denied if {
	row := {"cidr_blocks": ["10.0.0.0/8"]}
	doc := _create("aws_security_group", {"ingress": [row]})
	every bad in ["x", [null], [{}], [{"cidr_blocks": "10.9.0.0/16"}], [{"cidr_blocks": [""]}], [{"cidr_blocks": ["10.0.0.0/8"], "self": "no"}]] {
		_denied(object.union(doc, {"config": {"ingress": bad}}), "cannot evaluate")
	}
	every ok in [{}, {"name": "x"}, {"ingress": null}, {"ingress": [row]}] {
		_allowed(object.union(doc, {"config": ok}))
	}
}

test_rule_without_a_source_is_denied if {
	every c in [
		["aws_security_group_rule", {"type": "ingress"}, {"source_security_group_id": "sg-1"}, ["prefix_list_ids", "ipv6_cidr_blocks"]],
		["aws_security_group_rule", {"type": "ingress"}, {"self": true}, ["cidr_blocks"]],
		["aws_vpc_security_group_ingress_rule", {"ip_protocol": "tcp"}, {"prefix_list_id": "pl-1"}, []],
		["azurerm_network_security_rule", {"direction": "Inbound", "access": "Allow"}, {"source_application_security_group_ids": ["x"]}, ["source_address_prefixes"]],
	] {
		_allowed(_create(c[0], object.union(c[1], c[2])))
		empty := {a: [] | some a in c[3]}
		_denied(_create(c[0], object.union(c[1], empty)), "the rule names no source")
		_denied(_both(c[0], object.union(c[1], empty)), "the rule names no source")
	}

	# unknown: accepted while nothing says that the author named none
	unknown := object.union(_create("aws_vpc_security_group_ingress_rule", {"ip_protocol": "tcp"}), {"unknown_paths": ["referenced_security_group_id"]})
	_allowed(unknown)
	_denied(object.union(unknown, {"config": {"ip_protocol": "tcp"}}), "the rule names no source")
	_denied(object.union(unknown, {"unknown_paths": ["cidr_ipv4"]}), "cidr_ipv4 unknown at plan time")
}

test_row_of_a_group_names_its_source if {
	every source in [{"security_groups": ["sg-1"]}, {"self": true}, {"prefix_list_ids": ["pl-1"]}] {
		_allowed(_create("aws_security_group", {"ingress": [object.union({"from_port": 22, "cidr_blocks": null}, source)]}))
	}
	empty := {"cidr_blocks": [], "ipv6_cidr_blocks": [], "prefix_list_ids": [], "security_groups": [], "self": false}
	every config in [null, {"ingress": [{"from_port": 22, "cidr_blocks": []}]}] {
		_allowed(object.union(_create("aws_security_group", {"ingress": [empty]}), {"config": config}))
	}
	every row in [{}, {"from_port": 22}, {"cidr_blocks": [], "self": false}, object.union(empty, {"cidr_blocks": null}), object.remove(empty, ["ipv6_cidr_blocks"])] {
		_denied(_create("aws_security_group", {"ingress": [row]}), "ingress.0 names no source")
	}
	_denied(_create("azurerm_network_security_group", {"security_rule": [_azure({}), {}]}), "security_rule.1 names no source")
	_allowed(_create("azurerm_network_security_group", {"security_rule": [{"direction": "Inbound", "access": "Deny"}]}))
	_denied(_create("google_compute_firewall", {"source_ranges": ["10.0.0.0/8"]}), "neither allow nor deny")
	_denied(_create("google_compute_firewall", {"source_ranges": ["10.0.0.0/8"], "deny": "all"}), "neither allow nor deny")
	_allowed(_create("google_compute_firewall", {"source_ranges": ["0.0.0.0/0"], "deny": [{"protocol": "all"}]}))
}

test_source_that_is_not_readable_text_is_denied if {
	every bad in ["10.0.0.0/8", [""], [" "], ["any"], ["10.0.0.0"]] {
		_denied(_create("aws_security_group", {"ingress": [{"cidr_blocks": bad, "self": true}]}), "cannot evaluate")
		_denied(_create("aws_security_group_rule", {"type": "ingress", "cidr_blocks": bad, "self": true}), "cannot evaluate")
	}
	every bad in ["10.0.0.0/8", ["10.0.0.0/8", ""]] {
		_denied(_create("google_compute_firewall", _firewall(bad)), "source_ranges has a type")
	}
	_denied(_create("aws_security_group", {"ingress": [{"cidr_blocks": ["10.0.0.0/8"], "self": "no"}]}), "ingress.0.self has a type")
}

test_grant_says_whom_it_admits if {
	owner := {"owner": [{"id": "abc"}]}
	_allowed(_create("aws_s3_bucket_acl", {"access_control_policy": [owner]}))
	every grant in [{}, {"permission": "READ"}, {"permission": "READ", "grantee": [{}]}, {"permission": "READ", "grantee": [{"type": "Group", "uri": null}]}] {
		_denied(_create("aws_s3_bucket_acl", {"access_control_policy": [object.union(owner, {"grant": [grant]})]}), "does not say whom it admits")
	}
	_denied(_create("aws_s3_bucket_acl", {"access_control_policy": [{}]}), "does not say whom it admits")
	_denied(_create("aws_s3_bucket_acl", {"bucket": "b"}), "neither acl nor access_control_policy")
}

test_config_of_another_type_is_denied if {
	doc := _create("aws_s3_bucket", {"acl": "private"})
	every bad in ["x", [], [{"acl": "private"}], true] {
		_denied(object.union(doc, {"config": bad}), "config must be an object")
	}
	_allowed(object.union(doc, {"config": null}))
}

test_no_input_document_is_denied if {
	not main.allow
	not main.decision.allow
	not main.compliance_report.compliant
	every bad in [null, [], "", true, 1, [{}], {}] {
		main.decision.allow == false with input as bad
		main.compliance_report.compliant == false with input as bad
	}
}

# ── options.ignore_changes: the value that is there stays ────────────────────
_kept(type, stays, config, paths) := _doc(type, "update", {
	"planned_state": object.union({"tags": _tags}, stays), "prior_state": object.union({"tags": _tags}, stays),
	"config": object.union({"tags": _tags}, config), "options": {"ignore_changes": paths},
})

test_ignored_change_is_not_lost_evidence if {
	rule := {"ingress": [{"cidr_blocks": ["10.0.0.0/8"]}]}
	every paths in [["ingress"], ["all"], ["name", "ingress[0].cidr_blocks"]] {
		_allowed(_kept("aws_security_group", {"ingress": []}, rule, paths))
	}
	_allowed(_kept("aws_s3_bucket", {"acl": null}, {"acl": "private"}, ["acl"]))
	_allowed(_kept("aws_s3_bucket", {"acl": "private"}, {"acl": "public-read"}, ["acl"]))

	# not ignored, not what was there, or nothing was there
	every paths in [[], ["name"], ["ingress_x"], null, "ingress", [7]] {
		_denied(_kept("aws_security_group", {"ingress": []}, rule, paths), "missing from planned_state")
	}
	doc := _kept("aws_security_group", {"ingress": []}, rule, ["ingress"])
	_denied(object.union(doc, {"prior_state": rule}), "missing from planned_state")
	_denied(object.union(doc, {"action": "create"}), "missing from planned_state")

	# what stays is judged
	_denied(_kept("aws_s3_bucket", {"acl": "public-read"}, {"acl": "private"}, ["acl"]), "grants public access")
}

# ── config in the spelling of a playbook ─────────────────────────────────────
test_ansible_text_that_means_the_planned_value_is_read if {
	flags := {"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"}
	block := _create("aws_s3_bucket_public_access_block", {f: true | some f in flags})
	every text in ["true", "True", "yes", "on", "1", 1, "y", "t"] {
		_allowed(object.union(block, {"config": {f: text | some f in flags}}))
	}
	every text in ["false", "no", 0, "maybe", ""] {
		_denied(object.union(block, {"config": {f: text | some f in flags}}), "is false or not set")
	}
	group := _create("aws_security_group", {"ingress": [{"cidr_blocks": ["10.0.0.0/8", "10.1.0.0/16"], "self": true}]})
	every row in [{"cidr_blocks": "10.1.0.0/16, 10.0.0.0/8"}, {"self": "yes"}, {"self": "True", "cidr_blocks": ["10.0.0.0/8", "10.1.0.0/16"]}] {
		_allowed(object.union(group, {"config": {"ingress": [row]}}))
		_allowed(object.union(group, {"config": {"ingress": row}}))
	}
	every row in [{"cidr_blocks": "10.2.0.0/16"}, {"self": "no"}, {"self": "maybe"}, {"cidr_blocks": ""}] {
		_denied(object.union(group, {"config": {"ingress": [row]}}), "has a type the rule cannot read")
	}
	rule := _create("aws_security_group_rule", {"type": "ingress", "cidr_blocks": ["10.0.0.0/8"]})
	_allowed(object.union(rule, {"config": {"type": "ingress", "cidr_blocks": "10.0.0.0/8"}}))
	_denied(object.union(rule, {"config": {"type": "ingress", "cidr_blocks": "0.0.0.0/0"}}), "from the whole internet")
}

# ── direction, access and rule type the provider does not accept ─────────────
# Until 1.3.0 such a value was judged only beside an open source: an Azure rule with access "unreadable" and a source
# that is not the internet passed, so the damaged access hid behind the source.
_nsg_rule(over) := object.union(
	{"name": "r", "priority": 100, "direction": "Inbound", "access": "Deny", "protocol": "*", "source_address_prefix": "10.0.0.0/8", "destination_address_prefix": "*"},
	over,
)

_nsg_doc(state, config) := _doc("azurerm_network_security_rule", "create", {"prior_state": null, "planned_state": state, "config": config})

test_unknown_direction_access_or_type_is_denied if {
	every over in [{"access": "unreadable"}, {"access": "banana", "source_address_prefix": "banana"}, {"direction": "sideways"}, {"access": ""}] {
		_denied(_nsg_doc(_nsg_rule(over), _nsg_rule({})), "is not one of")
		_denied(_nsg_doc(_nsg_rule({}), _nsg_rule(over)), "is not one of")
	}
	_denied(_nsg_doc(_nsg_rule({"access": "unreadable"}), _nsg_rule({"access": "unreadable"})), "PC-003: azurerm_network_security_rule r.x cannot evaluate: access is not one of allow, deny")
	nsg := {"name": "n", "security_rule": [_nsg_rule({"access": "maybe"})], "tags": _tags}
	_denied(_doc("azurerm_network_security_group", "create", {"prior_state": null, "planned_state": nsg}), "security_rule.0.access is not one of allow, deny")
	rule := {"type": "sideways", "from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/8"], "security_group_id": "sg-1"}
	_denied(_doc("aws_security_group_rule", "create", {"prior_state": null, "planned_state": rule}), "type is not one of egress, ingress")
	fw := {"name": "f", "network": "n", "direction": "OUTWARD", "allow": [{"protocol": "tcp"}], "source_ranges": ["10.0.0.0/8"], "labels": _tags}
	_denied(_doc("google_compute_firewall", "create", {"prior_state": null, "planned_state": fw}), "direction is not one of egress, ingress")
}

test_accepted_direction_access_and_type_in_any_case_are_allowed if {
	every over in [{}, {"access": "allow"}, {"access": "DENY", "direction": "outbound"}, {"direction": "Outbound", "access": "Allow", "source_address_prefix": "*"}] {
		_allowed(_nsg_doc(_nsg_rule(over), _nsg_rule(over)))
	}
	_allowed(_doc("aws_security_group_rule", "create", {"prior_state": null, "planned_state": {"type": "Ingress", "from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/8"], "security_group_id": "sg-1"}}))
	_allowed(_doc("google_compute_firewall", "create", {"prior_state": null, "planned_state": {"name": "f", "network": "n", "direction": "egress", "allow": [{"protocol": "tcp"}], "destination_ranges": ["0.0.0.0/0"], "labels": _tags}}))
	_denied(_nsg_doc(_nsg_rule({"access": "__SENSITIVE__"}), _nsg_rule({})), "masked as sensitive")
}
