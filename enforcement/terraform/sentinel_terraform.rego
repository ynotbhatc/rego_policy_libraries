# METADATA
# title: "Sentinel-equivalent policy for Terraform plans"
# custom:
#   class: enforcement
#   framework: enforcement_terraform
#   source: aac
#   domains: [iac, terraform]
#   coverage:
#     checks: 9
#     cited: 4
#     density: gate
#     basis: role
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.5.0
package sentinel.terraform

import rego.v1

# Sentinel-equivalent policy for Terraform plans
# Evaluated against `terraform show -json tfplan.bin` output
# OPA endpoint: POST http://localhost:8181/v1/data/sentinel/terraform/result
#
# Input shape (subset of Terraform plan JSON):
#   input.resource_changes[].address        — "aws_instance.web"
#   input.resource_changes[].type           — "aws_instance"
#   input.resource_changes[].change.actions — ["create"] | ["update"] | ["delete"]
#   input.resource_changes[].change.after   — proposed new state (tags, config)
#   input.resource_changes[].change.after_unknown — same shape as `after`, true where a value is not known until apply
#                                             (`after` leaves it out). An object when present; when it is missing every
#                                             value is read as known, so send the whole plan document.
#   input.resource_changes[].mode           — "managed" | "data"; a data source read is not judged
#   input.configuration                     — the plan's configuration tree: shows whether the author set an argument
#   input.errored                           — true on a plan that failed; such a plan is denied
#
# The input is the plan document itself, not wrapped in another object.
# Encryption is not judged here: enforcement.terraform.plan (terraform_plan_validation.rego) does (AAC-TF-001, 003, 004).
#
# A value this gate judges and cannot see at plan time is denied: SENTINEL-TF-005 names the attribute. SENTINEL-TF-006
# is the one case that also denies an ordinary plan: the whole ingress of a security group is unknown and the
# configuration shows no inline rule, so its rules are separate resources or come from a dynamic block, which
# Terraform leaves out of `configuration`. A dynamic "grant" over an unknown list on aws_s3_bucket cannot be told from
# a bucket without grants and has no finding; nor can the entries of a managed prefix list (prefix_list_ids).
#
# A document that is not a readable plan is denied, never waved through (SENTINEL-TF-000): the gate
# judges resource_changes, so that list must be there and every entry must have the plan's shape.
# A plan with no changes omits the list; it is accepted only as a plan document (format_version set).

# =============================================================================
# PLAN SHAPE (SENTINEL-TF-000)
# =============================================================================

_changes := object.get(input, "resource_changes", null)

violations contains "SENTINEL-TF-000: Malformed plan: input.resource_changes is missing and the document is not a Terraform plan (no format_version); nothing was evaluated" if {
	not _changes_stated
	not is_string(object.get(input, "format_version", null))
}

violations contains "SENTINEL-TF-000: Malformed plan: input.resource_changes is null; a plan lists its changes or omits the key" if {
	_changes_stated
	_changes == null
}

_changes_stated if "resource_changes" in object.keys(input)

violations contains msg if {
	_changes != null
	not is_array(_changes)
	msg := sprintf("SENTINEL-TF-000: Malformed plan: input.resource_changes must be a list, got %v", [type_name(_changes)])
}

violations contains msg if {
	is_array(_changes)
	some i, change in _changes
	problem := _change_problem(change)
	msg := sprintf("SENTINEL-TF-000: Malformed plan: resource_changes[%d] %v", [i, problem])
}

violations contains "SENTINEL-TF-000: Malformed plan: the plan is marked errored, so it does not list every change" if {
	errored := object.get(input, "errored", null)
	errored != null
	errored != false
}

# One problem per change, the first that applies (a function has one value: independent clauses conflicted
# on a change with more than one problem, and the whole report went to an evaluation error).
_change_problem(change) := "is not an object" if {
	not is_object(change)
} else := "has no address" if {
	not is_string(object.get(change, "address", null))
} else := "has no type" if {
	not is_string(object.get(change, "type", null))
} else := "has no change.actions list" if {
	not _actions_ok(change)
} else := "has no change.after object" if {
	# every action other than a pure delete or no-op / read carries the proposed state in change.after
	some action in change.change.actions
	action in {"create", "update"}
	not is_object(object.get(change.change, "after", null))
} else := "has a change.after_unknown that is not an object" if {
	"after_unknown" in object.keys(change.change)
	not is_object(change.change.after_unknown)
}

_actions_ok(change) if {
	actions := object.get(change, ["change", "actions"], null)
	is_array(actions)
	count(actions) > 0
	every a in actions {
		is_string(a)
	}
}

# Terraform writes booleans in after_unknown. A leaf of another type was read as "known", which hid the value.
violations contains msg if {
	some i, change in _changes
	walk(change.change.after_unknown, [path, leaf])
	count(path) > 0
	not type_name(leaf) in {"boolean", "object", "array"}
	msg := sprintf("SENTINEL-TF-000: Malformed plan: resource_changes[%d] has a change.after_unknown that holds a %v where true or false belongs", [i, type_name(leaf)])
}

# =============================================================================
# REQUIRED TAGS
# =============================================================================

required_tags := {"Environment", "Owner", "CostCenter"}

# A tag is present only when it exists and is not null (a null value is as good as missing)
tag_present(change, tag) if {
	tags := object.get(change.change.after, "tags", {})
	tags[tag] != null
}

# tags_all holds the tags that the provider's default_tags add
tag_present(change, tag) if {
	tags := object.get(change.change.after, "tags_all", {})
	tags[tag] != null
}

# the tag { key, value } blocks of an Auto Scaling group
tag_present(change, tag) if {
	some item in _as_list(object.get(change.change.after, "tag", null))
	item.key == tag
	item.value != null
}

# A data source read during apply creates nothing.
_data_read(change) if {
	change.mode == "data"
	change.change.actions == ["read"]
}

# A plan that Terraform wrote (format_version) renders every argument of a resource, an unset one as null: a resource
# with no tags, tags_all or labels in either half has no such argument (aws_iam_role_policy, aws_s3_bucket_acl).
_type_without_tags(change) if {
	is_string(input.format_version)
	is_object(change.change.after)
	is_object(change.change.after_unknown)
	count({"tags", "tags_all", "labels", "tag"} & (object.keys(change.change.after) | object.keys(change.change.after_unknown))) == 0
}

violations contains msg if {
	some change in input.resource_changes
	not _data_read(change)
	not _type_without_tags(change)
	change.change.actions != ["delete"] # tags don't matter for deletions
	some required_tag in required_tags
	not tag_present(change, required_tag)
	msg := sprintf(
		"SENTINEL-TF-001: Resource '%v' (%v) is missing required tag '%v'",
		[change.address, change.type, required_tag],
	)
}

# =============================================================================
# NO PUBLIC INGRESS ON SENSITIVE PORTS
# =============================================================================

sensitive_ports := {22, 3389, 5432, 3306, 1433, 6379, 27017}

# Every ingress rule of the plan as [address, label, rule, unknown], whichever resource type carries it.
_security_group_types := {"aws_security_group", "aws_default_security_group"}

_ingress_rules contains [change.address, "Security group", rule, _child(object.get(_after_unknown(change), "ingress", {}), i)] if {
	some change in input.resource_changes
	change.change.actions != ["delete"]
	change.type in _security_group_types
	some i, rule in _as_list(object.get(change.change.after, "ingress", null))
}

_ingress_rules contains [change.address, "Security group rule", change.change.after, _after_unknown(change)] if {
	some change in input.resource_changes
	change.change.actions != ["delete"]
	change.type == "aws_security_group_rule"
	object.get(change.change.after, "type", "") != "egress"
}

_ingress_rules contains [change.address, "Security group rule", change.change.after, _after_unknown(change)] if {
	some change in input.resource_changes
	change.change.actions != ["delete"]
	change.type == "aws_vpc_security_group_ingress_rule"
}

# after_unknown as an object ({} when it is missing; a wrong type is a SENTINEL-TF-000 finding)
_after_unknown(change) := u if {
	u := object.get(change.change, "after_unknown", {})
	is_object(u)
} else := {}

# The value itself, or any value inside it, is unknown at plan time.
_unknown_within(u) if {
	walk(u, [_, leaf])
	leaf == true
}

_child(u, key) := v if {
	is_object(u)
	v := u[key]
} else := v if {
	is_array(u)
	v := u[key]
} else if {
	u == true
} else := false

_as_list(v) := v if {
	is_array(v)
} else := [] if {
	v == null
} else := [v]

# The world-open CIDRs a rule admits, IPv4 or IPv6: a prefix length of 0 is every address however it is spelled.
_list_fields := ["cidr_blocks", "ipv6_cidr_blocks"]

_single_fields := ["cidr_ipv4", "cidr_ipv6"]

_open_cidrs(rule) := {cidr |
	some field in array.concat(_list_fields, _single_fields)
	some cidr in _as_list(object.get(rule, field, null))
	is_string(cidr)
	regex.match(`/0+$`, trim_space(cidr))
}

# A CIDR field that is set but cannot be read: the rule is treated as open.
_cidrs_unreadable(rule, unknown) if {
	some field in _list_fields
	value := object.get(rule, field, null)
	value != null
	not is_array(value)
	not _child(unknown, field) == true
}

_cidrs_unreadable(rule, unknown) if {
	some field in array.concat(_list_fields, _single_fields)
	some i, value in _as_list(object.get(rule, field, null))
	not is_string(value)
	not _child(_child(unknown, field), i) == true
}

# Which world-open CIDR(s) the rule exposes, for the finding message; undefined for a rule that is not open.
_exposed_to(rule, unknown) := "an unreadable CIDR list" if {
	_cidrs_unreadable(rule, unknown)
} else := concat(" and ", sort([c | some c in _open_cidrs(rule)])) if {
	count(_open_cidrs(rule)) > 0
}

# aws_vpc_security_group_ingress_rule calls the protocol ip_protocol.
_protocol(rule) := lower(sprintf("%v", [object.get(rule, "protocol", object.get(rule, "ip_protocol", ""))]))

# Does the rule cover `port`? Protocol "-1"/"all" covers every port (from_port/to_port are 0
# for it); tcp/udp use the range; other protocols (icmp...) have no ports. A rule without a
# protocol is judged by its range.
covers_port(rule, _) if _protocol(rule) in {"-1", "all"}

covers_port(rule, port) if {
	_protocol(rule) in {"", "tcp", "6", "udp", "17"}
	is_number(rule.from_port)
	is_number(rule.to_port)
	rule.from_port <= port
	rule.to_port >= port
}

# A tcp/udp rule whose range is missing or not numeric cannot be bounded: it is read as covering the port.
covers_port(rule, _) if {
	_protocol(rule) in {"", "tcp", "6", "udp", "17"}
	not _range_numeric(rule)
}

_range_numeric(rule) if {
	is_number(rule.from_port)
	is_number(rule.to_port)
}

# a protocol that is unknown may be all traffic
_may_cover_port(rule, _, port) if covers_port(rule, port)

_may_cover_port(_, unknown, _) if {
	some field in ["protocol", "ip_protocol"]
	_child(unknown, field) == true
}

violations contains msg if {
	some [address, label, rule, unknown] in _ingress_rules
	exposed := _exposed_to(rule, unknown)
	some port in sensitive_ports
	_may_cover_port(rule, unknown, port)
	msg := sprintf("SENTINEL-TF-002: %v '%v' exposes sensitive port %v to %v", [label, address, port, exposed])
}

# A port bound in a plan is a number. One sent as a string is a malformed plan wherever the rule points.
violations contains msg if {
	some [address, _, rule, _] in _ingress_rules
	some field in ["from_port", "to_port"]
	value := object.get(rule, field, null)
	value != null
	not is_number(value)
	msg := sprintf("SENTINEL-TF-000: Malformed plan: '%v' ingress %v must be a number, got %v", [address, field, type_name(value)])
}

violations contains msg if {
	some [address, _, rule, unknown] in _ingress_rules
	not is_object(rule)
	not unknown == true
	msg := sprintf("SENTINEL-TF-000: Malformed plan: '%v' has an ingress rule that is not an object, got %v", [address, type_name(rule)])
}

# =============================================================================
# APPROVED REGIONS ONLY
# =============================================================================

approved_regions := {"us-east-1", "us-east-2", "us-west-2", "eu-west-1"}

violations contains msg if {
	some change in input.resource_changes
	change.change.actions != ["delete"]
	region := object.get(change.change.after, "region", "")
	region != ""
	region != null
	not _data_read(change)
	not approved_regions[region]
	msg := sprintf(
		"SENTINEL-TF-003: Resource '%v' uses unapproved region '%v' (allowed: %v)",
		[change.address, _shown(change, "region", region), concat(", ", approved_regions)],
	)
}

# A value the plan flags as sensitive is in clear text in `after`: it is judged, and not repeated in a message.
_shown(change, attr, _) := "(sensitive value)" if {
	_unknown_within(object.get(change.change, ["after_sensitive", attr], false))
} else := object.get(change.change.after, attr, null)

# =============================================================================
# NO PUBLIC S3 BUCKET
# =============================================================================

_s3_acl_types := {"aws_s3_bucket", "aws_s3_bucket_acl"}

_public_acls := {"public-read", "public-read-write", "authenticated-read"}

_public_grantee_uris := {
	"http://acs.amazonaws.com/groups/global/AllUsers",
	"http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}

_s3_acl_changes contains change if {
	some change in input.resource_changes
	change.change.actions != ["delete"]
	not _data_read(change)
	change.type in _s3_acl_types
}

violations contains msg if {
	some change in _s3_acl_changes
	acl := object.get(change.change.after, "acl", null)
	acl in _public_acls
	msg := sprintf("SENTINEL-TF-004: S3 '%v' is public through its ACL '%v'", [change.address, acl])
}

violations contains msg if {
	some change in _s3_acl_changes
	acl := object.get(change.change.after, "acl", null)
	acl != null
	not is_string(acl)
	msg := sprintf("SENTINEL-TF-000: Malformed plan: '%v' acl must be a string, got %v", [change.address, type_name(acl)])
}

violations contains msg if {
	some change in _s3_acl_changes
	some attr in ["access_control_policy", "grant"]
	walk(object.get(change.change.after, attr, null), [path, uri])
	path[count(path) - 1] == "uri"
	uri in _public_grantee_uris
	msg := sprintf("SENTINEL-TF-004: S3 '%v' grants access to %v", [change.address, uri])
}

# =============================================================================
# ATTRIBUTES THE GATE JUDGES ARE KNOWN AT PLAN TIME
# =============================================================================

# Address without instance keys -> the argument names set in the configuration.
# The path of a resource is (module_calls, <name>, module)* resources, <n>.
# One object, built once: a partial rule would walk the configuration again for every address asked.
_configured_arguments := {address: args |
	walk(input.configuration.root_module, [path, r])
	n := count(path)
	n % 3 == 2
	path[n - 2] == "resources"
	every i, step in array.slice(path, 0, n - 2) {
		_module_step(i, step)
	}
	modules := [sprintf("module.%s.", [step]) | some i, step in array.slice(path, 0, n - 2); i % 3 == 1]
	address := concat("", array.concat(modules, [r.address]))
	args := object.get(r, "expressions", {})
	is_object(args)
}

_module_step(i, step) if {
	i % 3 == 0
	step == "module_calls"
}

_module_step(i, _) if i % 3 == 1

_module_step(i, step) if {
	i % 3 == 2
	step == "module"
}

# module.a["k"].aws_s3_bucket.b[0] -> module.a.aws_s3_bucket.b
_config_address(address) := regex.replace(address, `\[("([^"\\]|\\.)*"|[0-9]+)\]`, "")

# The plan shows the resource's configuration and the argument is not in it. This proves "unset" for a plain
# argument only: a dynamic block is missing from the configuration too.
_argument_unset(change, attr) if {
	args := _configured_arguments[_config_address(change.address)]
	not attr in object.keys(args)
}

_argument_set(change, attr) if attr in object.keys(_configured_arguments[_config_address(change.address)])

_unknown_judged contains [change.address, "SENTINEL-TF-004", "acl"] if {
	some change in _s3_acl_changes
	_unknown_within(object.get(_after_unknown(change), "acl", null))
	not _argument_unset(change, "acl")
}

# access_control_policy and acl exclude each other, so a stated acl proves there is no access_control_policy block.
_unknown_judged contains [change.address, "SENTINEL-TF-004", "access_control_policy"] if {
	some change in _s3_acl_changes
	change.type == "aws_s3_bucket_acl"
	not _argument_set(change, "acl")
	not is_string(object.get(change.change.after, "acl", null))
	_grantee_unknown(object.get(_after_unknown(change), "access_control_policy", null))
}

_unknown_judged contains [change.address, "SENTINEL-TF-004", "grant"] if {
	some change in _s3_acl_changes
	change.type == "aws_s3_bucket"
	u := object.get(_after_unknown(change), "grant", null)
	_grantee_unknown(u)
	_grant_visible(change, u)
}

_grant_visible(_, u) if u != true

_grant_visible(change, _) if _argument_set(change, "grant")

# grantee.display_name is always computed; only a grantee that cannot be identified is unknown.
_grantee_unknown(u) if u == true

_grantee_unknown(u) if {
	walk(u, [path, true])
	last := path[count(path) - 1]
	_grantee_key(last)
}

_grantee_key(key) if key in {"uri", "grant", "grantee"}

_grantee_key(key) if is_number(key)

_unknown_judged contains [change.address, "SENTINEL-TF-003", "region"] if {
	some change in input.resource_changes
	not _data_read(change)
	_unknown_within(object.get(_after_unknown(change), "region", null))
	not _argument_unset(change, "region")
}

_unknown_judged contains [change.address, "SENTINEL-TF-002", "type"] if {
	some change in input.resource_changes
	change.type == "aws_security_group_rule"
	_unknown_within(object.get(_after_unknown(change), "type", null))
}

_unknown_judged contains [address, "SENTINEL-TF-002", field] if {
	some [address, _, rule, unknown] in _ingress_rules
	some field in array.concat(_list_fields, _single_fields)
	_unknown_within(_child(unknown, field))
	some port in sensitive_ports
	_may_cover_port(rule, unknown, port)
}

_unknown_judged contains [change.address, "SENTINEL-TF-002", "ingress"] if {
	some change in input.resource_changes
	change.type in _security_group_types
	_ingress_unknown(object.get(_after_unknown(change), "ingress", null))
	not _ingress_not_configured(change)
}

_ingress_unknown(u) if u == true

_ingress_unknown(u) if {
	some item in u
	item == true
}

_ingress_not_configured(change) if {
	_after_unknown(change).ingress == true
	_argument_unset(change, "ingress")
}

violations contains msg if {
	some [address, id, attr] in _unknown_judged
	msg := sprintf("SENTINEL-TF-005: Cannot evaluate %v for '%v': %v is not known until apply; set it to a value Terraform knows at plan time", [id, address, attr])
}

violations contains msg if {
	some change in input.resource_changes
	change.type in _security_group_types
	_ingress_not_configured(change)
	msg := sprintf("SENTINEL-TF-006: Cannot evaluate SENTINEL-TF-002 for security group '%v': ingress is not known until apply and the configuration shows no inline rule, so the group either has none (its rules are separate resources) or uses a dynamic block", [change.address])
}

# =============================================================================
# ALLOW / RESULT
# =============================================================================

default allow := false

allow if {
	count(violations) == 0
}

result := {
	"policy": "Sentinel — Terraform Plan",
	"allow": allow,
	"violation_count": count(violations),
	"violations": [v | some v in violations],
	"required_tags": [t | some t in required_tags],
}
