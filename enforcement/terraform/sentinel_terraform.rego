# METADATA
# title: "Sentinel-equivalent policy for Terraform plans"
# custom:
#   class: enforcement
#   framework: enforcement_terraform
#   source: aac
#   domains: [iac, terraform]
#   coverage:
#     checks: 19
#     cited: 6
#     density: gate
#     basis: role
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.8.0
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
# A value this gate judges and cannot see at plan time is denied: SENTINEL-TF-005 names the attribute. An argument that
# nobody set (it is not in the plan's configuration, or is made of nothing but variables, constants and defaults, which
# a plan knows, so that an unknown result means null) is read as unset
# although Terraform marks it unknown: the acl of a new bucket, the ingress of a new security group. Without
# `configuration` nobody can tell, and it is denied. A dynamic "grant" over an unknown list on aws_s3_bucket cannot be
# told from a bucket without grants and has no finding; nor can the entries of a managed prefix list (prefix_list_ids).
#
# A document that is not a readable plan is denied, never waved through (SENTINEL-TF-000): the gate
# judges resource_changes, so that list must be there and every entry must have the plan's shape.
# A plan with no changes omits the list. It is accepted with what Terraform always writes beside it: format_version,
# terraform_version and planned_values, which then shows no resource.

# =============================================================================
# PLAN SHAPE (SENTINEL-TF-000)
# =============================================================================

# The input document, or {} when there is none or it is not an object: with no input document `input` is undefined, every
# rule that reads it is undefined with it, and a gate without findings would answer allow.
default _input := {}

_input := input if is_object(input)

_changes := object.get(_input, "resource_changes", null)

violations contains "SENTINEL-TF-000: Malformed plan: input.resource_changes is missing and the document is not a Terraform plan without changes (format_version, terraform_version and planned_values without resources); nothing was evaluated" if {
	not _changes_stated
	not _plan_without_changes
}

# What `terraform show -json` writes when nothing changes: both versions and planned_values, which then shows no
# resource. planned_values is made from the same changes, so a resource there means that the list was lost.
_plan_without_changes if {
	is_string(_input.format_version)
	is_string(_input.terraform_version)
	is_object(_input.planned_values.root_module)
	not _planned_resources
}

_planned_resources if {
	# root_module and, inside it, child_modules; an output may be called "resources" too
	[path, resources] := walk(_input.planned_values.root_module)
	path[count(path) - 1] == "resources"
	count(resources) > 0
}

violations contains "SENTINEL-TF-000: Malformed plan: input.resource_changes is empty and planned_values shows resources" if {
	_changes == []
	_planned_resources
}

violations contains "SENTINEL-TF-000: Malformed plan: input.resource_changes is null; a plan lists its changes or omits the key" if {
	_changes_stated
	_changes == null
}

_changes_stated if "resource_changes" in object.keys(_input)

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
	errored := object.get(_input, "errored", null)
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
} else := sprintf("has an action Terraform does not write (one of %v)", [concat(", ", sort(_plan_actions))]) if {
	some a in change.change.actions
	not a in _plan_actions
} else := "has no change.after object" if {
	# every action other than a pure delete or no-op / read carries the proposed state in change.after
	some action in change.change.actions
	action in {"create", "update"}
	not is_object(object.get(change.change, "after", null))
} else := "has a change.after_unknown that is not an object" if {
	"after_unknown" in object.keys(change.change)
	not is_object(change.change.after_unknown)
}

# the actions of a resource change in Terraform's JSON plan (a replace is ["delete", "create"] or the reverse)
_plan_actions := {"no-op", "create", "read", "update", "delete", "forget"}

_actions_ok(change) if {
	actions := object.get(change, ["change", "actions"], null)
	is_array(actions)
	count(actions) > 0
	every a in actions {
		is_string(a)
	}
}

violations contains msg if {
	some problem in _configuration_problems
	msg := sprintf("SENTINEL-TF-000: Malformed plan: %s", [problem])
}

# The plan's configuration, when it is there, has the shape Terraform writes (internals/json-format, "Configuration
# Representation"): an object holding a root_module object; in every module, resources is a list of resources with an
# address and module_calls maps each name to a call whose module is an object. A plan without configuration has unknown
# values denied (SENTINEL-TF-005); one of another shape read as a configuration that sets nothing, and was never denied.
_configuration_problems contains sprintf("configuration is a %s, not an object", [type_name(c)]) if {
	"configuration" in object.keys(_input)
	c := _input.configuration
	not is_object(c)
}

_configuration_problems contains "configuration has no root_module object" if {
	c := object.get(_input, "configuration", null)
	is_object(c)
	root := object.get(c, "root_module", null)
	not is_object(root)
}

# every module of the configuration as [its name, the module]: root_module, then module_calls.<name>.module
_config_modules contains [_config_module_name(path), module] if {
	is_object(object.get(_input, "configuration", null))
	[path, module] := walk(_input.configuration.root_module)
	_module_path(path)
	is_object(module)
}

_config_module_name(path) := concat(".", array.concat(["configuration.root_module"], [sprintf("%v", [step]) | some step in path]))

_configuration_problems contains sprintf("%s.resources is a %s, not a list", [name, type_name(module.resources)]) if {
	some [name, module] in _config_modules
	"resources" in object.keys(module)
	not is_array(module.resources)
}

_configuration_problems contains sprintf("%s.resources[%d] is not a resource with an address", [name, i]) if {
	some [name, module] in _config_modules
	is_array(object.get(module, "resources", null))
	some i, row in module.resources
	not _config_resource(row)
}

_config_resource(row) if {
	is_object(row)
	is_string(row.address)
}

_configuration_problems contains sprintf("%s.module_calls is a %s, not an object", [name, type_name(module.module_calls)]) if {
	some [name, module] in _config_modules
	"module_calls" in object.keys(module)
	not is_object(module.module_calls)
}

_configuration_problems contains sprintf("%s.module_calls.%s is not a call with a module object", [name, call_name]) if {
	some [name, module] in _config_modules
	some call_name, call in object.get(module, "module_calls", {})
	is_object(module.module_calls)
	not _config_call(call)
}

_config_call(call) if {
	is_object(call)
	is_object(call.module)
}

# Terraform writes booleans in after_unknown. A leaf of another type was read as "known", which hid the value.
violations contains msg if {
	some i, change in _changes
	[path, leaf] := walk(change.change.after_unknown)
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

tag_present(change, tag) if {
	startswith(change.type, "google_")
	_google_label_present(change.change.after, tag)
}

tag_present(change, tag) if {
	startswith(change.type, "azurerm_")
	_azure_tag_present(change.change.after, tag)
}

# Google resources have labels instead (their `tags` are network tags). A label key has no capitals, so a required tag
# is compared without case, "_" and "-": CostCenter is costcenter, cost_center or cost-center.
_google_label_fields := {"labels", "effective_labels", "terraform_labels", "resource_labels"}

_google_label_maps(state) := {[field, object.get(state, field, null)] |
	some field in _google_label_fields
	field in object.keys(state)
} | {[block, object.get(item, field, null)] |
	some block, field in {"settings": "user_labels", "node_config": "resource_labels"}
	some item in _as_list(object.get(state, block, null))
	field in object.keys(item)
}

_google_label_present(state, tag) if {
	some [_, labels] in _google_label_maps(state)
	some key, value in labels
	is_string(value)
	_plain(key) == _plain(tag)
}

_plain(name) := replace(replace(lower(name), "_", ""), "-", "")

# Azure reads a tag name without regard to case
_azure_tag_present(state, tag) if {
	some key, value in object.get(state, "tags", {})
	is_string(value)
	lower(key) == lower(tag)
}

# The changes the rules below judge. A delete, a `removed` block (forget) and a resource the plan leaves as it is
# (no-op) propose nothing; what a no-op resource looks like is for the scan of the running account.
_judged contains change if {
	some change in _input.resource_changes
	not change.change.actions in [["delete"], ["no-op"], ["forget"]]
	not _data_read(change)
}

# A data source read during apply creates nothing.
_data_read(change) if {
	change.mode == "data"
	change.change.actions == ["read"]
}

# A plan that Terraform wrote (format_version) renders every argument of a resource, an unset one as null: a resource
# with no tags, tags_all or labels in either half has no such argument (aws_iam_role_policy, aws_s3_bucket_acl).
# Terraform leaves an unknown value out of after and marks it in after_unknown, so a resource whose every argument is
# unknown has an empty after; with both halves empty, nothing is rendered and nothing is shown.
_type_without_tags(change) if {
	is_string(_input.format_version)
	is_object(change.change.after)
	is_object(change.change.after_unknown)
	count(change.change.after) + count(change.change.after_unknown) > 0
	not startswith(change.type, "google_")
	count({"tags", "tags_all", "labels", "tag"} & (object.keys(change.change.after) | object.keys(change.change.after_unknown))) == 0
}

_type_without_tags(change) if {
	startswith(change.type, "google_")
	is_string(_input.format_version)
	is_object(change.change.after)
	is_object(change.change.after_unknown)
	count(change.change.after) + count(change.change.after_unknown) > 0
	count(_google_label_maps(change.change.after)) == 0
	count(_google_label_fields & object.keys(change.change.after_unknown)) == 0
}

violations contains msg if {
	some change in _judged
	not _type_without_tags(change)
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
	some change in _judged
	change.type in _security_group_types
	some i, rule in _as_list(object.get(change.change.after, "ingress", null))
}

_ingress_rules contains [change.address, "Security group rule", change.change.after, _after_unknown(change)] if {
	some change in _judged
	change.type == "aws_security_group_rule"
	object.get(change.change.after, "type", "") != "egress"
}

_ingress_rules contains [change.address, "Security group rule", change.change.after, _after_unknown(change)] if {
	some change in _judged
	change.type == "aws_vpc_security_group_ingress_rule"
}

# after_unknown as an object ({} when it is missing; a wrong type is a SENTINEL-TF-000 finding)
_after_unknown(change) := u if {
	u := object.get(change.change, "after_unknown", {})
	is_object(u)
} else := {}

# The value itself, or any value inside it, is unknown at plan time.
_unknown_within(u) if {
	[_, leaf] := walk(u)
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

# A prefix length of 0 is every address, however the address part is spelled. In halves or quarters it still is, so /1
# and /2 count, for IPv6 also 2000::/3 (all of the public space) and ::ffff:0:0/96 (all of IPv4).
_whole_internet(cidr) if regex.match(`/0*[0-2]$`, trim_space(cidr))

_whole_internet(cidr) if regex.match(`:.*/0*3$`, trim_space(cidr))

_whole_internet(cidr) if regex.match(`(?i)^(?:::|(?:0{1,4}:){5})ffff:(?:0{1,4}:0{1,4}|0\.0\.0\.0|:)/0*9[0-8]$`, trim_space(cidr))

# The world-open CIDRs a rule admits, IPv4 or IPv6.
_list_fields := ["cidr_blocks", "ipv6_cidr_blocks"]

_single_fields := ["cidr_ipv4", "cidr_ipv6"]

_open_cidrs(rule) := {cidr |
	some field in array.concat(_list_fields, _single_fields)
	some cidr in _as_list(object.get(rule, field, null))
	is_string(cidr)
	_whole_internet(cidr)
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
_protocol(rule) := lower(sprintf("%v", [p])) if {
	p := rule.protocol
	p != null
} else := lower(sprintf("%v", [p])) if {
	p := rule.ip_protocol
	p != null
} else := ""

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

# Only icmp, icmpv6 and the protocols written as another number have no ports. Any other text is read as every port.
covers_port(rule, _) if {
	not _protocol(rule) in {"", "tcp", "6", "udp", "17"}
	not regex.match(`^(icmp|icmpv6|0|[1-9][0-9]*)$`, _protocol(rule))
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

# AWS region names: only aws_ resources are compared with them. The region of a google_ and the location of an azurerm_
# resource are not judged.
approved_regions := {"us-east-1", "us-east-2", "us-west-2", "eu-west-1"}

violations contains msg if {
	some change in _judged
	startswith(change.type, "aws_")
	region := object.get(change.change.after, "region", "")
	region != ""
	region != null
	not approved_regions[region]
	msg := sprintf(
		"SENTINEL-TF-003: Resource '%v' uses unapproved region '%v' (allowed: %v)",
		[change.address, _shown(change, "region"), concat(", ", approved_regions)],
	)
}

# A value the plan flags as sensitive is in clear text in `after`: it is judged, and not repeated in a message.
_shown(change, attr) := "(sensitive value)" if {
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
	some change in _judged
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
	[path, uri] := walk(object.get(change.change.after, attr, null))
	path[count(path) - 1] == "uri"
	uri in _public_grantee_uris
	msg := sprintf("SENTINEL-TF-004: S3 '%v' grants access to %v", [change.address, uri])
}

# =============================================================================
# ATTRIBUTES THE GATE JUDGES ARE KNOWN AT PLAN TIME
# =============================================================================

# Address without instance keys -> the resources as configured.
# One set of rows per address, built once (asking a partial rule for one address would walk the configuration again).
# A hand-made document that states an address twice has two rows: an argument is then unset only when both say so.
_config := _config_rows

_config_rows[address] contains r if {
	[path, r] := walk(_input.configuration.root_module)
	n := count(path)
	n % 3 == 2
	path[n - 2] == "resources"
	module_path := array.slice(path, 0, n - 2)
	_module_path(module_path)
	address := concat("", [_module_prefix(module_path), r.address])
}

# (module_calls, <name>, module)*
_module_path(path) if {
	count(path) % 3 == 0
	every i, step in path {
		_module_step(i, step)
	}
}

_module_prefix(path) := concat("", [sprintf("module.%s.", [step]) | some i, step in path; i % 3 == 1])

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

# the module of a configuration address ("module.a.", "" for the root) and the rest of it
_module_of(address) := regex.find_n(`^(module\.[^.]+\.)*`, address, 1)[0]

_expression(row, attr) := object.get(object.get(row, "expressions", {}), attr, null)

# The plan shows the resource's configuration and nobody gave the argument a value: it is not there, it is null, or it
# is made only of values that a plan always knows (root variables, constants, defaults, also passed through modules). The
# caller asks about a value that is unknown; made of known values it would be in the plan, unless it is null.
#
# This proves "unset" for a plain argument and for the ingress of a security group (an attribute in block syntax:
# Terraform renders a dynamic "ingress" as an element of ingress, never as a wholly unknown ingress). A dynamic block of
# any other kind is missing from the configuration and looks unset.
#
# The plan lists what an expression refers to, not the expression. A function whose result is unknown without any
# reference, uuid() or timestamp(), is invisible beside a variable: coalesce(var.acl, uuid()) is read as unset. Alone it
# is seen. A local value or each.value is not traced, and is denied.
_argument_unset(change, attr) if {
	address := _config_address(change.address)
	rows := _config[address]
	every row in rows {
		_no_value(_expression(row, attr), _module_of(address))
	}
}

_no_value(expression, _) if expression == null

_no_value(expression, _) if {
	"constant_value" in object.keys(expression)
	expression.constant_value == null
}

_no_value(expression, module) if {
	nodes := _variable_nodes(expression, module)
	every node in nodes {
		node in _known_variables
	}
}

# The variables an expression refers to, as "<module>var.<name>"; undefined when it refers to anything else or nothing.
_variable_nodes(expression, module) := nodes if {
	count(expression.references) > 0
	every ref in expression.references {
		startswith(ref, "var.")
	}
	nodes := {concat("", [module, regex.find_n(`^var\.[A-Za-z0-9_-]+`, ref, 1)[0]]) | some ref in expression.references}
}

# Every variable as [node, where its value comes from]: "known", "other", or the set of variables it is passed from.
_variables contains [node, source] if {
	[path, module] := walk(_input.configuration.root_module)
	_module_path(path)
	some name, declared in module.variables
	node := concat("", [_module_prefix(path), "var.", name])
	source := _variable_source(path, name, declared)
}

# a plan has the value of every variable of the root module
_variable_source([], _, _) := "known"

_variable_source(path, name, declared) := source if {
	count(path) > 0
	call := object.get(_input.configuration.root_module, array.slice(path, 0, count(path) - 1), {})
	expression := object.get(object.get(call, "expressions", {}), name, "not passed")
	source := _passed(expression, declared, _module_prefix(array.slice(path, 0, count(path) - 3)))
}

_passed(expression, declared, parent) := "known" if {
	expression == "not passed"
	"default" in object.keys(declared)
} else := "known" if {
	"constant_value" in object.keys(expression)
} else := nodes if {
	nodes := _variable_nodes(expression, parent)
} else := "other"

# Each variable and what it is passed from. One that the configuration does not declare leads to "other".
_variable_graph := {node: from |
	some [node, source] in _variables
	from := _edges(source)
}

_edges(source) := source | {"other" | some from in source; not from in _declared_variables} if {
	is_set(source)
} else := {source}

_declared_variables := {node | some [node, _] in _variables}

_known_variables contains node if {
	some node in _declared_variables
	not "other" in graph.reachable(object.union(_variable_graph, {"known": set(), "other": set()}), {node})
}

_argument_set(change, attr) if {
	some row in _config[_config_address(change.address)]
	_expression(row, attr) != null
}

_unknown_judged contains [change.address, "SENTINEL-TF-004", "acl"] if {
	some change in _s3_acl_changes
	_unknown_within(object.get(_after_unknown(change), "acl", null))
	not _argument_unset(change, "acl")
}

# access_control_policy and acl exclude each other, so a known acl proves there is no access_control_policy block.
_unknown_judged contains [change.address, "SENTINEL-TF-004", "access_control_policy"] if {
	some change in _s3_acl_changes
	change.type == "aws_s3_bucket_acl"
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
	[path, true] = walk(u)
	last := path[count(path) - 1]
	_grantee_key(last)
}

_grantee_key(key) if key in {"uri", "grant", "grantee"}

_grantee_key(key) if is_number(key)

_unknown_judged contains [change.address, "SENTINEL-TF-003", "region"] if {
	some change in _judged
	startswith(change.type, "aws_")
	_unknown_within(object.get(_after_unknown(change), "region", null))
	not _argument_unset(change, "region")
}

_unknown_judged contains [change.address, "SENTINEL-TF-002", "type"] if {
	some change in _judged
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
	some change in _judged
	change.type in _security_group_types
	_ingress_unknown(object.get(_after_unknown(change), "ingress", null))
	not _ingress_unset(change)
}

_ingress_unknown(u) if u == true

_ingress_unknown(u) if {
	some item in u
	item == true
}

# nobody wrote a rule in the group: it has none, or its rules are resources of their own, which are judged there
_ingress_unset(change) if {
	_after_unknown(change).ingress == true
	_argument_unset(change, "ingress")
}

violations contains msg if {
	some [address, id, attr] in _unknown_judged
	msg := sprintf("SENTINEL-TF-005: Cannot evaluate %v for '%v': %v is not known until apply; set it to a value Terraform knows at plan time", [id, address, attr])
}

# ── evidence that cannot be read ──────────────────────────────────────────────
# What an absent argument means, by the documentation of the AWS provider (registry.terraform.io/providers/hashicorp/aws).
# A plan shows an argument nobody set as null, leaves it out, or marks it unknown when the provider computes it.
#   safe default       acl, grant (aws_s3_bucket): a new bucket is private. ingress: no inline rule.
#   judged elsewhere   region: the region of the provider configuration, read from the plan's `configuration`
#   no default         type, protocol, from_port and to_port of a rule; ip_protocol of aws_vpc_security_group_ingress_rule;
#                      one of acl and access_control_policy of aws_s3_bucket_acl; one source of every ingress rule
# What has no default and is missing was lost from the document: [address, problem].

# Arguments a rule reads. One that the configuration sets to a value and the plan shows neither as a value nor as
# unknown is a contradiction, and the gate does not pick the convenient half.
_judged_arguments := {"acl", "grant", "access_control_policy", "ingress", "region", "type", "cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"}

_unreadable contains [c.address, sprintf("%s is set in the configuration and missing from change.after", [attr])] if {
	some c in _judged
	some attr in _judged_arguments
	object.get(c.change.after, attr, null) in {null, "", [], {}}
	not _unknown_within(object.get(_after_unknown(c), attr, null))
	not _left_as_it_is(c, attr)
	some row in _config[_config_address(c.address)]
	_sets_a_value(_expression(row, attr))
}

# lifecycle { ignore_changes }: an update leaves the value that is there, whatever the configuration says. The plan does
# not show the lifecycle block, but it shows the same value before and after. (A replacement applies the configuration.)
_left_as_it_is(c, attr) if {
	c.change.actions == ["update"]
	is_object(c.change.before)
	object.get(c.change.before, attr, null) == object.get(c.change.after, attr, null)
}

# a constant, or a block that is written out
_sets_a_value(expression) if not object.get(expression, "constant_value", null) in {null, "", false, [], {}}

_sets_a_value(expression) if {
	is_array(expression)
	count(expression) > 0
}

# after_unknown has the structure of after (internals/json-format); one of another shape hides what is unknown.
_unreadable contains [c.address, sprintf("change.after_unknown has %s at %v where change.after has %s", [type_name(marks), concat(".", [sprintf("%v", [step]) | some step in path]), type_name(value)])] if {
	some c in _judged
	[path, marks] := walk(_after_unknown(c))
	count(path) > 0
	type_name(marks) in {"array", "object"}
	value := object.get(c.change.after, path, null)
	value != null
	type_name(value) != type_name(marks)
}

_unreadable contains [c.address, sprintf("change.after_unknown marks %d entries at %v where change.after has %d", [count(marks), concat(".", [sprintf("%v", [step]) | some step in path]), count(value)])] if {
	some c in _judged
	[path, marks] := walk(_after_unknown(c))
	is_array(marks)
	value := object.get(c.change.after, path, null)
	is_array(value)
	count(marks) > count(value)
}

# Every resource a plan changes is in its configuration, as data sources are (a resource the configuration no longer
# holds is deleted, and that is not judged; nor is a data source read). With the configuration there and the resource
# not in it, the rows that tell an unknown argument from an unset one, or a value the plan lost, are gone.
_unreadable contains [c.address, "is not in the plan's configuration"] if {
	is_object(object.get(object.get(_input, "configuration", {}), "root_module", null))
	some c in _judged
	not _config[_config_address(c.address)]
}

# Terraform leaves out the expressions of a resource whose author set nothing.
_unreadable contains [c.address, "has expressions in the configuration that are not an object"] if {
	some c in _judged
	some row in _config[_config_address(c.address)]
	not is_object(object.get(row, "expressions", {}))
}

# Every source an ingress rule can name. A rule that names none lost it.
_source_fields := {"cidr_blocks", "ipv6_cidr_blocks", "prefix_list_ids", "security_groups", "source_security_group_id", "cidr_ipv4", "cidr_ipv6", "prefix_list_id", "referenced_security_group_id"}

_names_a_source(rule, _) if {
	some field in _source_fields
	some value in _as_list(object.get(rule, field, null))
	is_string(value)
	trim_space(value) != ""
}

_names_a_source(rule, _) if rule.self == true

_names_a_source(_, unknown) if {
	some field in (_source_fields | {"self"})
	_unknown_within(_child(unknown, field))
}

_unreadable contains [address, "has an ingress rule without any source (no CIDR, security group, prefix list or self)"] if {
	some [address, label, rule, unknown] in _ingress_rules
	is_object(rule)
	not _names_a_source(rule, unknown)
	not _admits_nobody(label, rule)
}

# An inline block that Terraform wrote shows every list. All of them there and empty (cidr_blocks = var.cidrs, with [])
# admit nobody: "If nothing is specified, traffic will be blocked" (hashicorp/aws, aws_security_group).
_admits_nobody("Security group", rule) if {
	every field in ["cidr_blocks", "ipv6_cidr_blocks", "prefix_list_ids", "security_groups"] {
		rule[field] == []
	}
}

# aws_security_group_rule computes source_security_group_id, so an unknown one is no source when the configuration shows
# that the author set none of the sources that are unknown.
_unreadable contains [c.address, "has an ingress rule without any source: what is unknown is computed by the provider"] if {
	some c in _judged
	c.type == "aws_security_group_rule"
	object.get(c.change.after, "type", "") != "egress"
	not _names_a_source(c.change.after, {})
	every field in ["cidr_blocks", "ipv6_cidr_blocks", "prefix_list_ids", "self", "source_security_group_id"] {
		_source_not_coming(c, field)
	}
}

_source_not_coming(c, field) if not _unknown_within(object.get(_after_unknown(c), field, null))

_source_not_coming(c, field) if _argument_unset(c, field)

_unreadable contains [address, sprintf("has an ingress rule whose %s is missing", [field])] if {
	some [address, _, rule, unknown] in _ingress_rules
	is_object(rule)
	some field in _required_fields(rule)
	object.get(rule, field, null) == null
	not _unknown_within(_child(unknown, field))
}

# aws_vpc_security_group_ingress_rule: the ports are optional there, and a missing range is read as every port
_required_fields(rule) := {"ip_protocol"} if {
	"ip_protocol" in object.keys(rule)
} else := {"protocol", "from_port", "to_port"}

_unreadable contains [address, sprintf("has an ingress rule whose %s is a %s, not text", [field, type_name(value)])] if {
	some [address, _, rule, _] in _ingress_rules
	some field in ["protocol", "ip_protocol"]
	value := object.get(rule, field, null)
	value != null
	not is_string(value)
}

_unreadable contains [address, sprintf("has an ingress rule whose self is a %s, not true or false", [type_name(value)])] if {
	some [address, _, rule, _] in _ingress_rules
	value := object.get(rule, "self", null)
	not type_name(value) in {"boolean", "null"}
}

# The provider accepts nothing but CIDR notation. Text that is not ("", "any") was compared as a network that is not open.
_unreadable contains [address, sprintf("has an ingress rule whose %s holds text that is not a CIDR", [field])] if {
	some [address, _, rule, _] in _ingress_rules
	some field in ["cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"]
	some cidr in _as_list(object.get(rule, field, null))
	is_string(cidr)
	not regex.match(`^[0-9A-Fa-f:.]+/[0-9]{1,3}$`, trim_space(cidr))
}

_unreadable contains [address, sprintf("has an ingress rule whose %s is a %s, not a list", [field, type_name(value)])] if {
	some [address, _, rule, _] in _ingress_rules
	some field in ["cidr_blocks", "ipv6_cidr_blocks"]
	value := object.get(rule, field, null)
	value != null
	not is_array(value)
}

_unreadable contains [c.address, "has neither acl nor access_control_policy; the provider requires one of them"] if {
	some c in _judged
	c.type == "aws_s3_bucket_acl"
	every attr in ["acl", "access_control_policy"] {
		object.get(c.change.after, attr, null) in {null, "", []}
		not _unknown_within(object.get(_after_unknown(c), attr, null))
	}
}

# A grant that does not say who gets it: an empty block, or a group without its uri.
_unreadable contains [c.address, sprintf("has a %s that does not say whom it admits", [attr])] if {
	some c in _judged
	c.type in {"aws_s3_bucket", "aws_s3_bucket_acl"}
	some attr in ["access_control_policy", "grant"]
	[path, block] := walk(object.get(c.change.after, attr, null))
	_admits_unknown_party(attr, path, block)
	not _unknown_within(object.get(_after_unknown(c), array.concat([attr], path), false))
}

_admits_unknown_party(_, _, block) if block == {}

_admits_unknown_party(_, _, block) if {
	block.type == "Group"
	not _nonblank(object.get(block, "uri", null))
}

# a grant of access_control_policy names its grantee in a block
_admits_unknown_party("access_control_policy", path, block) if {
	path[count(path) - 2] == "grant"
	is_object(block)
	object.get(block, "grantee", null) in {null, []}
}

_nonblank(v) if {
	is_string(v)
	trim_space(v) != ""
}

# ── the region nobody wrote on the resource ───────────────────────────────────
# A resource without `region` (provider 5, which has no such argument) goes to the region of its provider configuration.
# Read when the plan shows it as a constant or a root variable; a region from the environment is in no plan, and no
# finding can name it. The provider's region says nothing about a global type: in a plan of provider 6 that is one
# without the argument, beside resources that have it; otherwise the types below.
# The provider documents these services and resources as global ("Enhanced Region Support", Non-region-aware resources).
# ECR Public is not on that list; its API exists in us-east-1 and us-west-2 only and its registry is public worldwide.
_global_services := `^aws_(account|arcregionswitch|billing|bcmdataexports|budgets|cloudfront|cloudfrontkeyvaluestore|ce|costoptimizationhub|cur|ecrpublic|globalaccelerator|iam|rolesanywhere|invoicing|networkmanager|organizations|pricing|route53|route53domains|route53recoverycontrolconfig|route53recoveryreadiness|savingsplans|shield|notifications|notificationscontacts|waf)_`

_global_resources := {
	"aws_backup_global_settings", "aws_chimesdkvoice_global_settings",
	"aws_cloudtrail_organization_delegated_admin_account", "aws_dx_gateway", "aws_fms_admin_account",
	"aws_vpc_ipam_organization_admin_account", "aws_ram_sharing_with_organization",
	"aws_s3_account_public_access_block", "aws_servicecatalog_organizations_access",
}

_global_type(c) if regex.match(_global_services, c.type)

_global_type(c) if c.type in _global_resources

_global_type(c) if {
	not "region" in object.keys(c.change.after)
	some other in _judged
	"region" in object.keys(other.change.after)
}

_provider_regions contains [c.address, region] if {
	some c in _judged
	startswith(c.type, "aws_")
	not _global_type(c)
	object.get(c.change.after, "region", null) in {null, ""}
	some row in _config[_config_address(c.address)]
	expression := _input.configuration.provider_config[row.provider_config_key].expressions.region
	region := _root_value(expression)
	is_string(region)
	region != ""
}

_root_value(expression) := expression.constant_value

_root_value(expression) := _input.variables[name].value if {
	some ref in expression.references
	name := regex.find_all_string_submatch_n(`^var\.([A-Za-z0-9_-]+)$`, ref, 1)[0][1]
	count(expression.references) == 1
}

violations contains msg if {
	some [address, problem] in _unreadable
	msg := sprintf("SENTINEL-TF-000: Malformed plan: '%v' %v", [address, problem])
}

violations contains msg if {
	some [address, region] in _provider_regions
	not approved_regions[region]
	msg := sprintf("SENTINEL-TF-003: Resource '%v' uses the region of its provider configuration, unapproved region '%v' (allowed: %v)", [address, region, concat(", ", approved_regions)])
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
