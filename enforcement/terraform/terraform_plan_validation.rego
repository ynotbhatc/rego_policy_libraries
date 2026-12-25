# Terraform plan enforcement — pre-apply gate against a Terraform plan.
#
# Evaluated against `terraform show -json tfplan.bin` output.
# OPA endpoint: POST /v1/data/enforcement/terraform/plan/compliance_report
#
# Input shape (subset of Terraform plan JSON):
#   input.resource_changes[].address        — "aws_instance.web"
#   input.resource_changes[].type           — "aws_instance"
#   input.resource_changes[].change.actions — ["create"] | ["update"] | ["delete"] | ["no-op"]
#   input.resource_changes[].change.after   — proposed new state (config, tags)
#   input.resource_changes[].change.after_unknown — same shape as `after`, true where the value is not known until
#                                             apply; `after` leaves such a value out. An object when present; when it
#                                             is missing every value is read as known, so send the whole plan.
#   input.resource_changes[].change.after_sensitive — optional; a value flagged here is judged and is not printed
#   input.resource_changes[].mode           — "managed" | "data"; a data source read creates nothing and is not judged
#   input.configuration                     — the plan's own configuration tree. It shows whether the author set an
#                                             argument; without it an unknown argument is read as set.
#   input.errored                           — true on a plan that failed; such a plan is refused
#
#
# Values unknown at plan time (format: https://developer.hashicorp.com/terraform/internals/json-format). A value
# this gate judges and cannot see is never read as a pass: AAC-TF-012 names it.
#   - `terraform show -json` also marks an argument nobody set as unknown when the provider computes it (S3 acl,
#     associate_public_ip_address, the ingress of a new security group). Such an argument is read as unset when the
#     plan's configuration does not hold it, or makes it of nothing but variables, constants and defaults: a plan knows
#     those, so an unknown result means null. (uuid() beside a variable is not seen; see _argument_unset.) Without
#     `configuration` nobody can tell, and it is denied.
#   - An IAM policy document that interpolates the ARN of a resource created in the same plan is unknown as a whole.
#     Written with jsonencode it is denied. Written as data.aws_iam_policy_document its statements are in the plan, and
#     they are judged instead. The plan shows which data source `policy` refers to and not the expression around it, so
#     two ways to change the document on the way are NOT seen:
#       replace(data.aws_iam_policy_document.d.json, "s3:GetObject", "*")
#       jsonencode({Statement = concat(jsondecode(data.aws_iam_policy_document.d.json).Statement, [...])})
#     Every policy judged this way is listed in the report under advisory_notes, for a person to look at. The notes are
#     no findings and do not change the decision.
# The region of a provider configuration that comes from the environment (AWS_REGION) or a profile is not in the plan: a
# resource without `region` then has no region finding. (Provider 6 writes the region on every regional resource.)
# Not visible: a `dynamic "grant"` (aws_s3_bucket) or `dynamic "inline_policy"` (aws_iam_role) over an unknown list
# looks exactly like a block nobody wrote; denying it would deny every new bucket and role, so it has no finding.
# The entries of a managed prefix list (prefix_list_ids) are not in a plan either.

# METADATA
# title: "Terraform plan enforcement — pre-apply gate against a Terraform plan"
# custom:
#   class: enforcement
#   framework: enforcement_terraform
#   source: aac
#   domains: [iac, terraform]
#   coverage:
#     checks: 30
#     cited: 0
#     density: gate
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: n/a
#     as_of: v2.8.0
package enforcement.terraform.plan

import rego.v1

# ── configuration data (override via data.enforcement.terraform.plan.config) ──
required_tags := {"Environment", "Owner", "CostCenter"}

sensitive_ports := {22, 3389, 5432, 3306, 1433, 6379, 27017}

# AWS region names: only aws_ resources are compared with them. The region of a google_ and the location of an azurerm_
# resource are not judged.
approved_regions := {"us-east-1", "us-east-2", "us-west-2", "eu-west-1"}

# ── helpers ───────────────────────────────────────────────────────────────────
# Every managed resource whose change is not a pure delete/no-op, with its
# proposed post-apply state.
_changes contains c if {
	some c in _resource_changes
	actions := object.get(c.change, "actions", [])
	not actions == ["delete"]
	not actions == ["no-op"]
	not actions == ["forget"] # a `removed` block: the resource leaves the state and is not changed
	not _data_read(c)
}

# A data source read during apply: it creates nothing, and its attributes describe something that exists.
_data_read(c) if {
	c.mode == "data"
	object.get(c.change, "actions", []) == ["read"]
}

# The input document, or {} when there is none (with no input document `input` itself is undefined).
default _input := {}

_input := input if is_object(input)

# The resource changes to evaluate: input.resource_changes when it is an array, else none.
default _resource_changes := []

_resource_changes := input.resource_changes if is_array(input.resource_changes)

_nonempty_string(v) if {
	is_string(v)
	trim_space(v) != ""
}

# What makes a resource change unreadable, as [index, problem]. A change without `change`, `type` or `address`
# was dropped by every rule here (object.get on a missing object is an error, an undefined c.address leaves the
# finding undefined), which let the resource through the gate unexamined. AAC-TF-000 refuses it by position.
_change_problems contains [i, sprintf("is not an object (got %s)", [type_name(c)])] if {
	some i, c in _resource_changes
	not is_object(c)
}

_change_problems contains [i, "has no type (a non-empty string)"] if {
	some i, c in _resource_changes
	is_object(c)
	not _nonempty_string(object.get(c, "type", null))
}

_change_problems contains [i, "has no address (a non-empty string)"] if {
	some i, c in _resource_changes
	is_object(c)
	not _nonempty_string(object.get(c, "address", null))
}

_change_problems contains [i, "has no change object"] if {
	some i, c in _resource_changes
	is_object(c)
	not is_object(object.get(c, "change", null))
}

_change_problems contains [i, "has a change.actions that is not a non-empty list of strings"] if {
	some i, c in _resource_changes
	is_object(c.change)
	not _actions_valid(object.get(c.change, "actions", null))
}

_actions_valid(actions) if {
	is_array(actions)
	count(actions) > 0
	every a in actions {
		is_string(a)
	}
}

# the actions of a resource change in Terraform's JSON plan (a replace is ["delete", "create"] or the reverse); any other
# text ("", "banana") is not a change Terraform proposes, and a rule that reads the actions cannot tell what it does
_plan_actions := {"no-op", "create", "read", "update", "delete", "forget"}

_change_problems contains [i, sprintf("has an action Terraform does not write (one of %s)", [concat(", ", sort(_plan_actions))])] if {
	some i, c in _resource_changes
	is_object(c.change)
	_actions_valid(object.get(c.change, "actions", null))
	some a in c.change.actions
	not a in _plan_actions
}

# the proposed state is an object for every action except a pure delete or no-op (where it is null or the prior state)
_change_problems contains [i, "has a change.after that is not an object"] if {
	some i, c in _resource_changes
	is_object(c.change)
	actions := object.get(c.change, "actions", null)
	_actions_valid(actions)
	not actions == ["delete"]
	not actions == ["no-op"]
	not actions == ["forget"]
	not is_object(object.get(c.change, "after", null))
}

_change_problems contains [i, sprintf("has a change.after_unknown that is not an object (got %s)", [type_name(u)])] if {
	some i, c in _resource_changes
	is_object(c.change)
	"after_unknown" in object.keys(c.change)
	u := c.change.after_unknown
	not is_object(u)
}

# Terraform writes booleans there. A leaf of another type was read as "known", which hid the value.
_change_problems contains [i, sprintf("has a change.after_unknown that holds a %s where true or false belongs", [type_name(leaf)])] if {
	some i, c in _resource_changes
	[path, leaf] := walk(c.change.after_unknown)
	count(path) > 0
	not type_name(leaf) in {"boolean", "object", "array"}
}

_after(c) := object.get(c.change, "after", {})

# after_unknown as an object ({} when it is missing; a wrong type is an AAC-TF-000 finding above)
_after_unknown(c) := u if {
	u := object.get(c.change, "after_unknown", {})
	is_object(u)
} else := {}

# The value itself, or any value inside it, is unknown at plan time.
_unknown_within(u) if {
	[_, leaf] := walk(u)
	leaf == true
}

_attr_unknown(c, attr) if _unknown_within(object.get(_after_unknown(c), attr, null))

_child(u, key) := v if {
	is_object(u)
	v := u[key]
} else := v if {
	is_array(u)
	v := u[key]
} else if {
	u == true
} else := false

# One value where the format allows a value or a list of values.
_as_list(v) := v if {
	is_array(v)
} else := [] if {
	v == null
} else := [v]

# ── the plan's configuration: what the author wrote ───────────────────────────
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
_argument_unset(c, attr) if {
	address := _config_address(c.address)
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

_argument_set(c, attr) if {
	some row in _config[_config_address(c.address)]
	_expression(row, attr) != null
}

# ── findings (structured) ─────────────────────────────────────────────────────
# AAC-TF-001 — S3 bucket must declare server-side encryption.
findings contains f if {
	some c in _changes
	c.type == "aws_s3_bucket"
	after := _after(c)
	not _inline_encryption(object.get(after, "server_side_encryption_configuration", null))
	not _encrypted_by_separate_resource(c)
	f := _finding("AAC-TF-001", "high", c.address, sprintf("S3 bucket %q has no server_side_encryption_configuration", [c.address]))
}

# Since AWS provider 4 the setting is a resource of its own, aws_s3_bucket_server_side_encryption_configuration. It
# belongs to a bucket when both carry the same known bucket name.
_encrypted_by_separate_resource(c) if {
	some sse in _encryption_resources
	name := object.get(_after(sse), "bucket", null)
	_nonempty_string(name)
	name == object.get(_after(c), "bucket", null)
}

# The name of a new bucket is usually unknown, so the configuration's reference is read: an encryption resource of
# the same module refers to this bucket and to no other. With count / for_each, there must be as many of them as
# buckets. A reference through a local value is not in the plan's configuration and does not count.
_encrypted_by_separate_resource(c) if {
	bucket := _config_address(c.address)
	linked := {sse.address |
		some sse in _encryption_resources
		_encrypted_bucket(_config_address(sse.address)) == bucket
	}
	buckets := {b.address |
		some b in _resource_changes
		_config_address(b.address) == bucket
		not b.change.actions in [["delete"], ["forget"]]
	}
	count(linked) >= count(buckets)
}

# The address of the one bucket an encryption resource refers to: in `bucket`, or in for_each when `bucket` is each.*
_encrypted_bucket(address) := concat("", [_module_of(address), name]) if {
	some row in _config[address]
	names := {found |
		some ref in _bucket_references(row)
		found := regex.find_n(`^aws_s3_bucket\.[^.\[]+`, ref, 1)[0]
	}
	count(names) == 1
	some name in names
}

_bucket_references(row) := row.for_each_expression.references if {
	every ref in row.expressions.bucket.references {
		regex.match(`^each(\.|$)`, ref)
	}
} else := row.expressions.bucket.references

_encryption_resources contains c if {
	some c in _resource_changes
	c.type == "aws_s3_bucket_server_side_encryption_configuration"
	not c.change.actions in [["delete"], ["forget"]]
	_configured(object.get(_after(c), "rule", null))
}

# AAC-TF-002 — S3 bucket must not be public via a canned ACL.
findings contains f if {
	some c in _changes
	c.type in {"aws_s3_bucket", "aws_s3_bucket_acl"}
	acl := object.get(_after(c), "acl", "")
	acl in {"public-read", "public-read-write", "authenticated-read"}
	f := _finding("AAC-TF-002", "critical", c.address, sprintf("S3 %q uses a public/authenticated ACL %q", [c.address, acl]))
}

# AAC-TF-002 — nor via a grant to everyone (access_control_policy of the ACL resource, grant of the bucket).
_public_grantee_uris := {
	"http://acs.amazonaws.com/groups/global/AllUsers",
	"http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}

findings contains f if {
	some c in _changes
	c.type in {"aws_s3_bucket", "aws_s3_bucket_acl"}
	some attr in ["access_control_policy", "grant"]
	[path, uri] := walk(object.get(_after(c), attr, null))
	path[count(path) - 1] == "uri"
	uri in _public_grantee_uris
	f := _finding("AAC-TF-002", "critical", c.address, sprintf("S3 %q grants access to %s", [c.address, uri]))
}

findings contains f if {
	some c in _changes
	c.type in {"aws_s3_bucket", "aws_s3_bucket_acl"}
	acl := object.get(_after(c), "acl", null)
	acl != null
	not is_string(acl)
	f := _finding("AAC-TF-002", "critical", c.address, sprintf("S3 %q: evidence invalid, acl is not a string (got %s)", [c.address, type_name(acl)]))
}

# AAC-TF-003 — EBS volumes must be encrypted.
findings contains f if {
	some c in _changes
	c.type == "aws_ebs_volume"
	object.get(_after(c), "encrypted", false) != true
	f := _finding("AAC-TF-003", "high", c.address, sprintf("EBS volume %q is not encrypted", [c.address]))
}

# AAC-TF-004 — RDS storage must be encrypted.
findings contains f if {
	some c in _changes
	c.type == "aws_db_instance"
	object.get(_after(c), "storage_encrypted", false) != true
	f := _finding("AAC-TF-004", "high", c.address, sprintf("RDS instance %q has storage_encrypted=false", [c.address]))
}

# AAC-TF-005 — RDS must not be publicly accessible (an Aurora instance is a resource type of its own).
_rds_instance_types := {"aws_db_instance", "aws_rds_cluster_instance"}

findings contains f if {
	some c in _changes
	c.type in _rds_instance_types
	object.get(_after(c), "publicly_accessible", false) == true
	f := _finding("AAC-TF-005", "critical", c.address, sprintf("RDS instance %q is publicly_accessible", [c.address]))
}

findings contains f if {
	some c in _changes
	c.type in _rds_instance_types
	some key, v in _after(c)
	key == "publicly_accessible"
	v != null
	not is_boolean(v)
	f := _finding("AAC-TF-005", "critical", c.address, sprintf("RDS instance %q: evidence invalid, publicly_accessible is not a boolean (got %s)", [c.address, type_name(v)]))
}

# AAC-TF-006 — no ingress from the whole internet (IPv4 or IPv6) to a sensitive port.
# Every ingress rule of the plan as [address, label, rule, unknown], whichever resource type carries it.
_security_group_types := {"aws_security_group", "aws_default_security_group"}

_ingress_rules contains [c.address, "Security group", rule, _child(object.get(_after_unknown(c), "ingress", {}), i)] if {
	some c in _changes
	c.type in _security_group_types
	some i, rule in _as_list(object.get(_after(c), "ingress", null))
	is_object(rule)
}

_ingress_rules contains [c.address, "Security group rule", _after(c), _after_unknown(c)] if {
	some c in _changes
	c.type == "aws_security_group_rule"
	object.get(_after(c), "type", "") != "egress"
}

_ingress_rules contains [c.address, "Security group rule", _after(c), _after_unknown(c)] if {
	some c in _changes
	c.type == "aws_vpc_security_group_ingress_rule"
}

findings contains f if {
	some [address, label, rule, unknown] in _ingress_rules
	some cidr in _cidrs(rule)
	_whole_internet(cidr)
	some port in sensitive_ports
	_rule_covers_port(rule, unknown, port)
	f := _finding("AAC-TF-006", "critical", address, sprintf("%s %q exposes port %v to %s", [label, address, port, cidr]))
}

# a CIDR that is known and is not text was compared by no rule
findings contains f if {
	some [address, label, rule, unknown] in _ingress_rules
	some field in _cidr_fields
	some i, cidr in _as_list(object.get(rule, field, null))
	not is_string(cidr)
	not _child(_child(unknown, field), i) == true
	f := _finding("AAC-TF-006", "critical", address, sprintf("%s %q: evidence invalid, %s holds a value that is not a string (got %s)", [label, address, field, type_name(cidr)]))
}

findings contains f if {
	some c in _changes
	c.type in _security_group_types
	some i, rule in _as_list(object.get(_after(c), "ingress", null))
	not is_object(rule)
	not _child(object.get(_after_unknown(c), "ingress", {}), i) == true
	f := _finding("AAC-TF-006", "critical", c.address, sprintf("Security group %q: evidence invalid, ingress[%d] is not an object (got %s)", [c.address, i, type_name(rule)]))
}

# AAC-TF-007 — EC2 instances must require IMDSv2 (http_tokens = "required").
findings contains f if {
	some c in _changes
	c.type == "aws_instance"
	opts := object.get(_after(c), "metadata_options", [])
	not _imdsv2_required(opts)
	f := _finding("AAC-TF-007", "medium", c.address, sprintf("EC2 instance %q does not require IMDSv2 (http_tokens != \"required\")", [c.address]))
}

# AAC-TF-008 — no auto-assigned public IPs on instances.
findings contains f if {
	some c in _changes
	c.type == "aws_instance"
	object.get(_after(c), "associate_public_ip_address", false) == true
	f := _finding("AAC-TF-008", "medium", c.address, sprintf("EC2 instance %q auto-assigns a public IP", [c.address]))
}

findings contains f if {
	some c in _changes
	c.type == "aws_instance"
	some key, v in _after(c)
	key == "associate_public_ip_address"
	v != null
	not is_boolean(v)
	f := _finding("AAC-TF-008", "medium", c.address, sprintf("EC2 instance %q: evidence invalid, associate_public_ip_address is not a boolean (got %s)", [c.address, type_name(v)]))
}

# AAC-TF-009 — IAM policies must not grant Action:* on Resource:*.
# The policy documents of a resource as [address, document]. Statement, Action and Resource take one value or a list
# (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html).
_iam_policy_types := {"aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy"}

_iam_documents contains [c.address, object.get(_after(c), "policy", null)] if {
	some c in _changes
	c.type in _iam_policy_types
	not _attr_unknown(c, "policy")
}

_iam_documents contains [c.address, object.get(inline, "policy", null)] if {
	some c in _changes
	c.type == "aws_iam_role"
	some i, inline in _as_list(object.get(_after(c), "inline_policy", null))
	is_object(inline)
	not _empty_inline_policy(inline)
	not _child(_child(object.get(_after_unknown(c), "inline_policy", {}), i), "policy") == true
}

# `inline_policy {}` is the documented way to say the role has none; the plan renders it with empty texts.
_empty_inline_policy(inline) if {
	every key in ["name", "policy"] {
		object.get(inline, key, null) in {null, ""}
	}
}

# An unknown policy that refers to one data.aws_iam_policy_document: the address of that data source.
_policy_document_address(c) := concat("", [_module_of(address), name]) if {
	address := _config_address(c.address)
	rows := _config[address]
	count(rows) == 1
	some row in rows
	names := {regex.replace(_config_address(ref), `\.(json|minified_json)$`, "") |
		some ref in row.expressions.policy.references
		not ref in {"each.key", "count.index"} # which instance of it: all of them are judged
	}
	count(names) == 1
	some name in names
	regex.match(`^data\.aws_iam_policy_document\.[^.]+$`, name)
}

# [address of the policy, the read of its document], one per instance of the data source
_policy_document_reads contains [c.address, read] if {
	some c in _changes
	c.type in _iam_policy_types
	_attr_unknown(c, "policy")
	wanted := _policy_document_address(c)
	some read in _resource_changes
	read.type == "aws_iam_policy_document"
	_data_read(read)
	_config_address(read.address) == wanted
}

# For a person to look at; not a finding.
advisory_notes contains sprintf("%s was judged by the statements of %s. The plan does not show the expression around the document: check that the configuration uses its json unchanged, without replace() or jsondecode()", [address, document]) if {
	some [address, read] in _policy_document_reads
	not address in _unknown_policies
	document := _config_address(read.address)
}

# Its statements in the shape of a policy document, each with the marks of what is unknown in it.
_document_statements(read) := [[_as_statement(stmt), _child(object.get(_after_unknown(read), "statement", []), i)] |
	some i, stmt in _as_list(object.get(_after(read), "statement", null))
	is_object(stmt)
]

_as_statement(stmt) := {key: value |
	some key, field in {"Action": "actions", "NotAction": "not_actions", "Resource": "resources", "NotResource": "not_resources"}
	value := object.get(stmt, field, null)
	count(value) > 0
}

# What the document grants cannot be read from its statements.
_document_unreadable(read) if count(_document_statements(read)) == 0

_document_unreadable(read) if count(_as_list(_after(read).statement)) != count(_document_statements(read))

_document_unreadable(read) if object.get(_after_unknown(read), "statement", null) == true

_document_unreadable(read) if {
	some field in ["source_policy_documents", "override_policy_documents", "source_json", "override_json"]
	_stated(read, field)
}

_document_unreadable(read) if {
	some i, stmt in _as_list(_after(read).statement)
	unknown := _child(object.get(_after_unknown(read), "statement", []), i)
	not _statement_judged(stmt, unknown)
}

_stated(read, field) if not object.get(_after(read), field, null) in {null, "", []}

_stated(read, field) if _attr_unknown(read, field)

# a Deny grants nothing
_statement_judged(stmt, unknown) if {
	not _unknown_within(_child(unknown, "effect"))
	stmt.effect == "Deny"
}

# known actions that are not every action: whatever the resources are, this is not * on *
_statement_judged(stmt, unknown) if {
	_effect_allow(stmt, unknown)
	_actions_known(unknown)
	not _every_action(_as_statement(stmt))
}

# every action, on resources that are all known: AAC-TF-009 decides
_statement_judged(stmt, unknown) if {
	_effect_allow(stmt, unknown)
	_actions_known(unknown)
	not _unknown_within(_child(unknown, "resources"))
	not _unknown_within(_child(unknown, "not_resources"))
}

# every action on "*" is found whatever else is in the list
_statement_judged(stmt, unknown) if {
	_effect_allow(stmt, unknown)
	_every_action(_as_statement(stmt))
	_every_resource(_as_statement(stmt))
}

_effect_allow(stmt, unknown) if {
	not _unknown_within(_child(unknown, "effect"))
	object.get(stmt, "effect", null) in {null, "Allow"} # Allow is the default
}

_actions_known(unknown) if {
	not _unknown_within(_child(unknown, "actions"))
	not _unknown_within(_child(unknown, "not_actions"))
}

findings contains f if {
	some [address, read] in _policy_document_reads
	some i, stmt in _as_list(_after(read).statement)
	_effect_allow(stmt, _child(object.get(_after_unknown(read), "statement", []), i))
	_every_action(_as_statement(stmt))
	_every_resource(_as_statement(stmt))
	f := _finding("AAC-TF-009", "critical", address, sprintf("IAM policy %q allows Action:* on Resource:* (statement %d of %s)", [address, i, read.address]))
}

findings contains f if {
	some [address, raw] in _iam_documents
	some stmt in _as_list(_policy_doc(raw).Statement)
	stmt.Effect == "Allow"
	_every_action(stmt)
	_every_resource(stmt)
	f := _finding("AAC-TF-009", "critical", address, sprintf("IAM policy %q allows Action:* on Resource:*", [address]))
}

# A document that cannot be read was judged by nothing.
findings contains f if {
	some [address, raw] in _iam_documents
	not _policy_readable(raw)
	f := _finding("AAC-TF-009", "critical", address, sprintf("IAM policy %q: evidence invalid, the policy is not a JSON document whose Statement holds objects with Effect Allow or Deny", [address]))
}

_policy_readable(raw) if {
	statements := _as_list(_policy_doc(raw).Statement)
	count(statements) > 0
	every stmt in statements {
		is_object(stmt)
		stmt.Effect in {"Allow", "Deny"}
	}
}

_every_action(stmt) if {
	some action in _as_list(stmt.Action)
	regex.match(`^\*+(:\*+)?$`, action)
}

# NotAction with Allow grants every action but the ones it lists
_every_action(stmt) if "NotAction" in object.keys(stmt)

# "*", or an ARN that is a wildcard from the service on (arn:aws:* is completed with wildcards by IAM)
_every_resource(stmt) if {
	some resource in _as_list(stmt.Resource)
	regex.match(`^(\*+|arn(:[^:]*)?(:\*+)+)$`, resource)
}

_every_resource(stmt) if "NotResource" in object.keys(stmt)

# AAC-TF-010 — required tags present on taggable resources.
findings contains f if {
	some c in _changes
	not _type_without_tags(c)
	some t in required_tags
	not _tag_present(object.get(_after(c), "tags", {}), t)
	not _tag_present(object.get(_after(c), "tags_all", {}), t) # provider default_tags arrive here
	not t in _tag_block_keys(_after(c))
	not _tag_of_other_provider(c, t)
	f := _finding("AAC-TF-010", "low", c.address, sprintf("Resource %q (%v) is missing required tag %q", [c.address, c.type, t]))
}

_tag_of_other_provider(c, t) if {
	startswith(c.type, "google_")
	_google_label_present(_after(c), t)
}

_tag_of_other_provider(c, t) if {
	startswith(c.type, "azurerm_")
	_azure_tag_present(_after(c), t)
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

# A plan that Terraform wrote (format_version) renders every argument of a resource, an unset one as null. A resource
# with no tags, tags_all or labels in either half has no such argument (aws_iam_role_policy, aws_s3_bucket_acl).
# Terraform leaves an unknown value out of after and marks it in after_unknown, so a resource whose every argument is
# unknown has an empty after; with both halves empty, nothing is rendered and nothing is shown.
# A document without format_version proves nothing of the kind: there a missing tags map is missing tags.
_type_without_tags(c) if {
	is_string(_input.format_version)
	is_object(c.change.after)
	is_object(c.change.after_unknown)
	count(c.change.after) + count(c.change.after_unknown) > 0
	not startswith(c.type, "google_")
	count({"tags", "tags_all", "labels", "tag"} & (object.keys(c.change.after) | object.keys(c.change.after_unknown))) == 0
}

_type_without_tags(c) if {
	startswith(c.type, "google_")
	is_string(_input.format_version)
	is_object(c.change.after)
	is_object(c.change.after_unknown)
	count(c.change.after) + count(c.change.after_unknown) > 0
	count(_google_label_maps(c.change.after)) == 0
	count(_google_label_fields & object.keys(c.change.after_unknown)) == 0
}

# AAC-TF-011 — resources must stay within approved regions.
findings contains f if {
	some c in _changes
	startswith(c.type, "aws_")
	region := object.get(_after(c), "region", "")
	region != ""
	region != null
	not region in approved_regions
	f := _finding("AAC-TF-011", "medium", c.address, sprintf("Resource %q uses unapproved region %s", [c.address, _shown(c, "region")]))
}

# A value the plan flags as sensitive is in clear text in `after`: it is judged, and not repeated in a message.
_shown(c, attr) := "(sensitive value)" if {
	_unknown_within(object.get(c.change, ["after_sensitive", attr], false))
} else := json.marshal(object.get(_after(c), attr, null))

# AAC-TF-012 — an attribute a rule above judges is not known at plan time: [change, rule, attribute].
_unknown_judged contains [c.address, "AAC-TF-002", "acl"] if {
	some c in _changes
	c.type in {"aws_s3_bucket", "aws_s3_bucket_acl"}
	_attr_unknown(c, "acl")
	not _argument_unset(c, "acl")
}

# access_control_policy and acl exclude each other, so a known acl proves there is no access_control_policy block.
# grantee.display_name is always computed; only a grantee that cannot be identified is unknown.
_unknown_judged contains [c.address, "AAC-TF-002", "access_control_policy"] if {
	some c in _changes
	c.type == "aws_s3_bucket_acl"
	not is_string(object.get(_after(c), "acl", null))
	_grantee_unknown(object.get(_after_unknown(c), "access_control_policy", null))
}

_unknown_judged contains [c.address, "AAC-TF-002", "grant"] if {
	some c in _changes
	c.type == "aws_s3_bucket"
	u := object.get(_after_unknown(c), "grant", null)
	_grantee_unknown(u)
	_visible_block(c, "grant", u)
}

_grantee_unknown(u) if u == true

_grantee_unknown(u) if {
	[path, true] = walk(u)
	last := path[count(path) - 1]
	_grantee_key(last)
}

_grantee_key(key) if key in {"uri", "grant", "grantee"}

_grantee_key(key) if is_number(key)

# a block that is partly known is there; one that is wholly unknown is there when the configuration shows it
_visible_block(_, _, u) if u != true

_visible_block(c, attr, _) if _argument_set(c, attr)

_unknown_judged contains [c.address, "AAC-TF-005", "publicly_accessible"] if {
	some c in _changes
	c.type in _rds_instance_types
	_attr_unknown(c, "publicly_accessible")
	not _argument_unset(c, "publicly_accessible")
}

_unknown_judged contains [c.address, "AAC-TF-008", "associate_public_ip_address"] if {
	some c in _changes
	c.type == "aws_instance"
	_attr_unknown(c, "associate_public_ip_address")
	not _argument_unset(c, "associate_public_ip_address")
}

_unknown_policies contains c.address if {
	some c in _changes
	c.type in _iam_policy_types
	_attr_unknown(c, "policy")
	count([1 | some [address, _] in _policy_document_reads; address == c.address]) == 0
}

_unknown_policies contains address if {
	some [address, read] in _policy_document_reads
	_document_unreadable(read)
}

findings contains f if {
	some address in _unknown_policies
	f := _finding("AAC-TF-012", "high", address, sprintf("cannot evaluate AAC-TF-009 for %q: policy is not known until apply. Write it as statements of one data.aws_iam_policy_document, without source or override documents and with actions that are known (the gate reads those from the plan), or build the ARN from names that are known", [address]))
}

_unknown_judged contains [c.address, "AAC-TF-009", "inline_policy"] if {
	some c in _changes
	c.type == "aws_iam_role"
	u := object.get(_after_unknown(c), "inline_policy", null)
	_inline_policy_unknown(u)
	_visible_block(c, "inline_policy", u)
}

_inline_policy_unknown(u) if u == true

_inline_policy_unknown(u) if {
	some item in u
	_child(item, "policy") == true
}

_unknown_judged contains [c.address, "AAC-TF-011", "region"] if {
	some c in _changes
	startswith(c.type, "aws_")
	_attr_unknown(c, "region")
	not _argument_unset(c, "region")
}

_unknown_judged contains [c.address, "AAC-TF-006", "type"] if {
	some c in _changes
	c.type == "aws_security_group_rule"
	_attr_unknown(c, "type")
}

# a source CIDR that is unknown, on a rule that covers a sensitive port
_unknown_judged contains [address, "AAC-TF-006", field] if {
	some [address, _, rule, unknown] in _ingress_rules
	some field in _cidr_fields
	_unknown_within(_child(unknown, field))
	some port in sensitive_ports
	_rule_covers_port(rule, unknown, port)
}

_unknown_judged contains [c.address, "AAC-TF-006", "ingress"] if {
	some c in _changes
	c.type in _security_group_types
	_ingress_unknown(object.get(_after_unknown(c), "ingress", null))
	not _ingress_unset(c)
}

_ingress_unknown(u) if u == true

_ingress_unknown(u) if {
	some item in u
	item == true
}

# nobody wrote a rule in the group: it has none, or its rules are resources of their own, which are judged there
_ingress_unset(c) if {
	_after_unknown(c).ingress == true
	_argument_unset(c, "ingress")
}

findings contains f if {
	some [address, id, attr] in _unknown_judged
	f := _finding("AAC-TF-012", "high", address, sprintf("cannot evaluate %s for %q: %s is not known until apply; set it to a value Terraform knows at plan time", [id, address, attr]))
}

# ── evidence that cannot be read ──────────────────────────────────────────────
# What an absent argument means, by the documentation of the AWS provider (registry.terraform.io/providers/hashicorp/aws).
# A plan shows an argument nobody set as null, leaves it out, or marks it unknown when the provider computes it.
#   safe default       acl, grant (aws_s3_bucket): a new bucket is private. ingress: no inline rule.
#                      publicly_accessible: false. associate_public_ip_address: the setting of the subnet (computed, so a
#                      plan marks it unknown; the gate asks that the instance does not request an address).
#   unsafe, denied     encrypted, storage_encrypted: false. metadata_options.http_tokens: IMDSv1 may stay allowed.
#                      server_side_encryption_configuration. tags. policy of an IAM policy.
#   judged elsewhere   region: the region of the provider configuration, read from the plan's `configuration`
#   no default         type, protocol, from_port and to_port of a rule; ip_protocol of aws_vpc_security_group_ingress_rule;
#                      one of acl and access_control_policy of aws_s3_bucket_acl; one source of every ingress rule
# What has no default and is missing was lost from the document: [address, problem].

# Arguments a rule reads. One that the configuration sets to a value and the plan shows neither as a value nor as
# unknown is a contradiction, and the gate does not pick the convenient half.
_judged_arguments := {"acl", "grant", "access_control_policy", "ingress", "region", "type", "cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6", "publicly_accessible", "associate_public_ip_address", "policy"}

_unreadable contains [c.address, sprintf("%s is set in the configuration and missing from change.after", [attr])] if {
	some c in _changes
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
	some c in _changes
	[path, marks] := walk(_after_unknown(c))
	count(path) > 0
	type_name(marks) in {"array", "object"}
	value := object.get(c.change.after, path, null)
	value != null
	type_name(value) != type_name(marks)
}

_unreadable contains [c.address, sprintf("change.after_unknown marks %d entries at %v where change.after has %d", [count(marks), concat(".", [sprintf("%v", [step]) | some step in path]), count(value)])] if {
	some c in _changes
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
	some c in _changes
	not _config[_config_address(c.address)]
}

# Terraform leaves out the expressions of a resource whose author set nothing.
_unreadable contains [c.address, "has expressions in the configuration that are not an object"] if {
	some c in _changes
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
	some c in _changes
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
	some c in _changes
	c.type == "aws_s3_bucket_acl"
	every attr in ["acl", "access_control_policy"] {
		object.get(c.change.after, attr, null) in {null, "", []}
		not _unknown_within(object.get(_after_unknown(c), attr, null))
	}
}

# A grant that does not say who gets it: an empty block, or a group without its uri.
_unreadable contains [c.address, sprintf("has a %s that does not say whom it admits", [attr])] if {
	some c in _changes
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
	some other in _changes
	"region" in object.keys(other.change.after)
}

_provider_regions contains [c.address, region] if {
	some c in _changes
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

findings contains f if {
	some [address, problem] in _unreadable
	f := _finding("AAC-TF-000", "high", address, sprintf("evidence invalid: %q %s", [address, problem]))
}

findings contains f if {
	some [address, region] in _provider_regions
	not region in approved_regions
	f := _finding("AAC-TF-011", "medium", address, sprintf("Resource %q uses the region of its provider configuration, unapproved region %q", [address, region]))
}

# AAC-TF-000 — a plan with no recognisable content is not allowed.
# `terraform show -json` omits resource_changes when nothing changes; the rest of the document says whether it is
# such a plan. An empty gate input must not be a pass.
findings contains f if {
	not _plan_recognised
	f := _finding("AAC-TF-000", "high", "plan", "evidence missing: input has no resource_changes and is not a Terraform plan without changes (format_version, terraform_version and planned_values without resources)")
}

_plan_recognised if is_array(object.get(_input, "resource_changes", null))

# What `terraform show -json` writes when nothing changes: both versions and planned_values, which then shows no
# resource. planned_values is made from the same changes, so a resource there means that the list was lost.
_plan_recognised if {
	not "resource_changes" in object.keys(_input)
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

findings contains f if {
	_resource_changes == []
	_planned_resources
	f := _finding("AAC-TF-000", "high", "plan", "evidence incomplete: planned_values shows resources and resource_changes lists none")
}

# AAC-TF-000 — a plan that cannot be read is not allowed either: resource_changes that is present and is not an
# array (null included; a string iterates as nothing), or an entry the rules above cannot examine.
findings contains f if {
	"resource_changes" in object.keys(_input)
	rc := _input.resource_changes
	not is_array(rc)
	f := _finding("AAC-TF-000", "high", "plan", sprintf("evidence invalid: resource_changes is not an array (got %s), no resource was evaluated", [type_name(rc)]))
}

# The plan's configuration, when it is there, has the shape Terraform writes (internals/json-format, "Configuration
# Representation"): an object holding a root_module object; in every module, resources is a list of resources with an
# address and module_calls maps each name to a call whose module is an object. A plan without configuration has unknown
# values denied; one of another shape read as a configuration that sets nothing, and was never denied.
findings contains f if {
	some problem in _configuration_problems
	f := _finding("AAC-TF-000", "high", "plan", sprintf("evidence invalid: %s", [problem]))
}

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

# A plan that failed lists only the changes found before the error.
findings contains f if {
	errored := object.get(_input, "errored", null)
	errored != null
	errored != false
	f := _finding("AAC-TF-000", "high", "plan", "evidence incomplete: the plan is marked errored, so it does not list every change")
}

findings contains f if {
	some [i, problem] in _change_problems
	f := _finding("AAC-TF-000", "high", sprintf("resource_changes[%d]", [i]), sprintf("evidence invalid: resource_changes[%d] %s, the resource was not evaluated", [i, problem]))
}

# server_side_encryption_configuration holds a block with at least one rule
_inline_encryption(v) if {
	_configured(v)
	every block in v {
		_configured(block.rule)
	}
}

# a block is declared when the plan shows a non-empty list of objects (an undeclared one is null or [])
_configured(v) if {
	is_array(v)
	count(v) > 0
	every block in v {
		is_object(block)
	}
}

# The CIDRs a rule admits, over every argument that can hold one (a single CIDR may be written as a string).
_cidr_fields := ["cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"]

_cidrs(rule) := {cidr |
	some field in _cidr_fields
	some cidr in _as_list(object.get(rule, field, null))
	is_string(cidr)
}

# A prefix length of 0 is every address, however the address part is spelled. In halves or quarters it still is, so /1
# and /2 count, for IPv6 also 2000::/3 (all of the public space) and ::ffff:0:0/96 (all of IPv4).
_whole_internet(cidr) if regex.match(`/0*[0-2]$`, trim_space(cidr))

_whole_internet(cidr) if regex.match(`:.*/0*3$`, trim_space(cidr))

_whole_internet(cidr) if regex.match(`(?i)^(?:::|(?:0{1,4}:){5})ffff:(?:0{1,4}:0{1,4}|0\.0\.0\.0|:)/0*9[0-8]$`, trim_space(cidr))

# a required tag is present when the tags are a map and the tag holds a string (tags: null, the plan's rendering
# of an untagged resource, has none)
_tag_present(tags, t) if {
	is_object(tags)
	is_string(tags[t])
}

# the tag { key, value } blocks of an Auto Scaling group
_tag_block_keys(after) := {item.key |
	some item in _as_list(object.get(after, "tag", null))
	is_string(item.value)
}

# protocol "-1" is all traffic and ignores from/to (which are 0); tcp and udp cover a port when it lies inside
# [from_port, to_port]. Other protocols (icmp, "50" for ESP, "47" for GRE) have no ports. A rule without a protocol is
# judged by its range. aws_vpc_security_group_ingress_rule calls it ip_protocol.
_protocol(rule) := lower(sprintf("%v", [p])) if {
	p := rule.protocol
	p != null
} else := lower(sprintf("%v", [p])) if {
	p := rule.ip_protocol
	p != null
} else := ""

_port_protocols := {"", "tcp", "6", "udp", "17"}

_rule_covers_port(rule, _, _) if _protocol(rule) in {"-1", "all"}

# a protocol that is unknown may be all traffic
_rule_covers_port(_, unknown, _) if {
	some field in ["protocol", "ip_protocol"]
	_child(unknown, field) == true
}

# Only icmp, icmpv6 and the protocols written as another number have no ports. Any other text is read as every port.
_rule_covers_port(rule, _, _) if {
	not _protocol(rule) in _port_protocols
	not regex.match(`^(icmp|icmpv6|0|[1-9][0-9]*)$`, _protocol(rule))
}

_rule_covers_port(rule, _, port) if {
	_protocol(rule) in _port_protocols
	is_number(rule.from_port)
	is_number(rule.to_port)
	rule.from_port <= port
	rule.to_port >= port
}

# A range that is missing or not numeric cannot be bounded: the rule is read as covering the port
# (`rule.from_port <= port` is undefined on a missing field and used to drop the rule from AAC-TF-006).
_rule_covers_port(rule, _, _) if {
	_protocol(rule) in _port_protocols
	some field in ["from_port", "to_port"]
	not is_number(object.get(rule, field, null))
}

# ── helper rules ──────────────────────────────────────────────────────────────
_finding(id, sev, addr, msg) := {
	"control_id": id,
	"severity": sev,
	"resource": addr,
	"description": sprintf("%s: %s", [id, msg]),
}

_imdsv2_required(opts) if {
	some o in opts
	object.get(o, "http_tokens", "") == "required"
}

# IAM policy documents arrive either as a JSON string or already decoded.
_policy_doc(raw) := doc if {
	is_string(raw)
	json.is_valid(raw)
	doc := json.unmarshal(raw)
	is_object(doc)
}

_policy_doc(raw) := raw if is_object(raw)

# ── report + gate ─────────────────────────────────────────────────────────────
violation contains msg if {
	some f in findings
	msg := f.description
}

default compliant := false

compliant if count(violation) == 0

default allow := false

allow if count(findings) == 0

compliance_report := {
	"policy": "Terraform Plan Enforcement",
	"section": "enforcement.terraform.plan",
	"controls_evaluated": 12,
	"allow": allow,
	"compliant": compliant,
	"violation_count": count(violation),
	"violations": [v | some v in violation],
	"findings": [f | some f in findings],
	"advisory_notes": sort([note | some note in advisory_notes]),
}
