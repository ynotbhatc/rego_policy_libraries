# Provider change gate — the OPA decision behind the aac.tfprovider `resource` module.
#
# Input: one planned-diff document (aac-tfprovider docs/CONTRACTS.md §4): one planned change
# to one resource, as the Terraform provider planned it. The module has already replaced every
# value at `sensitive_paths` with "__SENSITIVE__"; this policy never compares such a value
# with an expectation and never echoes it in a reason.
#
#   {
#     "kind": "provider_change", "version": 1,
#     "environment": "lab", "address": "aws_s3_bucket.evidence", "resource_type": "aws_s3_bucket",
#     "provider": {"source": "registry.terraform.io/hashicorp/aws", "version": "6.70.0", "protocol": 6},
#     "action": "create" | "update" | "replace" | "delete" | "no-op",
#     "requires_replace": [...], "prior_state": {...} | null, "planned_state": {...} | null,
#     "config": {...}, "changes": [{"path", "before", "after", "unknown"}],
#     "unknown_paths": [...], "sensitive_paths": [...], "tainted": false,
#     "options": {...}, "context": {...}
#   }
#
# Query: POST /v1/data/provider_change/main  ->  result.decision
#   {"allow": bool, "reasons": [string], "policy_version": "1.3.0", "evaluated_rules": int}
#
# Fail closed: `allow` defaults to false and is true only when `deny` is empty; a document
# without kind, version, action or resource_type is denied with a PC-000 reason; a rule whose
# governing attribute the author set and that is listed in `unknown_paths` denies ("cannot evaluate: <attribute> unknown
# at plan time") instead of passing, while a null or absent attribute is the provider default
# and is judged as such. The same holds for a governing attribute that is masked or of a type the
# rule cannot read. Required beside kind, version, action and resource_type:
#   planned_state    a non-empty object for create, update and replace
#   prior_state      a non-empty object for delete and replace (since 1.1.0): PC-004 reads the
#                    `protected` tag of the resource as it exists, and a taggable type must show its
#                    tags, tags_all or labels there (null when it has none)
#   unknown_paths    a list of strings for create, update and replace (since 1.2.0), [] when everything is known.
#                    Without it a value that the provider does not know yet looks like one that nobody set.
#                    A path may be written ingress.0.cidr_blocks or ingress[0].cidr_blocks.
#   config           the arguments the author set, every one of them. An attribute in unknown_paths that `config`
#                    (a non-empty object) does not hold, or holds as null, and of which the planned state shows nothing
#                    either, was set by nobody: the provider computes it, and it is judged as the provider default.
#                    Without `config` nobody can tell, and it is denied; so is a rule with no source at all in it.
#                    Optional, and an object when present. It stands in for a planned value only when unknown_paths
#                    lists that value. An attribute it sets that planned_state lost is denied, and where the two state
#                    different values the open one is judged. Text that Ansible would convert to the planned value
#                    ("yes" for true) is read as that value.
#   options          ignore_changes: an attribute named there that the plan leaves as it is in prior_state is not
#                    compared with config
#
# What a null or absent argument means (documentation of the providers, registry.terraform.io):
#   allowed   acl, grant of aws_s3_bucket: private. ingress, security_rule: no inline rule. disabled: false, and
#             direction: INGRESS, so the firewall is judged. access_control_policy.grant: nobody but the owner.
#             protected tag: the resource is not protected. Port and protocol: PC-003 does not read them, an
#             ingress from the whole internet is denied on every port.
#   denied    the four public access block flags (default false). owner and environment tags. GCP sources (0.0.0.0/0).
#             No default exists for: type, direction (Azure), access; a source of every ingress rule (self: false,
#             an empty list and "" are none); one of acl and access_control_policy; one of allow and deny.
# Every deny rule contributes a human-readable reason that names the
# rule, the resource and the finding.

# METADATA
# title: "Provider change gate — allow or deny one planned Terraform-provider resource change"
# custom:
#   class: enforcement
#   framework: enforcement_provider
#   source: aac
#   domains: [iac, terraform, cloud, aws, azure, gcp]
#   coverage:
#     checks: 52
#     cited: 18
#     density: gate
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: n/a
#     as_of: v2.8.0
package provider_change.main

import rego.v1

policy_version := "1.3.0"

supported_versions := {1}

valid_actions := {"create", "update", "replace", "delete", "no-op"}

# The marker the resource module writes in place of a sensitive value (§4).
sensitive_marker := "__SENSITIVE__"

# Actions that write a configuration the provider will apply.
write_actions := {"create", "update", "replace"}

# ---------------------------------------------------------------------------
# Decision
# ---------------------------------------------------------------------------

default allow := false

allow if count(deny) == 0

reasons := sort([r | some r in deny])

decision := {
	"allow": allow,
	"reasons": reasons,
	"policy_version": policy_version,
	"evaluated_rules": evaluated_rules,
}

# The library-wide report shape, so the compliance repository's framework-map validator and
# the generic assessment can read this package like any other. `decision` is the contract.
# Control counts of the report contract (docs: README, One report shape). A row is open when it is not met; a report
# that is not compliant has at least one failed control, also when only an input-contract finding is open.
_rows := evaluated_rules

_open := count({id | some r in deny; id := split(r, ":")[0]})

_at_least := 0 if {
	allow
} else := 1

total_controls := _rows

failed_controls := min([_rows, max([_open, _at_least])])

passed_controls := total_controls - failed_controls

compliance_report := {
	"framework": "provider_change",
	"policy_version": policy_version,
	"compliant": allow,
	"total_controls": total_controls,
	"failed_controls": failed_controls,
	"passed_controls": passed_controls,
	"violations": reasons,
	"violation_count": count(deny),
	"evaluated_rules": evaluated_rules,
	"decision": decision,
}

# ---------------------------------------------------------------------------
# Rule catalog — one row per rule. `resource_types` and `actions` are sets, or "*" for any.
# evaluated_rules is the number of rows whose scope matches the document; PC-000 always counts.
# ---------------------------------------------------------------------------

rule_catalog := {
	"PC-000": {"title": "Document is a well-formed provider_change v1", "resource_types": "*", "actions": "*"},
	"PC-001": {"title": "No public S3 bucket ACL", "resource_types": {"aws_s3_bucket", "aws_s3_bucket_acl"}, "actions": write_actions},
	"PC-002": {"title": "S3 public access block keeps all four protections on", "resource_types": {"aws_s3_bucket_public_access_block"}, "actions": write_actions},
	"PC-003": {"title": "No ingress from the whole internet", "resource_types": ingress_resource_types, "actions": write_actions},
	"PC-004": {"title": "A protected resource is not replaced or deleted", "resource_types": "*", "actions": {"replace", "delete"}},
	"PC-005": {"title": "Taggable resources carry owner and environment", "resource_types": taggable_resource_types, "actions": write_actions},
	"PC-006": {"title": "No IAM user console access", "resource_types": {"aws_iam_user_login_profile", "aws_iam_user"}, "actions": {"create"}},
}

applicable_rules contains "PC-000"

applicable_rules contains id if {
	some id in object.keys(rule_catalog)
	id != "PC-000"
	rule := rule_catalog[id]
	_in_scope(rule.resource_types, object.get(input, "resource_type", null))
	_in_scope(rule.actions, object.get(input, "action", null))
}

evaluated_rules := count(applicable_rules)

_in_scope(scope, _) if scope == "*"

# A scope is a set in the package, but a site override (`with data...taggable_resource_types as`)
# may arrive as a JSON/YAML array; both are normalised to a set.
_in_scope(scope, value) if {
	scope != "*"
	value in {x | some x in scope}
}

# ---------------------------------------------------------------------------
# PC-000 — well-formed input. Missing or wrong kind, version, action or resource_type is a deny.
# ---------------------------------------------------------------------------

_kind_ok if input.kind == "provider_change"

_version_ok if input.version in supported_versions

_action_ok if input.action in valid_actions

_resource_type_ok if {
	is_string(input.resource_type)
	input.resource_type != ""
}

# METADATA
# scope: rule
# title: "PC-000: kind must be provider_change"
# custom:
#   resource_types: ["*"]
deny contains reason if {
	not _kind_ok
	reason := "PC-000: malformed input — kind must be \"provider_change\""
}

# METADATA
# scope: rule
# title: "PC-000: version must be a supported document version"
# custom:
#   resource_types: ["*"]
deny contains reason if {
	not _version_ok
	reason := sprintf("PC-000: malformed input — version must be one of %v", [[v | some v in supported_versions]])
}

# METADATA
# scope: rule
# title: "PC-000: action must be one of the five planned actions"
# custom:
#   resource_types: ["*"]
deny contains reason if {
	not _action_ok
	reason := "PC-000: malformed input — action must be one of create, update, replace, delete, no-op"
}

# METADATA
# scope: rule
# title: "PC-000: resource_type must be a non-empty string"
# custom:
#   resource_types: ["*"]
deny contains reason if {
	not _resource_type_ok
	reason := "PC-000: malformed input — resource_type must be a non-empty string"
}

# A write without its planned state has no attribute the rules could judge: every one of them would read the provider
# default, and an open ingress rule or a public bucket would pass because the document left it out.
_is_write if input.action in write_actions

_planned_state_ok if not _is_write

_planned_state_ok if {
	is_object(input.planned_state)
	count(input.planned_state) > 0
}

# METADATA
# scope: rule
# title: "PC-000: a create, update or replace must carry planned_state"
# custom:
#   resource_types: ["*"]
deny contains reason if {
	not _planned_state_ok
	reason := "PC-000: malformed input — planned_state must be a non-empty object for a create, update or replace; without it no attribute can be judged"
}

_removes if input.action in {"delete", "replace"}

_prior_state_ok if not _removes

_prior_state_ok if {
	is_object(input.prior_state)
	count(input.prior_state) > 0
}

# METADATA
# scope: rule
# title: "PC-000: a delete or replace must carry prior_state"
# custom:
#   resource_types: ["*"]
deny contains reason if {
	not _prior_state_ok
	reason := "PC-000: malformed input — prior_state must be a non-empty object for a delete or replace; without it a protected resource cannot be recognised"
}

_unknown_paths_ok if {
	is_array(input.unknown_paths)
	every p in input.unknown_paths {
		_nonblank(p)
	}
}

# nothing is planned for a delete or no-op, so nothing can be unknown
_unknown_paths_ok if {
	not _is_write
	object.get(input, "unknown_paths", null) == null
}

_nonblank(v) if {
	is_string(v)
	trim_space(v) != ""
}

# METADATA
# scope: rule
# title: "PC-000: unknown_paths is a list of strings"
# custom:
#   resource_types: ["*"]
deny contains reason if {
	is_object(input)
	not _unknown_paths_ok
	reason := "PC-000: malformed input — unknown_paths must be a list of strings (an empty one when everything is known); without it unknown attributes cannot be recognised"
}

# METADATA
# scope: rule
# title: "PC-000: config is an object"
# custom:
#   resource_types: ["*"]
deny contains reason if {
	config := input.config
	config != null
	not is_object(config)
	reason := sprintf("PC-000: malformed input — config must be an object, got %s", [type_name(config)])
}

# ---------------------------------------------------------------------------
# Views of the document
# ---------------------------------------------------------------------------

_address := a if {
	a := input.address
	is_string(a)
} else := "<no address>"

_type := t if {
	t := input.resource_type
	is_string(t)
} else := "<no resource_type>"

_prior := s if {
	s := input.prior_state
	is_object(s)
} else := {}

_planned := s if {
	s := input.planned_state
	is_object(s)
} else := {}

_config := s if {
	s := input.config
	is_object(s)
} else := {}

# What the provider will apply: the planned state. A value the provider does not know yet is null there and listed in
# unknown_paths (§4); only for such a value does the config stand in. A value that is null and not listed is null.
_effective := object.union(
	{k: v | some k, v in _planned; v != null},
	{k: v |
		some k, v in _config
		v != null
		object.get(_planned, k, null) == null
		_listed_unknown(k)
	},
)

_listed_unknown(attr) if attr in _unknown_paths

_listed_unknown(attr) if {
	some p in _unknown_paths
	startswith(p, concat("", [attr, "."]))
}

# The same resource as the author wrote it. Where the two halves of the document contradict each other, the rules judge
# both: either half is enough to deny.
_written := object.union(
	{k: _converted(k, v) | some k, v in _config; v != null; not _ignored(k)},
	{k: v | some k, v in _effective; _not_written(k)},
)

_not_written(attr) if object.get(_config, attr, null) == null

_not_written(attr) if _ignored(attr)

# options.ignore_changes: paths (or "all") that the module copies from the prior state before it plans (§3.1). The value
# stays what it is, so config says nothing about it; the one that stays is judged from planned_state.
_ignored(attr) if {
	input.action in {"update", "replace"}
	some path in input.options.ignore_changes
	is_string(path)
	_covers(_dotted(path), attr)
	object.get(_planned, attr, null) == object.get(_prior, attr, null)
}

_covers("all", _)

_covers(path, attr) if split(path, ".")[0] == attr

# A playbook writes "yes" for true and "10.0.0.0/8" for a list of one. The module sends config after the conversion to
# the provider's types; text that Ansible would convert to the very value planned_state shows is read as that value, and
# any other text stays a value the rule cannot read.
_converted(attr, v) := w if {
	w := _ansible_value(v, _argument_kind(attr))
	_same(w, object.get(_planned, attr, null))
} else := [_converted_block(attr, block) | some block in _blocks(v)] if {
	attr in object.keys(_judged_parts)
	_is_kind(v, "blocks")
} else := v

_converted_block(attr, block) := object.union(block, {part: w |
	some part, kind in _judged_parts[attr]
	w := _ansible_value(block[part], kind)
	some planned in _blocks(object.get(_planned, attr, null))
	_same(w, planned[part])
})

_argument_kind(attr) := "boolean" if {
	attr in public_access_block_flags
} else := kind if {
	some by_type in governing_attributes
	kind := by_type[_type][attr]
}

# the spellings of ansible.module_utils.parsing.convert_bool, and of a list written as text
_ansible_value(v, "boolean") if lower(sprintf("%v", [v])) in {"y", "yes", "on", "1", "true", "t", "1.0"}

_ansible_value(v, "boolean") := false if lower(sprintf("%v", [v])) in {"n", "no", "off", "0", "false", "f", "0.0"}

_ansible_value(v, "strings") := [trim_space(x) | some x in split(v, ",")] if is_string(v)

_same(a, b) if a == b

_same(a, b) if {
	is_array(a)
	is_array(b)
	{x | some x in a} == {x | some x in b}
}

_views := {_effective, _written}

# A known, non-null effective attribute. Undefined when absent or unknown.
_attr(name) := v if {
	v := _effective[name]
	v != null
}

# Its value in either half
_stated(name) := {v | some view in _views; v := view[name]; v != null}

# Nested blocks arrive as arrays of objects; a single block may arrive as one object.
_blocks(v) := v if {
	is_array(v)
} else := [v] if {
	is_object(v)
} else := []

# A string-or-list attribute as a list of strings.
_strings(v) := [v] if {
	is_string(v)
} else := [s | some s in v; is_string(s)] if {
	is_array(v)
} else := []

_obj(v) := v if {
	is_object(v)
} else := {}

# Where a resource type carries its tags, as {argument name: value}: tags (AWS, Azure), tags_all (AWS, with the
# provider's default_tags), labels, effective_labels and terraform_labels (Google; the last two include the provider's
# default_labels), resource_labels (GKE cluster), settings.user_labels (Cloud SQL), node_config.resource_labels (GKE
# node pool) and the tag blocks of an Auto Scaling group. The `tags` of a Google resource are network tags.
_tag_values(state) := object.union(
	{field: value |
		some field in ["tags", "tags_all", "labels", "effective_labels", "terraform_labels", "resource_labels"]
		not _network_tags(field)
		value := state[field]
	},
	object.union(
		{sprintf("%s.%d.%s", [block, i, field]): value |
			some block, field in {"settings": "user_labels", "node_config": "resource_labels"}
			some i, item in _blocks(object.get(state, block, []))
			value := item[field]
		},
		{field: value |
			some field in ["tag"]
			value := _tag_blocks(state[field])
		},
	),
)

_network_tags("tags") if startswith(_type, "google_")

# one block may arrive as an object instead of a list of one
_tag_blocks(value) := [value] if {
	is_object(value)
} else := value

# A map of tags, or for an Auto Scaling group the tag { key, value } blocks, where a key may come twice.
_tags_readable(_, tags) if is_object(tags)

_tags_readable("tag", tags) if {
	is_array(tags)
	every item in tags {
		is_string(item.key)
		item.key != sensitive_marker
	}
}

# [key, value] of every tag, wherever it is written
_tags_of(state) := {[key, value] |
	some tags in _tag_values(state)
	is_object(tags)
	some key, value in tags
} | {[item.key, object.get(item, "value", null)] |
	some item in _tag_blocks(object.get(state, "tag", null))
	is_string(item.key)
}

_visible(v) if v != sensitive_marker

# ---------------------------------------------------------------------------
# Governing attributes: what each rule's decision rests on. One that the rule cannot read is a deny:
#   unknown   its path is in `unknown_paths` ("acl", "ingress.0.cidr_blocks", "ingress[0].cidr_blocks") and the author
#             set it: the value cannot be known before apply
#   masked    the module replaced the value with the sensitive marker
#   mistyped  a value of a type the rule does not read (an acl that is a list)
#   missing   an argument the provider requires is absent from the document
# A null or absent attribute that is none of these is the provider default and is judged by the rule.
# ---------------------------------------------------------------------------

_dotted(path) := regex.replace(path, `\[["']?([^\]"']*)["']?\]`, ".$1")

_unknown_paths := {_dotted(p) |
	some p in object.get(input, "unknown_paths", [])
	is_string(p)
}

# The author did not set the attribute: the provider lists an argument it computes as unknown (acl of a new bucket,
# ingress of a new security group). `config` says so only when it holds something, and not against the planned state: a
# plan that shows ingress with an unknown CIDR shows that somebody wrote it.
_not_set(attr) if {
	is_object(input.config)
	count(input.config) > 0
	object.get(input.config, attr, null) == null
	object.get(_planned, attr, null) == null
	not _source_missing(attr)
}

# A rule says where traffic comes from in one of these. When the config holds none of them, the unknown one is what the
# author wrote, and the document lost it.
_source_arguments := {
	"aws_security_group_rule": {"cidr_blocks", "ipv6_cidr_blocks", "prefix_list_ids", "source_security_group_id", "self"},
	"aws_vpc_security_group_ingress_rule": {"cidr_ipv4", "cidr_ipv6", "prefix_list_id", "referenced_security_group_id"},
	"azurerm_network_security_rule": {"source_address_prefix", "source_address_prefixes", "source_application_security_group_ids"},
}

# the same for the rules written inside a group
_block_source_arguments := {
	"ingress": {"cidr_blocks", "ipv6_cidr_blocks", "prefix_list_ids", "security_groups", "self"},
	"security_rule": {"source_address_prefix", "source_address_prefixes", "source_application_security_group_ids"},
}

# self: false, an empty list and blank text name nobody
_names_a_source("self", value) if _ansible_value(value, "boolean") == true

_names_a_source(argument, value) if {
	argument != "self"
	_nonblank(value)
}

_names_a_source(argument, value) if {
	argument != "self"
	is_array(value)
	some x in value
	_nonblank(x)
}

_source_missing(attr) if {
	arguments := _source_arguments[_type]
	attr in arguments
	count({a | some a in arguments; _names_a_source(a, object.get(input.config, a, null))}) == 0
}

_unknown(attr) if {
	not _not_set(attr)
	some p in _unknown_paths
	p == attr
}

_unknown(attr) if {
	not _not_set(attr)
	some p in _unknown_paths
	startswith(p, concat("", [attr, "."]))
	not _not_judged(attr, split(trim_prefix(p, concat("", [attr, "."])), "."))
}

# Parts of a block that no rule reads. Often unknown in an ordinary change: the id of a security group
# created in the same run (ingress.0.security_groups), the computed grantee.0.display_name.
_unjudged_parts := {
	"ingress": {"description", "from_port", "to_port", "protocol", "prefix_list_ids", "security_groups", "self"},
	"security_rule": {"name", "description", "priority", "protocol", "source_port_range", "source_port_ranges", "destination_port_range", "destination_port_ranges", "destination_address_prefix", "destination_address_prefixes", "source_application_security_group_ids", "destination_application_security_group_ids"},
	"access_control_policy": {"owner", "display_name", "email_address", "id", "permission"},
	"grant": {"id", "permissions"},
	"allow": {"ports", "protocol"},
}

_not_judged(attr, steps) if {
	some step in steps
	step in _unjudged_parts[attr]
}

# Per rule and resource type: the attributes and the type each is read as.
governing_attributes := {
	"PC-001": {
		"aws_s3_bucket": {"acl": "string", "grant": "blocks"},
		"aws_s3_bucket_acl": {"acl": "string", "access_control_policy": "blocks"},
	},
	"PC-003": {
		"aws_security_group": {"ingress": "blocks"},
		"aws_default_security_group": {"ingress": "blocks"},
		"aws_security_group_rule": {"type": "string", "cidr_blocks": "strings", "ipv6_cidr_blocks": "strings"},
		"aws_vpc_security_group_ingress_rule": {"cidr_ipv4": "string", "cidr_ipv6": "string"},
		"azurerm_network_security_group": {"security_rule": "blocks"},
		"azurerm_network_security_rule": {"direction": "string", "access": "string", "source_address_prefix": "string", "source_address_prefixes": "strings"},
		"google_compute_firewall": {"direction": "string", "disabled": "boolean", "allow": "blocks", "source_ranges": "strings", "source_tags": "strings", "source_service_accounts": "strings"},
	},
}

# The parts of a block a rule reads, and their types.
_judged_parts := {
	"ingress": {"cidr_blocks": "strings", "ipv6_cidr_blocks": "strings", "self": "boolean"},
	"security_rule": {"direction": "string", "access": "string", "source_address_prefix": "string", "source_address_prefixes": "strings"},
}

# Arguments the provider requires: an absent one means the document is incomplete, not that a default applies.
_required_attributes := {
	"aws_security_group_rule": {"type"},
	"azurerm_network_security_rule": {"direction", "access"},
}

_is_kind(v, "string") if is_string(v)

_is_kind(v, "boolean") if is_boolean(v)

# text where a list belongs, and blank text in the list, are not read as a source that is not open
_is_kind(v, "strings") if {
	is_array(v)
	every x in v {
		_nonblank(x)
	}
}

_is_kind(v, "blocks") if is_object(v)

_is_kind(v, "blocks") if {
	is_array(v)
	every x in v {
		is_object(x)
	}
}

_masked(v) if v == sensitive_marker

_masked(v) if {
	is_array(v)
	sensitive_marker in v
}

# The readable rule never admits from the internet whatever its source is: an egress or a deny rule.
_not_an_ingress if {
	_type == "aws_security_group_rule"
	_attr("type") == "egress"
	_stated("type") == {"egress"}
}

_not_an_ingress if {
	_type == "azurerm_network_security_rule"
	every view in _views {
		_azure_no_exposure(view)
	}
}

_not_an_ingress if {
	_type == "google_compute_firewall"
	_gcp_egress
}

_not_an_ingress if {
	_type == "google_compute_firewall"
	_gcp_disabled
}

# Every value the rules in scope read, as [rule, name for the message, value, type], in either half of the document.
_governed contains [id, attr, value, kind] if {
	some id, by_type in governing_attributes
	id in applicable_rules
	some attr, kind in by_type[_type]
	some value in _stated(attr)
}

_governed contains [id, sprintf("%s.%d.%s", [attr, i, part]), value, kind] if {
	some id, by_type in governing_attributes
	id in applicable_rules
	some attr, _ in by_type[_type]
	some blocks in _stated(attr)
	some i, block in _blocks(blocks)
	some part, kind in _judged_parts[attr]
	value := block[part]
	value != null
}

# where the two ways to write an ACL grant are: blocks of aws_s3_bucket_acl, and of the bucket itself
_grant_attributes := {"access_control_policy", "grant"}

_governed contains [id, sprintf("%s grantee uri", [attr]), uri, "string"] if {
	some id, by_type in governing_attributes
	id in applicable_rules
	some attr, _ in by_type[_type]
	attr in _grant_attributes
	some blocks in _stated(attr)
	walk(blocks, [path, uri])
	path[count(path) - 1] == "uri"
	uri != null
}

# a grant or grantee that is masked or is not a block hides its uri
_governed contains [id, sprintf("%s %s", [attr, part]), value, "blocks"] if {
	some id, by_type in governing_attributes
	id in applicable_rules
	some attr, _ in by_type[_type]
	attr in _grant_attributes
	some blocks in _stated(attr)
	walk(blocks, [path, value])
	part := path[count(path) - 1]
	part in {"grant", "grantee"}
	value != null
}

# METADATA
# scope: rule
# title: "PC-001/PC-003: a governing attribute unknown at plan time cannot be evaluated"
# custom:
#   resource_types: [see governing_attributes]
deny contains reason if {
	some id, by_type in governing_attributes
	id in applicable_rules
	not _not_an_ingress
	some attr, _ in by_type[_type]
	_unknown(attr)
	reason := sprintf("%s: %s %s cannot evaluate: %s unknown at plan time", [id, _type, _address, attr])
}

# METADATA
# scope: rule
# title: "PC-001/PC-003: a governing attribute that is masked cannot be evaluated"
# custom:
#   resource_types: [see governing_attributes]
deny contains reason if {
	not _not_an_ingress
	some [id, name, value, _] in _governed
	_masked(value)
	reason := sprintf("%s: %s %s cannot evaluate: %s is masked as sensitive", [id, _type, _address, name])
}

# METADATA
# scope: rule
# title: "PC-001/PC-003: a governing attribute of the wrong type cannot be evaluated"
# custom:
#   resource_types: [see governing_attributes]
deny contains reason if {
	not _not_an_ingress
	some [id, name, value, kind] in _governed
	not _masked(value)
	not _is_kind(value, kind)
	reason := sprintf("%s: %s %s cannot evaluate: %s has a type the rule cannot read (got %s)", [id, _type, _address, name, type_name(value)])
}

# The values the provider accepts for an attribute that says whether a rule admits traffic, compared without regard
# to case (lower case here). Any other text is a document the rule cannot read: a direction or access it does not know
# says nothing about whether the rule is open, whatever its source is.
_enumerations := {
	"aws_security_group_rule": {"type": {"ingress", "egress"}},
	"azurerm_network_security_rule": {"direction": {"inbound", "outbound"}, "access": {"allow", "deny"}},
	"google_compute_firewall": {"direction": {"ingress", "egress"}},
	"security_rule": {"direction": {"inbound", "outbound"}, "access": {"allow", "deny"}},
}

# an attribute of the resource, or a part of one of its blocks (`security_rule.0.access`)
_enumeration(name) := values if {
	not contains(name, ".")
	values := _enumerations[_type][name]
}

_enumeration(name) := values if {
	parts := split(name, ".")
	count(parts) == 3
	values := _enumerations[parts[0]][parts[2]]
}

# METADATA
# scope: rule
# title: "PC-003: a direction, access or rule type the provider does not accept cannot be evaluated"
# custom:
#   resource_types: [aws_security_group_rule, azurerm_network_security_rule, azurerm_network_security_group, google_compute_firewall]
deny contains reason if {
	some [id, name, value, _] in _governed
	values := _enumeration(name)
	is_string(value)
	not _masked(value)
	not lower(value) in values
	reason := sprintf("%s: %s %s cannot evaluate: %s is not one of %s", [id, _type, _address, name, concat(", ", sort(values))])
}

# METADATA
# scope: rule
# title: "PC-003: an argument the provider requires is missing"
# custom:
#   resource_types: [aws_security_group_rule, azurerm_network_security_rule]
deny contains reason if {
	"PC-003" in applicable_rules
	not _not_an_ingress
	some attr in _required_attributes[_type]
	not _attr(attr)
	not _unknown(attr)
	reason := sprintf("PC-003: %s %s cannot evaluate: %s is missing", [_type, _address, attr])
}

# METADATA
# scope: rule
# title: "PC-001/PC-003: config sets a governing attribute that planned_state does not show"
# custom:
#   resource_types: [see governing_attributes]
deny contains reason if {
	some id, by_type in governing_attributes
	id in applicable_rules
	not _not_an_ingress
	some attr, _ in by_type[_type]
	not _empty(object.get(_config, attr, null))
	object.get(_planned, attr, null) in {null, "", [], {}}
	not _listed_unknown(attr)
	not _ignored(attr)
	reason := sprintf("%s: %s %s cannot evaluate: %s is set in config and missing from planned_state", [id, _type, _address, attr])
}

# METADATA
# scope: rule
# title: "PC-003: an ingress rule names its source"
# custom:
#   resource_types: [aws_security_group_rule, aws_vpc_security_group_ingress_rule, azurerm_network_security_rule]
deny contains reason if {
	"PC-003" in applicable_rules
	not _not_an_ingress
	arguments := _source_arguments[_type]
	count({a | some a in arguments; some view in _views; _names_a_source(a, view[a])}) == 0
	count({a | some a in arguments; _source_unknown(a)}) == 0
	reason := sprintf("PC-003: %s %s cannot evaluate: the rule names no source (one of %s)", [_type, _address, concat(", ", sort([a | some a in arguments]))])
}

# METADATA
# scope: rule
# title: "PC-003: an ingress rule written inside a group names its source"
# custom:
#   resource_types: [aws_security_group, aws_default_security_group, azurerm_network_security_group]
deny contains reason if {
	"PC-003" in applicable_rules
	some attr, arguments in _block_source_arguments
	governing_attributes["PC-003"][_type][attr]
	some i, block in _blocks(_attr(attr))
	is_object(block)
	not _block_admits_nobody(attr, block)
	count({a | some a in arguments; _names_a_source(a, block[a])}) == 0
	count({a | some a in arguments; some index in [sprintf("%v", [i]), "*"]; _listed_unknown(concat(".", [attr, index, a]))}) == 0
	reason := sprintf("PC-003: %s %s cannot evaluate: %s.%d names no source", [_type, _address, attr, i])
}

# A source in unknown_paths, unless config shows that the author named none: a provider lists the source arguments it
# computes (source_security_group_id of a rule that lost its CIDR) as unknown.
_source_unknown(attr) if {
	_listed_unknown(attr)
	count(_config) == 0
}

_block_admits_nobody("security_rule", block) if _azure_no_exposure(block)

# planned_state shows every list of an ingress block. All of them there and empty (cidr_blocks: [] from a variable) admit
# nobody: "If nothing is specified, traffic will be blocked" (hashicorp/aws, aws_security_group).
_block_admits_nobody("ingress", block) if {
	every field in ["cidr_blocks", "ipv6_cidr_blocks", "prefix_list_ids", "security_groups"] {
		block[field] == []
	}
}

# METADATA
# scope: rule
# title: "PC-003: an empty block in config states nothing"
# custom:
#   resource_types: [aws_security_group, aws_default_security_group, azurerm_network_security_group]
deny contains reason if {
	"PC-003" in applicable_rules
	some attr, _ in _block_source_arguments
	governing_attributes["PC-003"][_type][attr]
	not _ignored(attr)
	some i, block in _blocks(object.get(_config, attr, null))
	block == {}
	reason := sprintf("PC-003: %s %s cannot evaluate: %s.%d of config is empty", [_type, _address, attr, i])
}

# METADATA
# scope: rule
# title: "PC-003: an AWS source is written in CIDR notation"
# custom:
#   resource_types: [aws_security_group, aws_default_security_group, aws_security_group_rule, aws_vpc_security_group_ingress_rule]
deny contains reason if {
	"PC-003" in applicable_rules
	startswith(_type, "aws_")
	not _not_an_ingress
	some view in _views
	some rule in array.concat([view], _blocks(object.get(view, "ingress", null)))
	some field in ["cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"]
	some cidr in _strings(object.get(rule, field, null))
	_visible(cidr)
	not regex.match(`^[0-9A-Fa-f:.]+/[0-9]{1,3}$`, trim_space(cidr))
	reason := sprintf("PC-003: %s %s cannot evaluate: %s holds text that is not a CIDR", [_type, _address, field])
}

_states_a_block(value) if {
	some block in _blocks(value)
	is_object(block)
	count(block) > 0
}

_attr_or_null(name) := object.get(_effective, name, null)

# METADATA
# scope: rule
# title: "PC-003: a firewall states what it allows or denies"
# custom:
#   resource_types: [google_compute_firewall]
deny contains reason if {
	"PC-003" in applicable_rules
	_type == "google_compute_firewall"
	not _not_an_ingress
	not _states_a_block(_attr_or_null("allow"))
	not _states_a_block(_attr_or_null("deny"))
	not _unknown("allow")
	reason := sprintf("PC-003: %s %s cannot evaluate: neither allow nor deny is stated; the provider requires one of them", [_type, _address])
}

# ---------------------------------------------------------------------------
# PC-001 — public S3 bucket ACL
# ---------------------------------------------------------------------------

public_acls := {"public-read", "public-read-write", "authenticated-read"}

public_grantee_uris := {
	"http://acs.amazonaws.com/groups/global/AllUsers",
	"http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
}

# METADATA
# scope: rule
# title: "PC-001: No public S3 bucket ACL (canned ACL)"
# custom:
#   resource_types: [aws_s3_bucket, aws_s3_bucket_acl]
deny contains reason if {
	"PC-001" in applicable_rules
	some acl in _stated("acl")
	acl in public_acls
	reason := sprintf("PC-001: %s %s grants public access through its ACL (acl=%s)", [_type, _address, acl])
}

# METADATA
# scope: rule
# title: "PC-001: No public S3 bucket ACL (grant to AllUsers or AuthenticatedUsers)"
# custom:
#   resource_types: [aws_s3_bucket, aws_s3_bucket_acl]
deny contains reason if {
	"PC-001" in applicable_rules
	some attr in _grant_attributes
	some blocks in _stated(attr)
	walk(blocks, [path, uri])
	path[count(path) - 1] == "uri"
	uri in public_grantee_uris
	reason := sprintf("PC-001: %s %s grants public access through an ACL grant to %s", [_type, _address, uri])
}

# METADATA
# scope: rule
# title: "PC-001: an ACL resource states its ACL"
# custom:
#   resource_types: [aws_s3_bucket_acl]
deny contains reason if {
	"PC-001" in applicable_rules
	_type == "aws_s3_bucket_acl"
	every attr in ["acl", "access_control_policy"] {
		_empty(_attr_or_null(attr))
	}
	reason := sprintf("PC-001: %s %s cannot evaluate: neither acl nor access_control_policy is stated; the provider requires one of them", [_type, _address])
}

# METADATA
# scope: rule
# title: "PC-001: an ACL grant says whom it admits"
# custom:
#   resource_types: [aws_s3_bucket, aws_s3_bucket_acl]
deny contains reason if {
	"PC-001" in applicable_rules
	some attr in _grant_attributes
	some blocks in _stated(attr)
	walk(blocks, [path, block])
	_grantee_lost(attr, path, block)
	reason := sprintf("PC-001: %s %s cannot evaluate: a block of %s does not say whom it admits", [_type, _address, attr])
}

_grantee_lost(_, _, block) if block == {}

_grantee_lost(_, _, block) if {
	block.type == "Group"
	not _nonblank(object.get(block, "uri", null))
}

# a grant of access_control_policy names its grantee in a block
_grantee_lost("access_control_policy", path, block) if {
	path[count(path) - 2] == "grant"
	is_object(block)
	_empty(object.get(block, "grantee", null))
}

# ---------------------------------------------------------------------------
# PC-002 — S3 public access block: every protection must be on
# ---------------------------------------------------------------------------

public_access_block_flags := {"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"}

_flag_on(flag) if {
	_attr(flag) == true
	_stated(flag) == {true}
}

# METADATA
# scope: rule
# title: "PC-002: S3 public access block keeps all four protections on"
# custom:
#   resource_types: [aws_s3_bucket_public_access_block]
deny contains reason if {
	"PC-002" in applicable_rules
	some flag in public_access_block_flags
	not _flag_on(flag)
	reason := sprintf("PC-002: %s %s leaves public access protection off (%s is false or not set)", [_type, _address, flag])
}

# ---------------------------------------------------------------------------
# PC-003 — ingress from the whole internet
# ---------------------------------------------------------------------------

world_cidrs := {"0.0.0.0/0", "::/0"}

_whole_internet(cidr) if cidr in world_cidrs

# A prefix length of 0 is every address, however the address part is spelled. In halves or quarters it still is, so /1
# and /2 count, for IPv6 also 2000::/3 (all of the public space) and ::ffff:0:0/96 (all of IPv4).
_whole_internet(cidr) if regex.match(`/0*[0-2]$`, trim_space(cidr))

_whole_internet(cidr) if regex.match(`:.*/0*3$`, trim_space(cidr))

_whole_internet(cidr) if regex.match(`(?i)^(?:::|(?:0{1,4}:){5})ffff:(?:0{1,4}:0{1,4}|0\.0\.0\.0|:)/0*9[0-8]$`, trim_space(cidr))

# Azure service tags and prefixes that mean "anywhere" (compared lower-cased).
azure_internet_sources := {"*", "internet", "0.0.0.0/0", "::/0"}

ingress_resource_types := {
	"aws_security_group",
	"aws_default_security_group",
	"aws_security_group_rule",
	"aws_vpc_security_group_ingress_rule",
	"azurerm_network_security_group",
	"azurerm_network_security_rule",
	"google_compute_firewall",
}

# World-open CIDRs in an AWS rule block (inline ingress or aws_security_group_rule).
_open_cidrs(block) := {c |
	some c in array.concat(
		_strings(object.get(block, "cidr_blocks", [])),
		_strings(object.get(block, "ipv6_cidr_blocks", [])),
	)
	_whole_internet(c)
}

# METADATA
# scope: rule
# title: "PC-003: No ingress from the whole internet (aws_security_group inline ingress)"
# custom:
#   resource_types: [aws_security_group, aws_default_security_group]
deny contains reason if {
	"PC-003" in applicable_rules
	_type in {"aws_security_group", "aws_default_security_group"}
	some blocks in _stated("ingress")
	some block in _blocks(blocks)
	some cidr in _open_cidrs(block)
	reason := sprintf("PC-003: %s %s allows ingress from the whole internet (%s)", [_type, _address, cidr])
}

# METADATA
# scope: rule
# title: "PC-003: No ingress from the whole internet (aws_security_group_rule)"
# custom:
#   resource_types: [aws_security_group_rule]
deny contains reason if {
	"PC-003" in applicable_rules
	_type == "aws_security_group_rule"
	not _not_an_ingress
	some view in _views
	some cidr in _open_cidrs(view)
	reason := sprintf("PC-003: %s %s allows ingress from the whole internet (%s)", [_type, _address, cidr])
}

# METADATA
# scope: rule
# title: "PC-003: No ingress from the whole internet (aws_vpc_security_group_ingress_rule)"
# custom:
#   resource_types: [aws_vpc_security_group_ingress_rule]
deny contains reason if {
	"PC-003" in applicable_rules
	_type == "aws_vpc_security_group_ingress_rule"
	some field in {"cidr_ipv4", "cidr_ipv6"}
	some cidr in _stated(field)
	_whole_internet(cidr)
	reason := sprintf("PC-003: %s %s allows ingress from the whole internet (%s)", [_type, _address, cidr])
}

# A rule that cannot admit inbound traffic. Azure compares these values without regard to case.
_azure_no_exposure(rule) if lower(rule.direction) == "outbound"

_azure_no_exposure(rule) if lower(rule.access) == "deny"

_azure_open_sources(rule) := {source |
	some source in array.concat(
		_strings(object.get(rule, "source_address_prefix", [])),
		_strings(object.get(rule, "source_address_prefixes", [])),
	)
	_visible(source)
	_azure_anywhere(source)
}

_azure_anywhere(source) if lower(source) in azure_internet_sources

_azure_anywhere(source) if _whole_internet(source)

# the stand-alone rule, or the inline security_rule blocks of a network security group
_azure_rules := [view | some view in _views] if {
	_type == "azurerm_network_security_rule"
} else := [rule | some blocks in _stated("security_rule"); some rule in _blocks(blocks)] if {
	_type == "azurerm_network_security_group"
} else := []

# METADATA
# scope: rule
# title: "PC-003: No ingress from the whole internet (Azure network security rules)"
# custom:
#   resource_types: [azurerm_network_security_rule, azurerm_network_security_group]
deny contains reason if {
	"PC-003" in applicable_rules
	some rule in _azure_rules
	not _azure_no_exposure(rule)
	some source in _azure_open_sources(rule)
	reason := sprintf("PC-003: %s %s allows inbound traffic from the whole internet (source %s)", [_type, _address, source])
}

# a firewall without a direction is an ingress rule (the provider default)
_gcp_egress if {
	upper(_attr("direction")) == "EGRESS"
	{upper(d) | some d in _stated("direction")} == {"EGRESS"}
}

_gcp_disabled if {
	_attr("disabled") == true
	_stated("disabled") == {true}
}

_gcp_source_fields := {"source_ranges", "source_tags", "source_service_accounts"}

_gcp_has_source if {
	some field in _gcp_source_fields
	count(_strings(object.get(_effective, field, []))) > 0
}

_gcp_source_unknown if {
	some field in _gcp_source_fields
	_unknown(field)
}

# METADATA
# scope: rule
# title: "PC-003: No ingress from the whole internet (google_compute_firewall)"
# custom:
#   resource_types: [google_compute_firewall]
deny contains reason if {
	"PC-003" in applicable_rules
	_type == "google_compute_firewall"
	not _gcp_egress
	not _gcp_disabled
	count(_blocks(object.get(_effective, "allow", []))) > 0
	some ranges in _stated("source_ranges")
	some range in _strings(ranges)
	_whole_internet(range)
	reason := sprintf("PC-003: %s %s allows ingress from the whole internet (source range %s)", [_type, _address, range])
}

# METADATA
# scope: rule
# title: "PC-003: No ingress from the whole internet (google_compute_firewall without a source restriction)"
# custom:
#   resource_types: [google_compute_firewall]
deny contains reason if {
	"PC-003" in applicable_rules
	_type == "google_compute_firewall"
	not _gcp_egress
	not _gcp_disabled
	count(_blocks(object.get(_effective, "allow", []))) > 0
	not _gcp_has_source
	not _gcp_source_unknown
	reason := sprintf("PC-003: %s %s allows ingress from the whole internet (no source_ranges, source_tags or source_service_accounts; GCP defaults to 0.0.0.0/0)", [_type, _address])
}

# ---------------------------------------------------------------------------
# PC-004 — protected resources are never replaced or deleted
# ---------------------------------------------------------------------------

# The string "true" is accepted on purpose (reviewed in the audit 2026-11-29 sweep). It is the
# documented input: aac-tfprovider docs/CONTRACTS.md §4 (v1.2, 2026-10-29) says "`protected` accepts
# `"true"` or boolean `true`". _truthy reads only tag and label values (_protected below), and those
# are strings in the plan: the AWS `tags` / `tags_all`, Azure `tags` and Google `labels` arguments are
# map(string) in the provider schemas, so `protected = true` in HCL arrives as "true"
# (tests/fixtures/protected_*). Accepting "true" turns protection ON, so PC-004 denies more, not less.
# The other side is not fail safe and is an open decision for the owner: a tag value the contract
# does not name ("yes", "1", "on", "TRUE " with a space) leaves the resource unprotected, exactly as
# an absent tag does; only a masked value is denied (_protected_masked).
_truthy(v) if v == true

_truthy(v) if {
	is_string(v)
	_visible(v)
	lower(v) == "true"
}

_protected(tags) if {
	some [key, value] in tags
	lower(key) == "protected"
	_truthy(value)
}

# A masked protected tag cannot prove the resource is unprotected.
_protected_masked(tags) if {
	some [key, value] in tags
	value == sensitive_marker
	lower(key) == "protected"
}

# METADATA
# scope: rule
# title: "PC-004: A resource tagged protected=true is not replaced or deleted"
# custom:
#   resource_types: ["*"]
deny contains reason if {
	"PC-004" in applicable_rules
	_protected(_tags_of(_prior))
	reason := sprintf("PC-004: %s %s is tagged protected=true and the plan would %s it", [_type, _address, input.action])
}

# METADATA
# scope: rule
# title: "PC-004: A masked protected tag cannot prove the resource is unprotected"
# custom:
#   resource_types: ["*"]
deny contains reason if {
	"PC-004" in applicable_rules
	_protected_masked(_tags_of(_prior))
	reason := sprintf("PC-004: %s %s protected tag is masked; cannot prove the resource is unprotected", [_type, _address])
}

# METADATA
# scope: rule
# title: "PC-004: Tags that cannot be read cannot prove the resource is unprotected"
# custom:
#   resource_types: ["*"]
deny contains reason if {
	"PC-004" in applicable_rules
	some field, tags in _tag_values(_prior)
	tags != null
	not _tags_readable(field, tags)
	reason := sprintf("PC-004: %s %s prior_state.%s is masked or is not a map; cannot prove the resource is unprotected", [_type, _address, field])
}

# METADATA
# scope: rule
# title: "PC-004: A taggable resource shows its tags in prior_state"
# custom:
#   resource_types: [see taggable_resource_types]
deny contains reason if {
	"PC-004" in applicable_rules
	_prior_state_ok
	_in_scope(taggable_resource_types, _type)
	count(_tag_values(_prior)) == 0
	reason := sprintf("PC-004: %s %s prior_state shows none of its tag arguments; cannot prove the resource is unprotected", [_type, _address])
}

# ---------------------------------------------------------------------------
# PC-005 — required tags on taggable resources
# ---------------------------------------------------------------------------

required_tags := {"owner", "environment"}

# Resource types whose tags (AWS, Azure) or labels (GCP) the organisation requires. The set is
# data: extend it here, or override it with `with data.provider_change.main.taggable_resource_types`
# (a set or a JSON/YAML array; `_in_scope` normalises both).
taggable_resource_types := {
	# AWS — tags / tags_all
	"aws_instance",
	"aws_launch_template",
	"aws_autoscaling_group",
	"aws_ebs_volume",
	"aws_eip",
	"aws_network_interface",
	"aws_vpc",
	"aws_subnet",
	"aws_route_table",
	"aws_internet_gateway",
	"aws_nat_gateway",
	"aws_security_group",
	"aws_lb",
	"aws_lb_target_group",
	"aws_cloudfront_distribution",
	"aws_apigatewayv2_api",
	"aws_s3_bucket",
	"aws_efs_file_system",
	"aws_backup_vault",
	"aws_db_instance",
	"aws_rds_cluster",
	"aws_dynamodb_table",
	"aws_elasticache_cluster",
	"aws_elasticache_replication_group",
	"aws_sqs_queue",
	"aws_sns_topic",
	"aws_kinesis_stream",
	"aws_lambda_function",
	"aws_ecr_repository",
	"aws_ecs_cluster",
	"aws_ecs_service",
	"aws_eks_cluster",
	"aws_eks_node_group",
	"aws_iam_role",
	"aws_iam_user",
	"aws_iam_policy",
	"aws_kms_key",
	"aws_secretsmanager_secret",
	"aws_cloudwatch_log_group",
	# Azure — tags
	"azurerm_resource_group",
	"azurerm_virtual_network",
	"azurerm_network_security_group",
	"azurerm_public_ip",
	"azurerm_network_interface",
	"azurerm_lb",
	"azurerm_application_gateway",
	"azurerm_linux_virtual_machine",
	"azurerm_windows_virtual_machine",
	"azurerm_linux_virtual_machine_scale_set",
	"azurerm_windows_virtual_machine_scale_set",
	"azurerm_managed_disk",
	"azurerm_storage_account",
	"azurerm_key_vault",
	"azurerm_container_registry",
	"azurerm_kubernetes_cluster",
	"azurerm_postgresql_flexible_server",
	"azurerm_mysql_flexible_server",
	"azurerm_mssql_server",
	"azurerm_mssql_database",
	"azurerm_cosmosdb_account",
	"azurerm_service_plan",
	"azurerm_linux_web_app",
	"azurerm_windows_web_app",
	"azurerm_linux_function_app",
	"azurerm_log_analytics_workspace",
	"azurerm_recovery_services_vault",
	# GCP — labels
	"google_compute_instance",
	"google_compute_instance_template",
	"google_compute_disk",
	"google_compute_image",
	"google_compute_address",
	"google_compute_forwarding_rule",
	"google_storage_bucket",
	"google_container_cluster",
	"google_container_node_pool",
	"google_sql_database_instance",
	"google_pubsub_topic",
	"google_pubsub_subscription",
	"google_bigquery_dataset",
	"google_bigquery_table",
	"google_cloud_run_v2_service",
	"google_cloudfunctions2_function",
	"google_artifact_registry_repository",
	"google_kms_crypto_key",
	"google_secret_manager_secret",
	"google_dataproc_cluster",
	"google_redis_instance",
	"google_project",
}

# A tag counts as present when its key matches (case-insensitively) and its value is not empty.
# A masked value ("__SENSITIVE__") is present: the value exists, it is only not visible here.
_has_tag(tags, name) if {
	some [key, value] in tags
	lower(key) == name
	_present(value)
}

_present(v) if v == sensitive_marker

_present(v) if {
	is_string(v)
	v != ""
}

# METADATA
# scope: rule
# title: "PC-005: Taggable resources carry owner and environment"
# custom:
#   resource_types: [see taggable_resource_types]
deny contains reason if {
	"PC-005" in applicable_rules
	some tag in required_tags
	not _has_tag(_tags_of(_effective), tag)
	reason := sprintf("PC-005: %s %s is missing required tag %q (looked in tags, tags_all and labels)", [_type, _address, tag])
}

# ---------------------------------------------------------------------------
# PC-006 — IAM users never get console access
# ---------------------------------------------------------------------------

_empty(v) if v == null

_empty(v) if v == false

_empty(v) if v == ""

_empty(v) if v == []

_empty(v) if v == {}

_login_profile_declared if {
	some lp in _stated("login_profile")
	not _empty(lp)
}

# METADATA
# scope: rule
# title: "PC-006: No IAM user console access (aws_iam_user_login_profile)"
# custom:
#   resource_types: [aws_iam_user_login_profile]
deny contains reason if {
	"PC-006" in applicable_rules
	_type == "aws_iam_user_login_profile"
	reason := sprintf("PC-006: creating %s %s grants an IAM user console access", [_type, _address])
}

# METADATA
# scope: rule
# title: "PC-006: No IAM user console access (aws_iam_user declaring a login profile)"
# custom:
#   resource_types: [aws_iam_user]
deny contains reason if {
	"PC-006" in applicable_rules
	_type == "aws_iam_user"
	_login_profile_declared
	reason := sprintf("PC-006: creating %s %s with a login profile grants console access", [_type, _address])
}
