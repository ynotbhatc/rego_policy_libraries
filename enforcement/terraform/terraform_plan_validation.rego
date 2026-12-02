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
#
# This is the broad pre-apply ruleset (misconfiguration classes that Checkov /
# tfsec / KICS cover). It is vendor-neutral library content: it makes a decision
# from the plan JSON and emits both string violations (auditor-readable) and
# structured findings (id / severity / resource), plus an allow gate.

# METADATA
# title: "Terraform plan enforcement — pre-apply gate against a Terraform plan"
# custom:
#   class: enforcement
#   framework: enforcement_terraform
#   source: aac
#   domains: [iac, terraform]
#   coverage:
#     checks: 14
#     cited: 0
#     density: gate
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: n/a
#     as_of: v2.4.2
package enforcement.terraform.plan

import rego.v1

# ── configuration data (override via data.enforcement.terraform.plan.config) ──
required_tags := {"Environment", "Owner", "CostCenter"}

sensitive_ports := {22, 3389, 5432, 3306, 1433, 6379, 27017}

approved_regions := {"us-east-1", "us-east-2", "us-west-2", "eu-west-1"}

# ── helpers ───────────────────────────────────────────────────────────────────
# Every managed resource whose change is not a pure delete/no-op, with its
# proposed post-apply state.
_changes contains c if {
	some c in _resource_changes
	actions := object.get(c.change, "actions", [])
	not actions == ["delete"]
	not actions == ["no-op"]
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

# the proposed state is an object for every action except a pure delete or no-op (where it is null or the prior state)
_change_problems contains [i, "has a change.after that is not an object"] if {
	some i, c in _resource_changes
	is_object(c.change)
	actions := object.get(c.change, "actions", null)
	_actions_valid(actions)
	not actions == ["delete"]
	not actions == ["no-op"]
	not is_object(object.get(c.change, "after", null))
}

_after(c) := object.get(c.change, "after", {})

# ── findings (structured) ─────────────────────────────────────────────────────
# AAC-TF-001 — S3 bucket must declare server-side encryption.
findings contains f if {
	some c in _changes
	c.type == "aws_s3_bucket"
	after := _after(c)
	not _configured(object.get(after, "server_side_encryption_configuration", null))
	f := _finding("AAC-TF-001", "high", c.address, sprintf("S3 bucket %q has no server_side_encryption_configuration", [c.address]))
}

# AAC-TF-002 — S3 bucket must not be public via a canned ACL.
findings contains f if {
	some c in _changes
	c.type in {"aws_s3_bucket", "aws_s3_bucket_acl"}
	acl := object.get(_after(c), "acl", "")
	acl in {"public-read", "public-read-write", "authenticated-read"}
	f := _finding("AAC-TF-002", "critical", c.address, sprintf("S3 %q uses a public/authenticated ACL %q", [c.address, acl]))
}

# AAC-TF-003 — EBS volumes must be encrypted.
findings contains f if {
	some c in _changes
	c.type == "aws_ebs_volume"
	not object.get(_after(c), "encrypted", false) == true
	f := _finding("AAC-TF-003", "high", c.address, sprintf("EBS volume %q is not encrypted", [c.address]))
}

# AAC-TF-004 — RDS storage must be encrypted.
findings contains f if {
	some c in _changes
	c.type == "aws_db_instance"
	not object.get(_after(c), "storage_encrypted", false) == true
	f := _finding("AAC-TF-004", "high", c.address, sprintf("RDS instance %q has storage_encrypted=false", [c.address]))
}

# AAC-TF-005 — RDS must not be publicly accessible.
findings contains f if {
	some c in _changes
	c.type == "aws_db_instance"
	object.get(_after(c), "publicly_accessible", false) == true
	f := _finding("AAC-TF-005", "critical", c.address, sprintf("RDS instance %q is publicly_accessible", [c.address]))
}

findings contains f if {
	some c in _changes
	c.type == "aws_db_instance"
	v := object.get(_after(c), "publicly_accessible", null)
	v != null
	not is_boolean(v)
	f := _finding("AAC-TF-005", "critical", c.address, sprintf("RDS instance %q: evidence invalid, publicly_accessible is not a boolean (got %s)", [c.address, type_name(v)]))
}

# AAC-TF-006 — no 0.0.0.0/0 ingress to a sensitive port (inline SG rules).
findings contains f if {
	some c in _changes
	c.type == "aws_security_group"
	some rule in object.get(_after(c), "ingress", [])
	"0.0.0.0/0" in _cidrs(rule)
	some port in sensitive_ports
	_rule_covers_port(rule, port)
	f := _finding("AAC-TF-006", "critical", c.address, sprintf("Security group %q exposes port %v to 0.0.0.0/0", [c.address, port]))
}

# AAC-TF-006 — same, for standalone aws_security_group_rule.
findings contains f if {
	some c in _changes
	c.type == "aws_security_group_rule"
	after := _after(c)
	object.get(after, "type", "") == "ingress"
	"0.0.0.0/0" in _cidrs(after)
	some port in sensitive_ports
	_rule_covers_port(after, port)
	f := _finding("AAC-TF-006", "critical", c.address, sprintf("Security group rule %q exposes port %v to 0.0.0.0/0", [c.address, port]))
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
	v := object.get(_after(c), "associate_public_ip_address", null)
	v != null
	not is_boolean(v)
	f := _finding("AAC-TF-008", "medium", c.address, sprintf("EC2 instance %q: evidence invalid, associate_public_ip_address is not a boolean (got %s)", [c.address, type_name(v)]))
}

# AAC-TF-009 — IAM policies must not grant Action:* on Resource:*.
findings contains f if {
	some c in _changes
	c.type in {"aws_iam_policy", "aws_iam_role_policy"}
	doc := _policy_doc(_after(c))
	some stmt in object.get(doc, "Statement", [])
	object.get(stmt, "Effect", "") == "Allow"
	_wildcard(object.get(stmt, "Action", []))
	_wildcard(object.get(stmt, "Resource", []))
	f := _finding("AAC-TF-009", "critical", c.address, sprintf("IAM policy %q allows Action:* on Resource:*", [c.address]))
}

# AAC-TF-010 — required tags present on taggable resources.
findings contains f if {
	some c in _changes
	tags := object.get(_after(c), "tags", {})
	some t in required_tags
	not _tag_present(tags, t)
	f := _finding("AAC-TF-010", "low", c.address, sprintf("Resource %q (%v) is missing required tag %q", [c.address, c.type, t]))
}

# AAC-TF-011 — resources must stay within approved regions.
findings contains f if {
	some c in _changes
	region := object.get(_after(c), "region", "")
	region != ""
	not region in approved_regions
	f := _finding("AAC-TF-011", "medium", c.address, sprintf("Resource %q uses unapproved region %q", [c.address, region]))
}

# AAC-TF-000 — a plan with no recognisable content is not allowed.
# `terraform show -json` always carries format_version; resource_changes may be
# omitted when nothing changes. Neither present means the input is not a plan
# (wrong key, empty body), and an empty gate input must not be a pass.
findings contains f if {
	not _plan_recognised
	f := _finding("AAC-TF-000", "high", "plan", "evidence missing: input has neither resource_changes nor format_version, not a Terraform plan")
}

_plan_recognised if is_array(object.get(_input, "resource_changes", null))

_plan_recognised if is_string(object.get(_input, "format_version", null))

# AAC-TF-000 — a plan that cannot be read is not allowed either: resource_changes that is present and is not an
# array (null included; a string iterates as nothing), or an entry the rules above cannot examine.
findings contains f if {
	"resource_changes" in object.keys(_input)
	rc := _input.resource_changes
	not is_array(rc)
	f := _finding("AAC-TF-000", "high", "plan", sprintf("evidence invalid: resource_changes is not an array (got %s), no resource was evaluated", [type_name(rc)]))
}

findings contains f if {
	some [i, problem] in _change_problems
	f := _finding("AAC-TF-000", "high", sprintf("resource_changes[%d]", [i]), sprintf("evidence invalid: resource_changes[%d] %s, the resource was not evaluated", [i, problem]))
}

# a block or nested configuration is declared when it holds something: a non-empty list or object (the plan
# shows an undeclared block as null or [])
_configured(v) if {
	is_array(v)
	count(v) > 0
}

_configured(v) if {
	is_object(v)
	count(v) > 0
}

# cidr_blocks as a list (a single CIDR written as a string is read as a list of one)
_cidrs(rule) := rule.cidr_blocks if is_array(rule.cidr_blocks)

_cidrs(rule) := [rule.cidr_blocks] if is_string(rule.cidr_blocks)

default _cidrs(_) := []

# a required tag is present when the tags are a map and the tag holds a string (tags: null, the plan's rendering
# of an untagged resource, has none)
_tag_present(tags, t) if {
	is_object(tags)
	is_string(tags[t])
}

# protocol "-1" is all traffic and ignores from/to (which are 0); otherwise the
# rule covers a port when it lies inside [from_port, to_port].
_rule_covers_port(rule, _) if rule.protocol in {"-1", -1}

_rule_covers_port(rule, port) if {
	is_number(rule.from_port)
	is_number(rule.to_port)
	rule.from_port <= port
	rule.to_port >= port
}

# A range that is missing or not numeric cannot be bounded: the rule is read as covering the port
# (`rule.from_port <= port` is undefined on a missing field and used to drop the rule from AAC-TF-006).
_rule_covers_port(rule, _) if {
	not is_number(object.get(rule, "from_port", null))
}

_rule_covers_port(rule, _) if {
	not is_number(object.get(rule, "to_port", null))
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
_policy_doc(after) := doc if {
	raw := object.get(after, "policy", "")
	is_string(raw)
	raw != ""
	doc := json.unmarshal(raw)
}

_policy_doc(after) := doc if {
	doc := object.get(after, "policy", {})
	is_object(doc)
}

_wildcard(v) if v == "*"

_wildcard(v) if {
	is_array(v)
	"*" in v
}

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
	"controls_evaluated": 11,
	"allow": allow,
	"compliant": compliant,
	"violation_count": count(violation),
	"violations": [v | some v in violation],
	"findings": [f | some f in findings],
}
