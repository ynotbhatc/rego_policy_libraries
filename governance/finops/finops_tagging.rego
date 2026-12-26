# METADATA
# title: "FinOps / Cost Governance — Resource Tagging & Organization Policy"
# custom:
#   class: governance
#   framework: finops
#   source: finops-foundation
#   domains: [finops, cost]
#   coverage:
#     checks: 29
#     cited: 1
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package finops.tagging

# FinOps / Cost Governance — Resource Tagging & Organization Policy
#
# Enforces cloud resource tagging standards across AWS, Azure, and GCP to
# enable cost allocation, chargeback, and budget governance.
#
# Controls:
#   - Required tags present on all billable resources
#   - Tag value format validation (environment enum, cost-center pattern, etc.)
#   - Resource naming convention enforcement
#   - Temporary resource expiry tags
#   - Budget threshold tags
#   - Orphaned/untagged resource detection
#
# OPA endpoint: POST http://localhost:8181/v1/data/finops/tagging
# Input: cloud resource inventory (from Ansible facts, AWS Config, Azure Policy, GCP Asset API)

import rego.v1

default compliant := false

# Fail-closed: without the facts this module keys on, it reports a violation rather than silence.
violations contains "FINOPS: FAIL-CLOSED - facts 'input.resources' were not supplied; this module cannot be evaluated and is reported non-compliant" if {
	object.get(_input, "resources", null) in {null, false}
}

# The input document, or {} when there is none: with no input document at all `input` is undefined, and an
# object.get(input, ...) inside the report would leave the whole report undefined instead of not compliant.
default _input := {}

_input := input if is_object(input)

# The inventory as a list, or [] when it is absent or not a list. `some r in "true"` iterates nothing and
# count(null) is an error, so an inventory of another type was either reported clean or left the report undefined.
default _resources := []

_resources := input.resources if is_array(input.resources)

violations contains sprintf("FINOPS: evidence invalid - input.resources is not an array (got %s); no resource was evaluated", [type_name(v)]) if {
	v := object.get(_input, "resources", null)
	not v in {null, false}
	not is_array(v)
}

# A resource the rules cannot name is not evaluated: every finding below prints resource.id (and most
# resource.type), and a finding whose message cannot be built is dropped, so a resource without an id used to
# pass with no tags at all. It is reported by position instead.
violations contains sprintf("FINOPS: evidence invalid - input.resources[%d] is not an object (got %s); it was not evaluated", [i, type_name(resource)]) if {
	some i, resource in _resources
	not is_object(resource)
}

violations contains sprintf("FINOPS: evidence invalid - input.resources[%d] has no %s (a non-empty string); its findings cannot be attributed", [i, field]) if {
	some i, resource in _resources
	is_object(resource)
	some field in ["id", "type"]
	not _nonempty_string(object.get(resource, field, null))
}

_nonempty_string(v) if {
	is_string(v)
	trim_space(v) != ""
}

# A tag is on the resource when its tags are a map that holds the key (whatever the value).
_has_tag(resource, tag) if {
	is_object(resource.tags)
	tag in object.keys(resource.tags)
}

compliant if count(violations) == 0

# =============================================================================
# REQUIRED TAGS
# =============================================================================

required_tags := {"team", "environment", "cost-center", "owner", "project"}

optional_tags := {"expiry-date", "budget-code", "data-classification", "backup-policy"}

valid_environments := {"dev", "development", "staging", "stage", "uat", "prod", "production", "sandbox", "shared"}

violations contains sprintf("Tagging: Resource '%s' (%s) is missing required tag '%s'", [resource.id, resource.type, tag]) if {
	some resource in _resources
	object.get(resource, "billable", true) != false
	some tag in required_tags
	not _has_tag(resource, tag)
}

violations contains sprintf("Tagging: Resource '%s' (%s) has empty value for required tag '%s'", [resource.id, resource.type, tag]) if {
	some resource in _resources
	object.get(resource, "billable", true) != false
	some tag in required_tags
	_has_tag(resource, tag)
	is_string(resource.tags[tag])
	trim_space(resource.tags[tag]) == ""
}

# a tag value is text: null, a boolean or a number in its place is not a value (`not null` is false, so a null
# tag used to count as present)
violations contains sprintf("Tagging: Resource '%s' (%s) required tag '%s' is not a string (evidence invalid, got %s)", [resource.id, resource.type, tag, type_name(value)]) if {
	some resource in _resources
	object.get(resource, "billable", true) != false
	is_object(resource.tags)
	some tag, value in resource.tags
	tag in required_tags
	not is_string(value)
}

# =============================================================================
# TAG VALUE VALIDATION
# =============================================================================

violations contains sprintf("Tagging: Resource '%s' has invalid 'environment' tag value '%s' — must be one of: %s", [resource.id, resource.tags.environment, concat(", ", valid_environments)]) if {
	some resource in _resources
	resource.tags.environment
	not lower(resource.tags.environment) in valid_environments
}

violations contains sprintf("Tagging: Resource '%s' has malformed 'cost-center' tag '%s' — expected format CC-NNNN or DEPT-NNNN", [resource.id, resource.tags["cost-center"]]) if {
	some resource in _resources
	resource.tags["cost-center"]
	not valid_cost_center(resource.tags["cost-center"])
}

valid_cost_center(value) if regex.match(`^[A-Z]{2,6}-[0-9]{3,6}$`, value)
valid_cost_center(value) if regex.match(`^[0-9]{4,8}$`, value)

violations contains sprintf("Tagging: Resource '%s' 'owner' tag '%s' is not a valid email address", [resource.id, resource.tags.owner]) if {
	some resource in _resources
	resource.tags.owner
	not regex.match(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`, resource.tags.owner)
}

violations contains sprintf("Tagging: Resource '%s' 'team' tag '%s' contains invalid characters — use lowercase alphanumeric and hyphens only", [resource.id, resource.tags.team]) if {
	some resource in _resources
	resource.tags.team
	not regex.match(`^[a-z0-9][a-z0-9\-]{1,30}[a-z0-9]$`, resource.tags.team)
}

# =============================================================================
# RESOURCE NAMING CONVENTIONS
# =============================================================================

# S3 bucket names are 3-63 characters and may start with a digit; Compute Engine instance names follow RFC 1035
# (start with a letter, end with a letter or digit, at most 63). Validation 2026-12-25.
naming_patterns := {
	"aws_instance": `^[a-z][a-z0-9\-]{2,60}$`,
	"aws_s3_bucket": `^[a-z0-9][a-z0-9\-\.]{1,61}[a-z0-9]$`,
	"aws_rds_instance": `^[a-z][a-z0-9\-]{1,60}$`,
	"azurerm_virtual_machine": `^[a-z][a-z0-9\-]{1,13}$`,
	"azurerm_storage_account": `^[a-z0-9]{3,24}$`,
	"azurerm_resource_group": `^[a-z][a-z0-9\-_\.]{1,88}$`,
	"google_compute_instance": `^[a-z]([a-z0-9\-]{0,61}[a-z0-9])?$`,
	"google_storage_bucket": `^[a-z][a-z0-9\-_\.]{1,61}[a-z0-9]$`,
}

violations contains sprintf("Naming: Resource '%s' of type '%s' does not match naming convention pattern '%s'", [object.get(resource, "name", "(no name)"), resource.type, naming_patterns[resource.type]]) if {
	some resource in _resources
	some resource_type, pattern in naming_patterns
	resource.type == resource_type
	not regex.match(pattern, object.get(resource, "name", ""))
}

violations contains sprintf("Naming: Resource '%s' name does not include environment prefix/suffix for type '%s' — include env in name for disambiguation", [object.get(resource, "name", "(no name)"), resource.type]) if {
	input.policy.require_env_in_name
	some resource in _resources
	resource.tags.environment
	not name_contains_env(object.get(resource, "name", ""), resource.tags.environment)
}

name_contains_env(name, env) if contains(name, env)
name_contains_env(name, "production") if contains(name, "prod")
name_contains_env(name, "development") if contains(name, "dev")
name_contains_env(name, "staging") if contains(name, "stg")
name_contains_env(name, "staging") if contains(name, "stage")

# =============================================================================
# TEMPORARY RESOURCE GOVERNANCE
# =============================================================================

violations contains sprintf("Expiry: Resource '%s' is tagged as temporary but has no 'expiry-date' tag — all sandbox/temporary resources must declare an expiry", [resource.id]) if {
	some resource in _resources
	lower(object.get(resource.tags, "environment", "")) in {"sandbox", "dev", "development"}
	not resource.tags["expiry-date"]
}

violations contains sprintf("Expiry: Resource '%s' expiry date '%s' is in the past — resource should be decommissioned", [resource.id, resource.tags["expiry-date"]]) if {
	some resource in _resources
	resource.tags["expiry-date"]
	is_past_date(resource.tags["expiry-date"])
}

violations contains sprintf("Expiry: Resource '%s' expiry date '%s' is invalid — use ISO 8601 format (YYYY-MM-DD)", [resource.id, resource.tags["expiry-date"]]) if {
	some resource in _resources
	resource.tags["expiry-date"]
	not valid_date(resource.tags["expiry-date"])
}

# A date is valid only if it is shaped YYYY-MM-DD AND is a real calendar date
# (2025-13-45 matches the pattern but is not a date).
# (Checked arithmetically rather than with a timestamp parse, which overflows
# for far-future years such as 9999-12-31.)
valid_date(date_str) if {
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`, date_str)
	parts := split(date_str, "-")
	year := to_number(trim_left(parts[0], "0"))
	month := to_number(trim_left(parts[1], "0"))
	day := to_number(trim_left(parts[2], "0"))
	month >= 1
	month <= 12
	day >= 1
	day <= days_in_month(year, month)
}

days_in_month(_, month) := 31 if month in {1, 3, 5, 7, 8, 10, 12}

days_in_month(_, month) := 30 if month in {4, 6, 9, 11}

days_in_month(year, 2) := 29 if is_leap_year(year)

days_in_month(year, 2) := 28 if not is_leap_year(year)

is_leap_year(year) if {
	year % 4 == 0
	year % 100 != 0
}

is_leap_year(year) if year % 400 == 0

is_past_date(date_str) if {
	parts := split(date_str, "-")
	count(parts) == 3

	# the date itself, compared with now (the earlier "year < 2025" approximation went stale every January)
	time.parse_rfc3339_ns(sprintf("%sT00:00:00Z", [date_str])) < time.now_ns()
}

# =============================================================================
# UNTAGGED RESOURCE DETECTION
# =============================================================================

violations contains sprintf("Untagged: Resource '%s' (%s) has no tags at all — add required tags for cost attribution", [resource.id, resource.type]) if {
	some resource in _resources
	object.get(resource, "billable", true) != false
	_no_tags(resource)
}

_no_tags(resource) if object.get(resource, "tags", null) == null

_no_tags(resource) if {
	is_object(resource.tags)
	count(resource.tags) == 0
}

violations contains sprintf("Untagged: Resource '%s' (%s) tags is not a map of tag name to value (evidence invalid, got %s)", [resource.id, resource.type, type_name(resource.tags)]) if {
	some resource in _resources
	resource.tags != null
	not is_object(resource.tags)
}

violations contains sprintf("Untagged: Resource '%s' was created more than 7 days ago and is still missing required tags — auto-remediation may apply", [resource.id]) if {
	some resource in _resources
	is_number(resource.age_days)
	resource.age_days > 7
	some tag in required_tags
	not is_string(object.get(resource, ["tags", tag], null))
}

# An untagged resource whose age is not a number cannot be ruled inside the 7-day grace period.
violations contains sprintf("Untagged: Resource '%s' is missing required tags and its age_days is not a number (evidence missing) — treat as past the 7-day grace period", [resource.id]) if {
	some resource in _resources
	object.get(resource, "billable", true) != false
	not is_number(object.get(resource, "age_days", null))
	some tag in required_tags
	not is_string(object.get(resource, ["tags", tag], null))
}

# =============================================================================
# DATA CLASSIFICATION TAGGING
# =============================================================================

data_bearing_types := {
	"aws_s3_bucket", "aws_rds_instance", "aws_dynamodb_table", "aws_elasticache_cluster",
	"azurerm_storage_account", "azurerm_sql_server", "azurerm_cosmosdb_account",
	"google_storage_bucket", "google_sql_database_instance", "google_bigquery_dataset",
}

valid_data_classifications := {"public", "internal", "confidential", "restricted", "pii", "phi"}

violations contains sprintf("Classification: Data-bearing resource '%s' (%s) missing 'data-classification' tag — required for compliance and security controls", [resource.id, resource.type]) if {
	some resource in _resources
	resource.type in data_bearing_types
	not _has_tag(resource, "data-classification")
}

# a classification is text: lower() of null or a number is an error, which silently skipped the rule below
violations contains sprintf("Classification: Resource '%s' (%s) 'data-classification' tag is not a string (evidence invalid, got %s)", [resource.id, resource.type, type_name(value)]) if {
	some resource in _resources
	is_object(resource.tags)
	some tag, value in resource.tags
	tag == "data-classification"
	not is_string(value)
}

violations contains sprintf("Classification: Resource '%s' has invalid data-classification '%s' — must be one of: %s", [resource.id, resource.tags["data-classification"], concat(", ", valid_data_classifications)]) if {
	some resource in _resources
	resource.tags["data-classification"]
	not lower(resource.tags["data-classification"]) in valid_data_classifications
}

# =============================================================================
# BUDGET GOVERNANCE
# =============================================================================

violations contains sprintf("Budget: Cost center '%s' has no budget defined in policy — add to budget registry before provisioning resources", [cost_center]) if {
	input.policy.enforce_budget_registry
	some resource in _resources
	cost_center := object.get(resource.tags, "cost-center", "")
	cost_center != ""
	not input.budget_registry[cost_center]
}

# Spend over budget is a violation. Until 2026-12-16 the rule fired only above 110 percent of budget, a tolerance
# that no comment, message or policy field stated, so spend between 100 and 110 percent was not reported while
# the message said "exceeds budget". The tolerance is now the organization's own setting,
#   input.policy.budget_overrun_tolerance_percent   (a number from 0 to 100; 0 when it is not set)
# and the finding states it when it is above 0. A value that is not such a number is reported and read as 0.
budget_overrun_tolerance_percent := t if {
	t := input.policy.budget_overrun_tolerance_percent
	is_number(t)
	t >= 0
	t <= 100
} else := 0

_budget_limit(budget) := budget * (1 + (budget_overrun_tolerance_percent / 100))

_tolerance_note := "" if budget_overrun_tolerance_percent == 0

_tolerance_note := sprintf("; the organization's overrun tolerance is %v%%", [budget_overrun_tolerance_percent]) if budget_overrun_tolerance_percent > 0

violations contains sprintf("Budget: policy.budget_overrun_tolerance_percent is %v, not a number from 0 to 100; no tolerance is applied", [json.marshal(t)]) if {
	t := object.get(_input, ["policy", "budget_overrun_tolerance_percent"], "__absent__")
	t != "__absent__"
	not _tolerance_valid(t)
}

_tolerance_valid(t) if {
	is_number(t)
	t >= 0
	t <= 100
}

violations contains sprintf("Budget: Cost center '%s' current spend $%v exceeds budget $%v (%v%% over%s)", [cost_center, actual, budget, round(((actual - budget) / budget) * 100), _tolerance_note]) if {
	some cost_center, budget in input.budget_registry
	is_number(budget)
	budget > 0
	actual := object.get(_input, ["current_spend", cost_center], 0)
	actual > _budget_limit(budget)
}

# A budget or spend that is not a number cannot be compared (a string budget makes `budget * 1.1` undefined, so
# neither rule above or below would fire).
violations contains sprintf("Budget: Cost center '%s' budget %v or current spend %v is not a number", [cost_center, budget, actual]) if {
	some cost_center, budget in input.budget_registry
	actual := object.get(_input, ["current_spend", cost_center], 0)
	not _both_numbers(budget, actual)
}

_both_numbers(a, b) if {
	is_number(a)
	is_number(b)
}

# A zero (or negative) budget cannot be expressed as a percentage; any spend over it is still a violation.
violations contains sprintf("Budget: Cost center '%s' current spend $%v exceeds budget $%v (no budget allocated)", [cost_center, actual, budget]) if {
	some cost_center, budget in input.budget_registry
	is_number(budget)
	budget <= 0
	actual := object.get(_input, ["current_spend", cost_center], 0)
	is_number(actual)
	actual > max([budget, 0])
}

# =============================================================================
# COMPLIANCE SUMMARY
# =============================================================================

total_resources := count(_resources)

compliant_resources := count([r | some r in _resources; not resource_has_violation(r.id)])

# Match the quoted id exactly: a bare substring made a violation on 'web-10'
# mark 'web-1' as non-compliant.
resource_has_violation(resource_id) if {
	some v in violations
	contains(v, sprintf("'%s'", [resource_id]))
}

tagging_score := (compliant_resources * 100) / total_resources if {
	is_number(total_resources)
	total_resources > 0
} else := 100

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# Every parameter this module applies is listed in the report (organization_parameters) with the value applied,
# this library's default and where the value came from. Each value looser than the default (a larger "max"
# limit, a smaller "min" limit) gets a notice, also listed in parameter_notices. A notice is information: it
# does not change which values pass.
_op_path := "input.policy"

_op_spec := {
	"budget_overrun_tolerance_percent": {"default": 0, "limit": "max"},
}

_op_raw("budget_overrun_tolerance_percent") := object.get(_input, ["policy", "budget_overrun_tolerance_percent"], null)

default _op_applied(_) := null

_op_applied("budget_overrun_tolerance_percent") := budget_overrun_tolerance_percent

_op_source(name) := "organization" if {
	_op_raw(name) != null
	_op_applied(name) == _op_raw(name)
} else := "not usable" if {
	_op_raw(name) != null
	_op_applied(name) == null
} else := "library default" if {
	_op_applied(name) != null
} else := "not supplied"

_op_looser(name) if {
	_op_source(name) == "organization"
	is_number(_op_spec[name].default)
	_op_spec[name].limit == "max"
	_op_applied(name) > _op_spec[name].default
}

_op_looser(name) if {
	_op_source(name) == "organization"
	is_number(_op_spec[name].default)
	_op_spec[name].limit == "min"
	_op_applied(name) < _op_spec[name].default
}

_op_notice(name) := sprintf("%s.%s is %v, looser than this library's default of %v; the organization set it", [_op_path, name, _op_applied(name), _op_spec[name].default])

_op_notice_part(name) := {"looser_than_default": true, "notice": _op_notice(name)} if {
	_op_looser(name)
} else := {"looser_than_default": false}

organization_parameters := [object.union(
	{
		"name": name,
		"path": sprintf("%s.%s", [_op_path, name]),
		"value": _op_applied(name),
		"library_default": _op_spec[name].default,
		"source": _op_source(name),
		"limit": _op_spec[name].limit,
	},
	_op_notice_part(name),
) |
	some name in sort(object.keys(_op_spec))
]

parameter_notices := [_op_notice(name) |
	some name in sort(object.keys(_op_spec))
	_op_looser(name)
]

compliance_report := {
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"framework": "FinOps Tagging & Cost Governance",
	"standard": "finops.tagging",
	"compliant": compliant,
	"violation_count": count(violations),
	"total_resources": total_resources,
	"compliant_resources": compliant_resources,
	"tagging_score": tagging_score,
	"violations": [v | some v in violations],
	"violations_by_category": {
		"missing_tags": [v | some v in violations; contains(v, "Tagging:")],
		"naming": [v | some v in violations; contains(v, "Naming:")],
		"expiry": [v | some v in violations; contains(v, "Expiry:")],
		"untagged": [v | some v in violations; contains(v, "Untagged:")],
		"classification": [v | some v in violations; contains(v, "Classification:")],
		"budget": [v | some v in violations; contains(v, "Budget:")],
	},
}
