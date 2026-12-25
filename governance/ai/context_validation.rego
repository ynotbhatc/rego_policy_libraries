# AI Governance - Context Validation Policy
# Validates the context in which AI actions are being executed
#
# Context Checks:
#   - Environment restrictions (prod, staging, dev)
#   - Time-based restrictions (maintenance windows)
#   - Scope limitations (specific hosts, inventories)
#   - Rate limiting

# METADATA
# title: "AI Governance - Context Validation Policy"
# custom:
#   class: governance
#   framework: ai
#   source: aac
#   domains: [ai]
#   coverage:
#     checks: 0
#     cited: 0
#     density: gate
#     basis: role
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.4.2
package ai_governance.context

import rego.v1

# Environment risk levels
environment_risk := {
	"production": "high",
	"staging": "medium",
	"development": "low",
	"test": "low",
	"sandbox": "low",
}

# Default: context invalid if not explicitly valid
default context_valid := false

# Context is valid if all checks pass
context_valid if {
	environment_allowed
	within_time_window
	scope_valid
	rate_limit_ok
	not operation_blocked
}

# Environment checks
default environment_allowed := false

environment_allowed if {
	input.context.environment
	env_risk := environment_risk[input.context.environment]
	env_risk != ""

	# Non-production environments allow all AI operations
	input.context.environment != "production"
}

environment_allowed if {
	input.context.environment == "production"

	# Production requires explicit production_access flag
	input.ai_system.production_access == true
}

# Time window checks (for maintenance operations)
# Fail closed: if a maintenance window is required but not active, neither clause
# fires and the rule is false (denied). A `default := true` here would fail OPEN —
# a required-but-inactive window would fall back to true and never be enforced.
default within_time_window := false

within_time_window if {
	not input.context.require_maintenance_window
}

within_time_window if {
	input.context.require_maintenance_window
	input.context.maintenance_window_active == true
}

# Scope validation
# Fail closed: if a scope_limit is declared but the target host count exceeds it
# (or target_hosts is absent), neither clause fires and the rule is false. A
# `default := true` would fail OPEN — an over-limit scope would fall back to true.
default scope_valid := false

scope_valid if {
	_no_limit("scope_limit")
}

scope_valid if {
	# is_number: a string limit ("10") sorts above every number in Rego, so an unguarded <= passed any host count
	is_number(input.context.scope_limit)
	is_array(input.context.target_hosts)
	count(input.context.target_hosts) <= input.context.scope_limit
}

# The limit is opt-in: no limit was set only when the key is absent. false, null or a text is a limit that cannot be read.
_no_limit(key) if {
	is_object(input.context)
	not key in object.keys(input.context)
}

# Rate limiting
# Fail closed: if a rate_limit is declared but actions_in_window meets or exceeds
# it (or actions_in_window is absent), neither clause fires and the rule is false.
# A `default := true` would fail OPEN — an over-limit rate would fall back to true.
default rate_limit_ok := false

rate_limit_ok if {
	_no_limit("rate_limit")
}

rate_limit_ok if {
	# is_number: a string limit ("20") sorts above every number in Rego, so an unguarded < passed any rate
	is_number(input.context.rate_limit)
	is_number(input.context.actions_in_window)
	input.context.actions_in_window >= 0
	input.context.actions_in_window < input.context.rate_limit
}

# Blocked operations check
default operation_blocked := false

# The names are compared without letter case, blanks and hyphens. A list that is not a list, or an entry that is not a
# text, may hold the action: the operation is blocked.
operation_blocked if {
	some blocked in input.context.blocked_operations
	_name(blocked) == _name(input.action)
}

operation_blocked if {
	"blocked_operations" in object.keys(input.context)
	not _blocked_readable
}

_blocked_readable if {
	is_array(input.context.blocked_operations)
	every blocked in input.context.blocked_operations {
		_name(blocked) != ""
	}
}

_name(v) := replace(replace(lower(trim_space(v)), " ", "_"), "-", "_") if is_string(v)

# Context validation report
context_report := {
	"environment": object.get(input, ["context", "environment"], "unknown"),
	"environment_risk": object.get(environment_risk, object.get(input, ["context", "environment"], ""), "unknown"),
	"environment_allowed": environment_allowed,
	"within_time_window": within_time_window,
	"scope_valid": scope_valid,
	"rate_limit_ok": rate_limit_ok,
	"context_valid": context_valid,
	"operation_blocked": operation_blocked,
}
