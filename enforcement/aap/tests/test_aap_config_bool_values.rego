package aac.aap.policy_config_bool_test

import data.aac.aap.policy
import rego.v1

# Audit 2026-11-29 sweep: allow_unlisted, unbound_teams_allowed and unbound_users_allowed relax a
# gate, and the gate read `not cfg.x`, so the string "false" turned the gate OFF. Only the boolean
# true relaxes a gate now; any other value keeps it on and is named as invalid configuration.
# A credential's `managed` flag exempts it from the global-credential rule only as boolean true.

_input := {
	"launch_type": "manual",
	"created_by": {"id": 7, "username": "alice", "is_superuser": false, "teams": ["app-team"]},
	"credentials": [{"id": 5, "name": "prod-ssh", "organization": 1, "managed": false, "kind": "ssh"}],
	"inventory": {"id": 2, "name": "prod-web", "organization": 1},
	"job_template": {"id": 9, "name": "PROD-web - Deploy", "organization": 1},
	"extra_vars": {"app_version": "2.1.4", "debug_level": "3"},
}

invalid_values := ["false", "true", 1, 0, null]

has_invalid(r, setting) if {
	some v in r.violations
	startswith(v, sprintf("config invalid: data.aac.aap.config.%s must be a boolean", [setting]))
}

# ── extra_vars.allow_unlisted ──────────────────────────────────────────

test_allow_unlisted_true_relaxes_the_allowlist if {
	r := policy.extra_vars_control with input as _input
		with data.aac.aap.config as {"extra_vars": {"allowlist": ["app_version"], "allow_unlisted": true}}
	r.allowed
}

test_allow_unlisted_false_enforces_the_allowlist if {
	r := policy.extra_vars_control with input as _input
		with data.aac.aap.config as {"extra_vars": {"allowlist": ["app_version"], "allow_unlisted": false}}
	not r.allowed
	not has_invalid(r, "extra_vars.allow_unlisted")
}

test_allow_unlisted_non_boolean_fails_closed if {
	every v in invalid_values {
		r := policy.extra_vars_control with input as _input
			with data.aac.aap.config as {"extra_vars": {"allowlist": ["app_version"], "allow_unlisted": v}}
		not r.allowed
		has_invalid(r, "extra_vars.allow_unlisted")
		"extra_var 'debug_level' is not in the approved allowlist [\"app_version\"]." in r.violations
	}
}

test_allow_unlisted_default_is_unchanged if {
	r := policy.extra_vars_control with input as _input
		with data.aac.aap.config as {"extra_vars": {"allowlist": ["app_version"]}}
	r.allowed
}

# ── team_extra_vars.unbound_teams_allowed ──────────────────────────────

test_unbound_teams_true_relaxes if {
	r := policy.team_extra_vars with input as _input
		with data.aac.aap.config as {"team_extra_vars": {"teams": {"dba": ["db"]}, "unbound_teams_allowed": true}}
	r.allowed
}

test_unbound_teams_false_blocks if {
	r := policy.team_extra_vars with input as _input
		with data.aac.aap.config as {"team_extra_vars": {"teams": {"dba": ["db"]}, "unbound_teams_allowed": false}}
	not r.allowed
	not has_invalid(r, "team_extra_vars.unbound_teams_allowed")
}

test_unbound_teams_non_boolean_fails_closed if {
	every v in invalid_values {
		r := policy.team_extra_vars with input as _input
			with data.aac.aap.config as {"team_extra_vars": {"teams": {"dba": ["db"]}, "unbound_teams_allowed": v}}
		not r.allowed
		has_invalid(r, "team_extra_vars.unbound_teams_allowed")
	}
}

# ── owner_scope.unbound_users_allowed ──────────────────────────────────

test_unbound_users_true_relaxes if {
	r := policy.owner_scope with input as _input
		with data.aac.aap.config as {"owner_scope": {"unbound_users_allowed": true}}
	r.allowed
}

test_unbound_users_false_blocks if {
	r := policy.owner_scope with input as _input
		with data.aac.aap.config as {"owner_scope": {"unbound_users_allowed": false}}
	not r.allowed
	not has_invalid(r, "owner_scope.unbound_users_allowed")
}

test_unbound_users_non_boolean_fails_closed if {
	every v in invalid_values {
		r := policy.owner_scope with input as _input
			with data.aac.aap.config as {"owner_scope": {"unbound_users_allowed": v}}
		not r.allowed
		has_invalid(r, "owner_scope.unbound_users_allowed")
	}
}

test_bound_user_unaffected_by_invalid_switch if {
	r := policy.owner_scope with input as _input
		with data.aac.aap.config as {"owner_scope": {"bindings": {"alice": ["prod-*"]}, "unbound_users_allowed": "false"}}
	r.allowed
}

# ── credential_scope managed flag ──────────────────────────────────────

test_global_credential_exempt_only_when_managed_true if {
	ok := policy.credential_scope with input as object.union(_input, {"credentials": [{"name": "prod-ssh", "organization": null, "managed": true}]})
	ok.allowed
	every v in array.concat(invalid_values, [false]) {
		r := policy.credential_scope with input as object.union(_input, {"credentials": [{"name": "prod-ssh", "organization": null, "managed": v}]})
		not r.allowed
	}
	r := policy.credential_scope with input as object.union(_input, {"credentials": [{"name": "prod-ssh", "organization": null}]})
	not r.allowed
}
