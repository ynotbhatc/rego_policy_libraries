# AAP job policy — what variables may enter automation.
#
# extra_vars are the widest injection surface on a job. This constrains which
# keys may be set, what values they may take, and who may set them.
#
# Query paths:
#   /v1/data/aac/aap/policy/extra_vars_control
#   /v1/data/aac/aap/policy/team_extra_vars
#
# Covers PAC examples: extra_vars_allowlist, extra_vars_validation,
# team_based_extra_vars_restriction

# METADATA
# title: "AAP job policy — what variables may enter automation"
# custom:
#   class: enforcement
#   framework: enforcement_aap
#   source: aac
#   domains: [ansible, aap]
#   coverage:
#     checks: 14
#     cited: 0
#     density: gate
#     basis: role
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.8.0
package aac.aap.policy

import rego.v1

# ---------------------------------------------------------------------------
# Configuration — override via data.aac.aap.config.extra_vars
#
#   {"allowlist": ["app_version", "target_env"],
#    "denylist": ["ansible_become_password"],
#    "allow_unlisted": false,
#    "value_patterns": {"target_env": "^(dev|stage|prod)$"},
#    "forbid_secret_like_keys": true}
# ---------------------------------------------------------------------------
_ev_defaults := {
	"allowlist": [],
	"denylist": [],
	# When false, any key outside the allowlist is rejected.
	"allow_unlisted": true,
	"value_patterns": {},
	"forbid_secret_like_keys": true,
	"secret_key_pattern": "(?i)(pass|passwd|password|secret|token|api_?key|private_?key)",
}

_ev_cfg := object.union(_ev_defaults, _override) if {
	_override := data.aac.aap.config.extra_vars
	is_object(_override)
} else := _ev_defaults

# extra_vars may arrive as an object or as text. A controller accepts YAML or JSON there; YAML reads both.
_extra_vars := ev if {
	is_object(input.extra_vars)
	ev := input.extra_vars
} else := ev if {
	is_string(input.extra_vars)
	yaml.is_valid(input.extra_vars)
	ev := yaml.unmarshal(input.extra_vars)
	is_object(ev)
} else := {}

# Empty text and text that YAML reads as null (a document marker, only comments) hold no variables. Absent
# and null are refused by _ev_missing below. Anything else that did not give an object was judged by no
# rule here, so both controls refuse it.
_ev_unreadable := msg if {
	ev := object.get(input, "extra_vars", null)
	ev != null
	not is_object(ev)
	not _ev_text_readable(ev)
	msg := sprintf("extra_vars cannot be read: expected an object, or text that is a YAML or JSON mapping (got %s).", [type_name(ev)])
}

_ev_text_readable(ev) if {
	is_string(ev)
	trim_space(ev) == ""
}

_ev_text_readable(ev) if {
	is_string(ev)
	yaml.is_valid(ev)
	type_name(yaml.unmarshal(ev)) in {"object", "null"}
}

# ---------------------------------------------------------------------------
# Unreadable job context — every gate refuses (decision 2026-12-25, #7)
#
# A gate that cannot read what it decides on denies. Every gate needs the job context to be an object
# with a launch_type (a non-empty string) and a created_by that is readable: an object naming the
# launching user (created_by.username, a non-empty string) and stating whether that user is a
# superuser (created_by.is_superuser, a boolean). AAP sends created_by as null for jobs no user
# launched (schedules, callbacks, webhooks, workflow nodes, dependencies, inventory and project
# syncs; awx/main/tasks/policy.py serialises models.Job.created_by): null is readable for those
# launch types only, and a manual or relaunched job without a user is denied. Each gate adds the
# fields its own decision reads (see the gate). Defined here because this file sorts first and the
# product uploads the files of the package one at a time.
# ---------------------------------------------------------------------------
default _input_is_object := false

_input_is_object if is_object(input)

_job_problems contains "the policy input is missing or is not an object" if {
	not _input_is_object
}

_job_problems contains msg if {
	is_object(input)
	lt := object.get(input, "launch_type", null)
	not _nonempty_string(lt)
	msg := sprintf("launch_type must be a non-empty string (got %s)", [type_name(lt)])
}

_job_problems contains msg if {
	is_object(input)
	cb := object.get(input, "created_by", null)
	not is_object(cb)
	not _launched_without_user
	msg := sprintf("created_by must be an object (got %s); it may be null only for a job no user launched (launch_type %v)", [type_name(cb), sort(_userless_launch_types)])
}

# The launch types AAP records without a launching user.
_userless_launch_types := {"scheduled", "callback", "webhook", "workflow", "dependency", "sync", "scm"}

_launched_without_user if {
	"created_by" in object.keys(input)
	input.created_by == null
	input.launch_type in _userless_launch_types
}

_job_problems contains msg if {
	cb := object.get(input, "created_by", null)
	is_object(cb)
	u := object.get(cb, "username", null)
	not _nonempty_string(u)
	msg := sprintf("created_by.username must be a non-empty string (got %s)", [type_name(u)])
}

_job_problems contains msg if {
	cb := object.get(input, "created_by", null)
	is_object(cb)
	v := object.get(cb, "is_superuser", null)
	not is_boolean(v)
	msg := sprintf("created_by.is_superuser must be a boolean (got %s)", [type_name(v)])
}

# One finding per gate for the whole job context, however many fields cannot be read: the count of findings
# does not depend on which of them is unreadable.
_job_unreadable contains msg if {
	count(_job_problems) > 0
	msg := sprintf("job context cannot be read: %s.", [concat("; ", sort(_job_problems))])
}

_nonempty_string(v) if {
	is_string(v)
	trim_space(v) != ""
}

# The object at input.<key>, or the problem that it cannot be read.
_field_object_problem(key) := msg if {
	is_object(input)
	v := object.get(input, key, null)
	not is_object(v)
	msg := sprintf("%s must be an object (got %s)", [key, type_name(v)])
}

_ev_violations contains m if some m in _job_unreadable

_tev_violations contains m if some m in _job_unreadable

# extra_vars is part of every AAP job context ({} when none are set). Absent or null, the controls cannot
# tell "no variables" from "not sent", so both refuse.
_ev_missing := msg if {
	is_object(input)
	object.get(input, "extra_vars", null) == null
	msg := "extra_vars cannot be read: the field is absent or null (send {} when the job sets no variables)."
}

_ev_violations contains _ev_missing

_tev_violations contains _ev_missing

_ev_violations contains _ev_unreadable

_tev_violations contains _ev_unreadable

_ev_keys := {lower(k) | some k, _ in _extra_vars}

_ev_allowlist := {lower(k) | some k in _ev_cfg.allowlist}

_ev_denylist := {lower(k) | some k in _ev_cfg.denylist}

# --- explicit denylist -----------------------------------------------------
_ev_violations contains msg if {
	some k in _ev_keys
	k in _ev_denylist
	msg := sprintf("extra_var '%s' is explicitly denied.", [k])
}

# --- allowlist enforcement -------------------------------------------------
# allow_unlisted and unbound_teams_allowed relax a gate, so only the boolean true relaxes it. Any other
# value (the string "false", null, 0) keeps the gate on and is itself a violation that names the bad
# setting: the operator meant something, and silence would hide the typo (audit 2026-11-29 sweep:
# `not "false"` is false, so the string "false" used to turn the gate OFF).
_ev_config_invalid(name, v) := sprintf(
	"config invalid: data.aac.aap.config.%s must be a boolean (got %s %v); the gate is enforced until the configuration is fixed.",
	[name, type_name(v), v],
)

_ev_violations contains msg if {
	count(_ev_allowlist) > 0
	count(_ev_keys) > 0
	not is_boolean(_ev_cfg.allow_unlisted)
	msg := _ev_config_invalid("extra_vars.allow_unlisted", _ev_cfg.allow_unlisted)
}

_ev_violations contains msg if {
	not _ev_cfg.allow_unlisted == true
	count(_ev_allowlist) > 0
	some k in _ev_keys
	not k in _ev_allowlist
	msg := sprintf(
		"extra_var '%s' is not in the approved allowlist %v.",
		[k, _ev_cfg.allowlist],
	)
}

# --- secret-shaped keys ----------------------------------------------------
_ev_violations contains msg if {
	_ev_cfg.forbid_secret_like_keys
	some k in _ev_keys
	regex.match(_ev_cfg.secret_key_pattern, k)
	msg := sprintf(
		"extra_var '%s' looks like a secret — pass it through a credential or Ansible Vault, not extra_vars.",
		[k],
	)
}

# --- value validation ------------------------------------------------------
_ev_violations contains msg if {
	some key, pattern in _ev_cfg.value_patterns
	some k, v in _extra_vars
	lower(k) == lower(key)
	sv := _as_string(v)
	not regex.match(pattern, sv)
	msg := sprintf(
		"extra_var '%s' value '%s' does not match the required format %s.",
		[k, sv, pattern],
	)
}

_as_string(v) := v if is_string(v)

_as_string(v) := sprintf("%v", [v]) if not is_string(v)

extra_vars_control := {
	"allowed": count(_ev_violations) == 0,
	"violations": [v | some v in _ev_violations],
}

# ---------------------------------------------------------------------------
# Team-scoped extra_vars — override via data.aac.aap.config.team_extra_vars
#
#   {"teams": {"app-team": ["app_version"], "dba": ["db_schema_version"]},
#    "unbound_teams_allowed": false}
#
# A user may only set keys permitted to at least one of their teams.
# ---------------------------------------------------------------------------
_tev_defaults := {"teams": {}, "unbound_teams_allowed": true}

_tev_cfg := object.union(_tev_defaults, _override) if {
	_override := data.aac.aap.config.team_extra_vars
	is_object(_override)
} else := _tev_defaults

# Team objects and bare names both accepted. Same rule as _aap_team_name in
# owner_scope.rego, defined here as well because the product uploads one file at a
# time and this file sorts before owner_scope.rego; a module may only call what it
# (or an already-loaded package) defines (scripts/check_per_file_load.py).
_ev_team_name(t) := lower(t) if is_string(t)

_ev_team_name(t) := lower(t.name) if {
	is_object(t)
	is_string(t.name)
}

_user_teams := {_ev_team_name(t) | some t in object.get(input, ["created_by", "teams"], [])}

_team_permitted := {lower(k) |
	some team in _user_teams
	some k in object.get(_tev_cfg.teams, team, [])
}

_has_team_binding if {
	some team in _user_teams
	object.get(_tev_cfg.teams, team, null) != null
}

_tev_violations contains msg if {
	count(_extra_vars) > 0
	_has_team_binding
	some k in _ev_keys
	not k in _team_permitted
	msg := sprintf(
		"extra_var '%s' is not permitted for teams %v (permitted: %v).",
		[k, _user_teams, _team_permitted],
	)
}

_tev_violations contains msg if {
	count(_extra_vars) > 0
	not _has_team_binding
	not is_boolean(_tev_cfg.unbound_teams_allowed)
	msg := _ev_config_invalid("team_extra_vars.unbound_teams_allowed", _tev_cfg.unbound_teams_allowed)
}

_tev_violations contains msg if {
	count(_extra_vars) > 0
	not _has_team_binding
	not _tev_cfg.unbound_teams_allowed == true
	msg := sprintf(
		"User's teams %v have no extra_vars binding and unbound use is disabled.",
		[_user_teams],
	)
}

team_extra_vars := {
	"allowed": count(_tev_violations) == 0,
	"violations": [v | some v in _tev_violations],
}
