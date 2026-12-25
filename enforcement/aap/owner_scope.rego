# AAP job policy — who may automate what.
#
# Binds launching users (and their teams) to the inventories and environments
# they are permitted to target, and constrains privileged launches.
#
# Query paths:
#   /v1/data/aac/aap/policy/owner_scope           — owner -> inventory/environment
#   /v1/data/aac/aap/policy/superuser_restriction  — deny superuser launches
#   /v1/data/aac/aap/policy/credential_scope       — credential/inventory coherence
#
# Covers PAC examples: restrict_inv_use_to_org, superuser_allowed_false,
# mismatch_prefix_allowed_false, global_credential_allowed_false

# Package-level METADATA for aac.aap.policy is declared in enforcement/aap/extra_vars_control.rego (OPA allows one per package).
package aac.aap.policy

import rego.v1

# ---------------------------------------------------------------------------
# Configuration — override via data.aac.aap.config.owner_scope
#
#   {"bindings": {"alice": ["prod-*", "stage-*"], "bob": ["dev-*"]},
#    "team_bindings": {"platform-sre": ["*"]},
#    "unbound_users_allowed": false,
#    "enforce_org_match": true}
# ---------------------------------------------------------------------------
_os_defaults := {
	"bindings": {},
	"team_bindings": {},
	# When false, a user with no binding cannot launch anything.
	"unbound_users_allowed": true,
	# Require the inventory's organization to match the job template's.
	"enforce_org_match": true,
}

_os_cfg := object.union(_os_defaults, _override) if {
	_override := data.aac.aap.config.owner_scope
	is_object(_override)
} else := _os_defaults

_username := lower(object.get(input, ["created_by", "username"], ""))

_inv_name := lower(object.get(input, ["inventory", "name"], ""))

_teams := {_aap_team_name(t) | some t in object.get(input, ["created_by", "teams"], [])}

# AAP 2.7 sends each team as an object — created_by.teams is
# [{"id": 3, "name": "app-team"}], built by awx/main/tasks/policy.py
# (_TeamSerializer, fields id and name). A bare string is still accepted, so
# hand-written inputs keep working. Before this, lower() on the object was a
# type error, the element dropped out of the comprehension, and every
# team-scoped rule silently never matched.
_aap_team_name(t) := lower(t) if is_string(t)

_aap_team_name(t) := lower(t.name) if {
	is_object(t)
	is_string(t.name)
}

# Patterns this launcher is permitted to target, from user and team bindings.
_allowed_patterns := patterns if {
	user_pats := object.get(_os_cfg.bindings, _username, [])
	team_pats := [p |
		some team in _teams
		some p in object.get(_os_cfg.team_bindings, team, [])
	]
	patterns := array.concat(user_pats, team_pats)
}

_has_binding if {
	count(_allowed_patterns) > 0
}

_matches_any if {
	some pattern in _allowed_patterns
	glob.match(lower(pattern), [], _inv_name)
}

_os_violations contains msg if {
	_inv_name != ""
	_has_binding
	not _matches_any
	msg := sprintf(
		"User '%s' is not permitted to target inventory '%s' (permitted: %v).",
		[_username, _inv_name, _allowed_patterns],
	)
}

# unbound_users_allowed relaxes the gate, so only the boolean true relaxes it. Any other value (the
# string "false", null, 0) keeps the gate on and is itself a violation naming the bad setting (audit
# 2026-11-29 sweep: `not "false"` is false, so the string "false" used to turn the gate OFF).
_os_violations contains msg if {
	_inv_name != ""
	not _has_binding
	v := _os_cfg.unbound_users_allowed
	not is_boolean(v)
	msg := sprintf(
		"config invalid: data.aac.aap.config.owner_scope.unbound_users_allowed must be a boolean (got %s %v); the gate is enforced until the configuration is fixed.",
		[type_name(v), v],
	)
}

_os_violations contains msg if {
	_inv_name != ""
	not _has_binding
	not _os_cfg.unbound_users_allowed == true
	msg := sprintf(
		"User '%s' has no inventory binding and unbound launches are disabled.",
		[_username],
	)
}

# Inventory must belong to the same organization as the job template.
_jt_org := object.get(input, ["job_template", "organization"], null)

_inv_org := object.get(input, ["inventory", "organization"], null)

_os_violations contains msg if {
	_os_cfg.enforce_org_match
	is_number(_jt_org)
	is_number(_inv_org)
	_jt_org != _inv_org
	msg := sprintf(
		"Inventory organization (%d) does not match the job template's organization (%d).",
		[_inv_org, _jt_org],
	)
}

# One finding for everything this gate cannot read: the job context and its own subject.
_os_violations contains msg if {
	probs := _job_problems | _os_input_problems
	count(probs) > 0
	msg := sprintf("job context cannot be read: %s.", [concat("; ", sort(probs))])
}

# The inventory and the job template are what this gate decides on: each an object with a non-empty name. AAP 2.7 sends neither organization (see tests/test_aap27_real_input.rego), so an absent
# organization is the product's shape and the org match is not evaluated; an organization that is sent
# must be a number.
_os_input_problems contains msg if {
	is_object(input)
	v := object.get(input, "inventory", null)
	not is_object(v)
	msg := sprintf("inventory must be an object (got %s)", [type_name(v)])
}

_os_input_problems contains msg if {
	is_object(input)
	v := object.get(input, "job_template", null)
	not is_object(v)
	msg := sprintf("job_template must be an object (got %s)", [type_name(v)])
}

_os_input_problems contains msg if {
	some key in ["inventory", "job_template"]
	o := object.get(input, key, null)
	is_object(o)
	n := object.get(o, "name", null)
	not _nonempty_string(n)
	msg := sprintf("%s.name must be a non-empty string (got %s)", [key, type_name(n)])
}

_os_input_problems contains msg if {
	some key in ["inventory", "job_template"]
	o := object.get(input, key, null)
	is_object(o)
	"organization" in object.keys(o)
	org := o.organization
	not is_number(org)
	msg := sprintf("%s.organization must be a number (got %s)", [key, type_name(org)])
}

owner_scope := {
	"allowed": count(_os_violations) == 0,
	"violations": [v | some v in _os_violations],
}

# ---------------------------------------------------------------------------
# Superuser restriction — override via data.aac.aap.config.superuser
#
#   {"deny": true, "exempt_users": ["break-glass-svc"]}
# ---------------------------------------------------------------------------
_su_defaults := {"deny": true, "exempt_users": []}

_su_cfg := object.union(_su_defaults, _override) if {
	_override := data.aac.aap.config.superuser
	is_object(_override)
} else := _su_defaults

_su_exempt if {
	some u in _su_cfg.exempt_users
	lower(u) == _username
}

_su_violations contains msg if {
	_su_cfg.deny
	object.get(input, ["created_by", "is_superuser"], false) == true
	not _su_exempt
	msg := sprintf(
		"Superuser '%s' may not launch automation directly — use a scoped service account so the action is attributable.",
		[_username],
	)
}

_su_violations contains m if some m in _job_unreadable

superuser_restriction := {
	"allowed": count(_su_violations) == 0,
	"violations": [v | some v in _su_violations],
}

# ---------------------------------------------------------------------------
# Credential scope — override via data.aac.aap.config.credential_scope
#
#   {"deny_global_credentials": true,
#    "require_prefix_match": true,
#    "prefix_separator": "-"}
#
# require_prefix_match guards the classic mistake of pointing a production
# credential at a development inventory (or vice versa) by comparing the
# leading token of each name.
# ---------------------------------------------------------------------------
_cs_defaults := {
	"deny_global_credentials": true,
	"require_prefix_match": true,
	"prefix_separator": "-",
	"exempt_credentials": [],
}

_cs_cfg := object.union(_cs_defaults, _override) if {
	_override := data.aac.aap.config.credential_scope
	is_object(_override)
} else := _cs_defaults

_credentials := object.get(input, "credentials", [])

_cred_exempt(name) if {
	some e in _cs_cfg.exempt_credentials
	lower(e) == lower(name)
}

# A credential with no owning organization is global.
_cs_violations contains msg if {
	_cs_cfg.deny_global_credentials
	some cred in _credentials
	cred.organization == null

	# managed exempts Red Hat-managed credentials; only the boolean true exempts one.
	not cred.managed == true
	not _cred_exempt(cred.name)
	msg := sprintf(
		"Credential '%s' is global (no owning organization) — scope it to an organization before use.",
		[cred.name],
	)
}

_prefix(name) := p if {
	parts := split(lower(name), _cs_cfg.prefix_separator)
	p := parts[0]
}

_cs_violations contains msg if {
	_cs_cfg.require_prefix_match
	_inv_name != ""
	some cred in _credentials
	not _cred_exempt(cred.name)
	cp := _prefix(cred.name)
	ip := _prefix(_inv_name)
	cp != ip
	msg := sprintf(
		"Credential '%s' (prefix '%s') does not match inventory '%s' (prefix '%s') — likely an environment mismatch.",
		[cred.name, cp, _inv_name, ip],
	)
}

# One finding for everything this gate cannot read: the job context and its own subject.
_cs_violations contains msg if {
	probs := _job_problems | _cs_input_problems
	count(probs) > 0
	msg := sprintf("job context cannot be read: %s.", [concat("; ", sort(probs))])
}

# The credentials and the inventory are what this gate decides on: credentials a list (empty when the
# job uses none) of objects, each with a non-empty name and an organization that is a number, an object
# with a numeric id (AAP 2.7) or null (a global credential); the inventory an object with a non-empty name.
_cs_input_problems contains msg if {
	is_object(input)
	c := object.get(input, "credentials", null)
	not is_array(c)
	msg := sprintf("credentials must be a list (got %s)", [type_name(c)])
}

_cs_input_problems contains msg if {
	some i, cred in object.get(input, "credentials", [])
	not _credential_readable(cred)
	msg := sprintf("credentials[%d] must be an object with a non-empty name and an organization that is a number, an object with a numeric id, or null", [i])
}

_credential_readable(cred) if {
	is_object(cred)
	_nonempty_string(object.get(cred, "name", null))
	"organization" in object.keys(cred)
	_org_number_or_null(cred.organization)
}

_org_number_or_null(o) if is_number(o)

_org_number_or_null(null)

# AAP 2.7 sends a credential's organization as {"id": 3, "name": ...}.
_org_number_or_null(o) if is_number(object.get(o, "id", null))

_cs_input_problems contains msg if {
	is_object(input)
	v := object.get(input, "inventory", null)
	not is_object(v)
	msg := sprintf("inventory must be an object (got %s)", [type_name(v)])
}

_cs_input_problems contains msg if {
	inv := object.get(input, "inventory", null)
	is_object(inv)
	n := object.get(inv, "name", null)
	not _nonempty_string(n)
	msg := sprintf("inventory.name must be a non-empty string (got %s)", [type_name(n)])
}

credential_scope := {
	"allowed": count(_cs_violations) == 0,
	"violations": [v | some v in _cs_violations],
}
