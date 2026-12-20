# METADATA
# title: "CMMC 2.0 — Domain 3.5: Identification & Authentication"
# custom:
#   class: compliance
#   framework: cmmc
#   source: dod
#   domains: [us-federal, defense]
#   coverage:
#     checks: 59
#     cited: 15
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package cmmc.identification_authentication

import rego.v1

# Organisation-defined parameters. Where NIST SP 800-171 R2 leaves a period,
# frequency or count to the organisation ("a defined period", "periodically",
# "a specified number"; NIST SP 800-171A objectives "... is defined"), the
# organisation's value is read from input.org_defined.<name> and the observed
# value is compared with it. Either one missing, or not a number, is a finding.
# is_number guards every comparison: OPA orders null below numbers and strings
# above them.
# An organisation-defined value of zero or less is not a period, frequency or
# count: it would make an "at least" check pass on anything and stands for
# "never" or "no limit" on most platforms, so it is treated as not supplied.
_odp(name) := v if {
	v := input.org_defined[name]
	is_number(v)
	v > 0
}

_actual(path) := v if {
	v := object.get(_facts, path, null)
	is_number(v)
}

# _at_most is for intervals, timeouts and inactivity periods: an observed value
# of zero or less means "never" or "disabled" and does not pass.
# _elapsed_at_most is for time already elapsed (days since a review, days taken
# to remediate), where zero is a real value and only a negative one is refused.
_at_most(path, name) if {
	_actual(path) > 0
	_actual(path) <= _odp(name)
}

_elapsed_at_most(path, name) if {
	_actual(path) >= 0
	_actual(path) <= _odp(name)
}

_at_least(path, name) if _actual(path) >= _odp(name)

# 32 CFR 170.14(d): "periodically" means an organisation-defined interval of no
# more than one year.
_periodic_ok(name) if _odp(name) <= 365

# =============================================================================
# CMMC 2.0 — Domain 3.5: Identification & Authentication
# NIST SP 800-171 Rev 2 — 11 Practices
# =============================================================================

# 3.5.1 — Identify system users, processes, and devices. (L1)
default compliant_3_5_1 := false

compliant_3_5_1 if {
	input.identity.unique_user_accounts == true
	input.identity.shared_accounts_documented == true
	input.identity.service_accounts_identified == true
}

violation_3_5_1 contains msg if {
	not input.identity.unique_user_accounts == true
	finding := "3.5.1: System users do not have unique identifiers"
	msg := concat("", [finding, _ev_input("identity.unique_user_accounts")])
}

violation_3_5_1 contains msg if {
	not input.identity.service_accounts_identified == true
	finding := "3.5.1: System processes and service accounts are not identified"
	msg := concat("", [finding, _ev_input("identity.service_accounts_identified")])
}

# 3.5.2 — Authenticate the identities of users, processes, or devices before
#          allowing access. (L1)
default compliant_3_5_2 := false

compliant_3_5_2 if {
	input.identity.authentication_required == true
}

violation_3_5_2 contains msg if {
	not input.identity.authentication_required == true
	finding := "3.5.2: Authentication is not required before granting system access"
	msg := concat("", [finding, _ev_input("identity.authentication_required")])
}

# 3.5.3 — Use multifactor authentication for local and network access to
#          privileged accounts. (L2)
default compliant_3_5_3 := false

compliant_3_5_3 if {
	input.identity.mfa_privileged_accounts == true
	input.identity.mfa_network_access == true
}

violation_3_5_3 contains msg if {
	not input.identity.mfa_privileged_accounts == true
	finding := "3.5.3: MFA is not enforced for privileged account access"
	msg := concat("", [finding, _ev_input("identity.mfa_privileged_accounts")])
}

violation_3_5_3 contains msg if {
	not input.identity.mfa_network_access == true
	finding := "3.5.3: MFA is not enforced for network access to privileged accounts"
	msg := concat("", [finding, _ev_input("identity.mfa_network_access")])
}

# 3.5.4 — Employ replay-resistant authentication mechanisms for network access
#          to privileged and non-privileged accounts. (L2)
default compliant_3_5_4 := false

compliant_3_5_4 if {
	input.identity.replay_resistant_auth == true
	input.identity.kerberos_or_pki == true
}

violation_3_5_4 contains msg if {
	not input.identity.replay_resistant_auth == true
	finding := "3.5.4: Replay-resistant authentication is not implemented for network access"
	msg := concat("", [finding, _ev_input("identity.replay_resistant_auth")])
}

# 3.5.5 — Prevent reuse of identifiers for a defined period. (L2)
#          The period is organisation-defined (NIST SP 800-171A 3.5.5[a]). The
#          inactivity check that sat here belongs to 3.5.6 and is decided there.
default compliant_3_5_5 := false

compliant_3_5_5 if {
	input.identity.automated_account_management == true
	_at_least(["identity", "identifier_reuse_prevented_days"], "identifier_reuse_period_days")
}

violation_3_5_5 contains msg if {
	not input.identity.automated_account_management == true
	finding := "3.5.5: No automated tool enforcing account management policies"
	msg := concat("", [finding, _ev_input("identity.automated_account_management")])
}

violation_3_5_5 contains "3.5.5: evidence missing - input.org_defined.identifier_reuse_period_days (organisation-defined value, NIST SP 800-171A 3.5.5[a]) not supplied or not a number above zero" if {
	not _odp("identifier_reuse_period_days")
}

violation_3_5_5 contains "3.5.5: evidence missing - input.identity.identifier_reuse_prevented_days not collected or not a number" if {
	not _actual(["identity", "identifier_reuse_prevented_days"])
}

violation_3_5_5 contains msg if {
	_actual(["identity", "identifier_reuse_prevented_days"]) < _odp("identifier_reuse_period_days")
	msg := sprintf("3.5.5: identifiers can be reused after %v days, sooner than the organisation-defined period of %v days", [_actual(["identity", "identifier_reuse_prevented_days"]), _odp("identifier_reuse_period_days")])
}

# 3.5.6 — Manage system identifiers by disabling the user identifier after a
#          defined inactivity period. (L2)
default compliant_3_5_6 := false

compliant_3_5_6 if {
	input.identity.identifier_management_policy == true
	_at_most(["identity", "inactive_account_disable_days"], "identifier_inactivity_days")
	input.identity.terminated_accounts_disabled_immediately == true
}

violation_3_5_6 contains msg if {
	not input.identity.identifier_management_policy == true
	finding := "3.5.6: No policy for managing and disabling inactive system identifiers"
	msg := concat("", [finding, _ev_input("identity.identifier_management_policy")])
}

violation_3_5_6 contains msg if {
	not input.identity.terminated_accounts_disabled_immediately == true
	finding := "3.5.6: Terminated user accounts are not disabled immediately upon separation"
	msg := concat("", [finding, _ev_input("identity.terminated_accounts_disabled_immediately")])
}

violation_3_5_6 contains "3.5.6: evidence missing - input.org_defined.identifier_inactivity_days (organisation-defined value, NIST SP 800-171A 3.5.6[a]) not supplied or not a number above zero" if {
	not _odp("identifier_inactivity_days")
}

violation_3_5_6 contains "3.5.6: evidence missing - input.identity.inactive_account_disable_days not collected or not a number" if {
	not _actual(["identity", "inactive_account_disable_days"])
}

violation_3_5_6 contains msg if {
	_actual(["identity", "inactive_account_disable_days"]) <= 0
	msg := sprintf("3.5.6: input.identity.inactive_account_disable_days is %v; zero or less means never or disabled, not a period, and does not pass", [_actual(["identity", "inactive_account_disable_days"])])
}

violation_3_5_6 contains msg if {
	_actual(["identity", "inactive_account_disable_days"]) > _odp("identifier_inactivity_days")
	msg := sprintf("3.5.6: identifiers disabled after %v days of inactivity, beyond the organisation-defined period of %v days", [_actual(["identity", "inactive_account_disable_days"]), _odp("identifier_inactivity_days")])
}

# 3.5.7 — Enforce a minimum password complexity and change when new passwords
#          are created. (L2)
default compliant_3_5_7 := false

compliant_3_5_7 if {
	_at_least(["identity", "password_min_length"], "password_min_length")
	input.identity.password_complexity_uppercase == true
	input.identity.password_complexity_lowercase == true
	input.identity.password_complexity_numbers == true
	input.identity.password_complexity_special == true
}

violation_3_5_7 contains "3.5.7: evidence missing - input.org_defined.password_min_length (organisation-defined value, NIST SP 800-171A 3.5.7[a]) not supplied or not a number above zero" if {
	not _odp("password_min_length")
}

violation_3_5_7 contains "3.5.7: evidence missing - input.identity.password_min_length not collected or not a number" if {
	not _actual(["identity", "password_min_length"])
}

violation_3_5_7 contains msg if {
	_actual(["identity", "password_min_length"]) < _odp("password_min_length")
	msg := sprintf("3.5.7: minimum password length %v is below the organisation-defined %v", [_actual(["identity", "password_min_length"]), _odp("password_min_length")])
}

violation_3_5_7 contains msg if {
	not input.identity.password_complexity_uppercase == true
	finding := "3.5.7: Password policy does not require uppercase characters"
	msg := concat("", [finding, _ev_input("identity.password_complexity_uppercase")])
}

violation_3_5_7 contains msg if {
	not input.identity.password_complexity_numbers == true
	finding := "3.5.7: Password policy does not require numeric characters"
	msg := concat("", [finding, _ev_input("identity.password_complexity_numbers")])
}

violation_3_5_7 contains msg if {
	not input.identity.password_complexity_special == true
	finding := "3.5.7: Password policy does not require special characters"
	msg := concat("", [finding, _ev_input("identity.password_complexity_special")])
}

# 3.5.8 — Prohibit password reuse for a specified number of generations. (L2)
default compliant_3_5_8 := false

compliant_3_5_8 if {
	_at_least(["identity", "password_history_count"], "password_history_generations")
}

violation_3_5_8 contains "3.5.8: evidence missing - input.org_defined.password_history_generations (organisation-defined value, NIST SP 800-171A 3.5.8[a]) not supplied or not a number above zero" if {
	not _odp("password_history_generations")
}

violation_3_5_8 contains "3.5.8: evidence missing - input.identity.password_history_count not collected or not a number" if {
	not _actual(["identity", "password_history_count"])
}

violation_3_5_8 contains msg if {
	_actual(["identity", "password_history_count"]) < _odp("password_history_generations")
	msg := sprintf("3.5.8: password reuse prohibited for %v generations, fewer than the organisation-specified %v", [_actual(["identity", "password_history_count"]), _odp("password_history_generations")])
}

# 3.5.9 — Allow temporary password use with an immediate change requirement. (L2)
#          R2 3.5.9 requires the immediate change; it sets no expiry for a
#          temporary password, so the former 24-hour expiry limit is removed.
default compliant_3_5_9 := false

compliant_3_5_9 if {
	input.identity.temp_password_change_on_first_login == true
}

violation_3_5_9 contains msg if {
	not input.identity.temp_password_change_on_first_login == true
	finding := "3.5.9: Temporary passwords do not require immediate change on first use"
	msg := concat("", [finding, _ev_input("identity.temp_password_change_on_first_login")])
}

# 3.5.10 — Store and transmit only cryptographically protected passwords. (L2)
default compliant_3_5_10 := false

# The name of the hash without letter case and punctuation: "MD5", "SHA-1" and "sha_1" are md5 and sha1.
_hash := regex.replace(lower(input.identity.hash_algorithm), `[^a-z0-9]`, "") if is_string(input.identity.hash_algorithm)

_hash_named if not _hash in {"", "true", "false", "yes", "no", "null", "none"}

violation_3_5_10 contains "3.5.10: evidence missing - input.identity.hash_algorithm does not name the password hash" if {
	not _hash_named
}

compliant_3_5_10 if {
	input.identity.passwords_hashed == true
	_hash_named
	not _hash in {"md5", "sha1"}
	input.identity.passwords_transmitted_encrypted == true
}

violation_3_5_10 contains msg if {
	not input.identity.passwords_hashed == true
	finding := "3.5.10: Passwords are not stored using cryptographic hashing"
	msg := concat("", [finding, _ev_input("identity.passwords_hashed")])
}

violation_3_5_10 contains msg if {
	_hash == "md5"
	msg := "3.5.10: Passwords are hashed with MD5 — must use SHA-256 or stronger"
}

violation_3_5_10 contains msg if {
	_hash == "sha1"
	msg := "3.5.10: Passwords are hashed with SHA-1 — must use SHA-256 or stronger"
}

violation_3_5_10 contains msg if {
	not input.identity.passwords_transmitted_encrypted == true
	finding := "3.5.10: Passwords are transmitted without encryption"
	msg := concat("", [finding, _ev_input("identity.passwords_transmitted_encrypted")])
}

# 3.5.11 — Obscure feedback of authentication information during the
#           authentication process. (L2)
default compliant_3_5_11 := false

compliant_3_5_11 if {
	input.identity.password_masking_enabled == true
	input.identity.failed_login_no_detail == true
}

violation_3_5_11 contains msg if {
	not input.identity.password_masking_enabled == true
	finding := "3.5.11: Authentication feedback (password echo) is not obscured"
	msg := concat("", [finding, _ev_input("identity.password_masking_enabled")])
}

violation_3_5_11 contains msg if {
	not input.identity.failed_login_no_detail == true
	finding := "3.5.11: Failed authentication attempts reveal excessive detail about credentials"
	msg := concat("", [finding, _ev_input("identity.failed_login_no_detail")])
}

# ---------------------------------------------------------------------------
# Aggregate compliance
# ---------------------------------------------------------------------------

base_violations := array.concat(
	array.concat(
		array.concat(
			[v | some v in violation_3_5_1],
			[v | some v in violation_3_5_2],
		),
		array.concat(
			[v | some v in violation_3_5_3],
			[v | some v in violation_3_5_4],
		),
	),
	array.concat(
		array.concat(
			[v | some v in violation_3_5_5],
			[v | some v in violation_3_5_6],
		),
		array.concat(
			array.concat(
				[v | some v in violation_3_5_7],
				[v | some v in violation_3_5_8],
			),
			array.concat(
				[v | some v in violation_3_5_9],
				array.concat(
					[v | some v in violation_3_5_10],
					[v | some v in violation_3_5_11],
				),
			),
		),
	),
)

# ---------------------------------------------------------------------------
# Unmet practices without a specific finding (fail closed)
#   A practice whose compliant_N rule is false because a required fact is
#   missing or failing must surface a violation, so that the domain verdict
#   (count(all_violations) == 0) can never be true while a practice fails.
# ---------------------------------------------------------------------------

violation_unmet contains msg if {
	not compliant_3_5_1
	count(violation_3_5_1) == 0
	msg := "3.5.1: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_5_2
	count(violation_3_5_2) == 0
	msg := "3.5.2: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_5_3
	count(violation_3_5_3) == 0
	msg := "3.5.3: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_5_4
	count(violation_3_5_4) == 0
	msg := "3.5.4: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_5_5
	count(violation_3_5_5) == 0
	msg := "3.5.5: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_5_6
	count(violation_3_5_6) == 0
	msg := "3.5.6: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_5_7
	count(violation_3_5_7) == 0
	msg := "3.5.7: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_5_8
	count(violation_3_5_8) == 0
	msg := "3.5.8: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_5_9
	count(violation_3_5_9) == 0
	msg := "3.5.9: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_5_10
	count(violation_3_5_10) == 0
	msg := "3.5.10: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_5_11
	count(violation_3_5_11) == 0
	msg := "3.5.11: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

all_violations := array.concat(array.concat(base_violations, [m | some m in violation_unmet]), [m | some m in violation_org_defined])

practices := [
	{"id": "3.5.1", "level": 1, "compliant": compliant_3_5_1},
	{"id": "3.5.2", "level": 1, "compliant": compliant_3_5_2},
	{"id": "3.5.3", "level": 2, "compliant": compliant_3_5_3},
	{"id": "3.5.4", "level": 2, "compliant": compliant_3_5_4},
	{"id": "3.5.5", "level": 2, "compliant": compliant_3_5_5},
	{"id": "3.5.6", "level": 2, "compliant": compliant_3_5_6},
	{"id": "3.5.7", "level": 2, "compliant": compliant_3_5_7},
	{"id": "3.5.8", "level": 2, "compliant": compliant_3_5_8},
	{"id": "3.5.9", "level": 2, "compliant": compliant_3_5_9},
	{"id": "3.5.10", "level": 2, "compliant": compliant_3_5_10},
	{"id": "3.5.11", "level": 2, "compliant": compliant_3_5_11},
]

passing_count := count([p | some p in practices; p.compliant == true])

default compliant := false

compliant if count(all_violations) == 0

# Level 1 practices only (FAR 52.204-21 subset). Used by cmmc_main for
# cmmc_level_1_compliant so Level 2 practices in this domain do not gate Level 1.
default level_1_passing := false

level_1_passing if {
	level_1_practices := [p | some p in practices; p.level == 1]
	count(level_1_practices) > 0
	every p in level_1_practices {
		p.compliant == true
	}
}

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# input.org_defined, when present, must be an object: a string or an array used to be read as "no value
# supplied" without a word about the block itself. Every organisation-defined parameter this module reads is
# listed in the report (organization_parameters) with the value applied and where it came from. This module
# has no library default for them (library_default is null), so no value can be looser than a default and
# parameter_notices stays empty; a parameter with a library default gets a notice when the organisation's
# value is looser (a larger "max" limit, a smaller "min" limit). A notice does not change which values pass.
_op_path := "input.org_defined"

_op_spec := {
	"identifier_inactivity_days": {"default": null, "limit": "max"},
	"identifier_reuse_period_days": {"default": null, "limit": "min"},
	"password_history_generations": {"default": null, "limit": "min"},
	"password_min_length": {"default": null, "limit": "min"},
}

_op_block_not_object := type_name(block) if {
	block := object.get(input, ["org_defined"], {})
	not is_object(block)
}

_op_raw(name) := object.get(input, ["org_defined", name], null)

default _op_applied(_) := null

_op_applied(name) := _odp(name)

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

violation_org_defined contains msg if {
	t := _op_block_not_object
	msg := sprintf("CMMC IA input contract: input.org_defined is not an object (got %s); no organisation-defined value is read from it", [t])
}

compliance_report := {
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"domain": "Identification & Authentication",
	"domain_id": "3.5",
	"total_practices": 11,
	"passing": passing_count,
	"failing": 11 - passing_count,
	"compliant": compliant,
	"violations": all_violations,
	"practices": practices,
	"level_1_passing": level_1_passing,
}

# ---------------------------------------------------------------------------
# Evidence rule: only the boolean true passes a yes/no fact. A fact that is
# absent, null or not a boolean fails its check, and the finding names the
# evidence problem.
# ---------------------------------------------------------------------------

default _facts := {}

_facts := input

_evidence_note(value, name) := "" if {
	is_boolean(value)
} else := sprintf(" (evidence missing: %s not collected)", [name]) if {
	value == null
} else := sprintf(" (evidence invalid: %s is not a boolean, got %s)", [name, type_name(value)])

_ev_input(path) := _evidence_note(object.get(_facts, split(path, "."), null), concat(".", ["input", path]))

_ev_item(item, path) := _evidence_note(object.get(item, split(path, "."), null), path) if {
	is_object(item)
} else := sprintf(" (evidence invalid: item is not an object, got %s; %s not collected)", [type_name(item), path])
