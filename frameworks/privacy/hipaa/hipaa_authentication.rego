# METADATA
# title: "HIPAA Security Rule — 45 CFR 164.312(d)"
# custom:
#   class: compliance
#   framework: hipaa
#   source: hhs
#   domains: [privacy, healthcare]
#   coverage:
#     checks: 12
#     cited: 6
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package hipaa.authentication

import rego.v1

# Every entry of an evidence list, as an object that holds the label the findings print. An entry that is not an
# object (null, text, a nested list) becomes an object without facts: each requirement that reads the list then finds
# its fact missing, and the finding names the entry, instead of the entry being skipped. The other entries and the
# requirements that do not read the list are judged as usual.
_rows(list, label) := [_row(i, r, label) | some i, r in list]

_row(i, r, label) := r if {
	is_object(r)
	object.get(r, label, null) != null
} else := object.union({label: "<unnamed>"}, r) if {
	is_object(r)
} else := {label: sprintf("<entry %v: not an object, got %s>", [i, type_name(r)])}

_users_rows := _rows(input.users, "username")

_privileged_accounts_rows := _rows(input.privileged_accounts, "username")

# =============================================================================
# HIPAA Security Rule — 45 CFR 164.312(d)
# Technical Safeguard: Person or Entity Authentication
#
# Implement procedures to verify that a person or entity seeking access to
# ePHI is the one claimed.
#
# The regulation requires authentication procedures and names no mechanism: MFA, password length, age,
# history, lockout, session limits and certificate authentication are library choices reported in
# `advisories` (not cited to 45 CFR, no effect on `compliant`). Evidence that ePHI access is authenticated is
# input.authentication.ephi_access_requires_authentication == true, or MFA enabled for ePHI access.
#
# Input shape:
#   input.authentication        - authentication configuration
#   input.users[]               - user accounts
#   input.mfa                   - multi-factor authentication settings
#   input.password_policy       - password policy configuration
#   input.privileged_accounts[] - privileged/admin accounts
# =============================================================================

# ---------------------------------------------------------------------------
# Multi-Factor Authentication for ePHI systems
# ---------------------------------------------------------------------------

advisories contains msg if {
	not input.mfa.enabled_for_phi_access == true
	msg := "Advisory (library practice, not a 45 CFR requirement): Multi-factor authentication is not enabled for ePHI access. This library advises MFA for all ePHI system access; 45 CFR 164.312(d) requires person or entity authentication and names no method."
}

advisories contains msg if {
	input.mfa.enabled_for_phi_access == true
	not input.mfa.required_for_remote_access == true
	msg := "Advisory (library practice, not a 45 CFR requirement): MFA is not required for remote ePHI access. Remote access must always require MFA."
}

advisories contains msg if {
	input.mfa.enabled_for_phi_access == true
	not input.mfa.required_for_privileged_accounts == true
	msg := "Advisory (library practice, not a 45 CFR requirement): MFA is not required for privileged accounts. All privileged ePHI system accounts must use MFA."
}

# An absent list of methods is not "no SMS": it is stated as not collected.
advisories contains msg if {
	object.get(input, ["mfa", "methods_allowed"], null) == null
	msg := "Advisory (library practice, not a 45 CFR requirement): evidence missing — mfa.methods_allowed not collected; whether SMS is the only MFA method was not reviewed."
}

advisories contains msg if {
	some method in input.mfa.methods_allowed
	lower(trim_space(method)) == "sms"
	not input.mfa.stronger_method_also_available == true
	msg := "Advisory (library practice, not a 45 CFR requirement): SMS-only MFA is configured. SMS is susceptible to SIM swapping. Offer TOTP or hardware key as alternatives."
}

# ---------------------------------------------------------------------------
# Password Policy
# ---------------------------------------------------------------------------

advisories contains msg if {
	is_number(input.password_policy.minimum_length)
	input.password_policy.minimum_length < 12
	msg := sprintf(
		"Advisory (library practice, not a 45 CFR requirement): Minimum password length is %v characters. This library advises a minimum of 12 characters for ePHI systems; the Security Rule states no password length.",
		[input.password_policy.minimum_length],
	)
}

advisories contains msg if {
	not is_number(object.get(input, ["password_policy", "minimum_length"], null))
	msg := "Advisory (library practice, not a 45 CFR requirement): evidence missing — password_policy.minimum_length not collected. Password length requirement cannot be verified."
}

advisories contains msg if {
	not is_number(object.get(input, ["password_policy", "max_age_days"], null))
	msg := "Advisory (library practice, not a 45 CFR requirement): evidence missing — password_policy.max_age_days not collected. Password maximum age requirement cannot be verified."
}

advisories contains msg if {
	not is_number(object.get(input, ["password_policy", "history_count"], null))
	msg := "Advisory (library practice, not a 45 CFR requirement): evidence missing — password_policy.history_count not collected. Password history requirement cannot be verified."
}

advisories contains msg if {
	not is_number(object.get(input, ["password_policy", "lockout_threshold"], null))
	msg := "Advisory (library practice, not a 45 CFR requirement): evidence missing — password_policy.lockout_threshold not collected. Password lockout threshold requirement cannot be verified."
}

advisories contains msg if {
	not input.password_policy.complexity_required == true
	msg := "Advisory (library practice, not a 45 CFR requirement): Password complexity is not required. Passwords for ePHI access must meet complexity requirements."
}

advisories contains msg if {
	is_number(input.password_policy.max_age_days)
	input.password_policy.max_age_days > 90
	msg := sprintf(
		"Advisory (library practice, not a 45 CFR requirement): Password maximum age is %v days. Passwords for ePHI access should be changed at least every 90 days.",
		[input.password_policy.max_age_days],
	)
}

advisories contains msg if {
	is_number(input.password_policy.history_count)
	input.password_policy.history_count < 12
	msg := sprintf(
		"Advisory (library practice, not a 45 CFR requirement): Password history enforces only %v previous passwords. Enforce at least 12 to prevent password reuse.",
		[input.password_policy.history_count],
	)
}

advisories contains msg if {
	is_number(input.password_policy.lockout_threshold)
	input.password_policy.lockout_threshold > 5
	msg := sprintf(
		"Advisory (library practice, not a 45 CFR requirement): Account lockout occurs after %v failed attempts. Maximum 5 failed attempts recommended for ePHI systems.",
		[input.password_policy.lockout_threshold],
	)
}

advisories contains msg if {
	not input.password_policy.lockout_enabled == true
	msg := "Advisory (library practice, not a 45 CFR requirement): Account lockout is not enabled. Accounts must lock after repeated failed authentication attempts."
}

# ---------------------------------------------------------------------------
# Default and shared credentials
# ---------------------------------------------------------------------------

_authentication_evidenced if input.authentication.ephi_access_requires_authentication == true

_authentication_evidenced if input.mfa.enabled_for_phi_access == true

violation_procedure contains msg if {
	not _authentication_evidenced
	msg := "HIPAA 164.312(d): evidence missing — no procedure verifying that a person or entity seeking ePHI access is the one claimed (authentication.ephi_access_requires_authentication or mfa.enabled_for_phi_access not true)."
}

# The account list is the evidence that no account is left on a default password: without it the check below
# has nothing to read, and an account that does not state the fact has not been checked.
violation_credentials contains msg if {
	count(_users) == 0
	msg := "HIPAA 164.312(d): evidence missing — input.users not collected (or empty). That no account uses a default password cannot be verified without the account list."
}

violation_credentials contains msg if {
	some i, user in _users
	is_object(user)
	not "using_default_password" in object.keys(user)
	msg := sprintf(
		"HIPAA 164.312(d): evidence missing — input.users[%d].using_default_password not collected for account '%v'.",
		[i, object.get(user, "username", "unknown")],
	)
}

_users := us if {
	us := input.users
	is_array(us)
} else := []

violation_credentials contains msg if {
	some user in _users_rows
	user.using_default_password == true
	msg := sprintf(
		"HIPAA 164.312(d): User '%v' is using a default password. Default passwords must be changed before ePHI system access.",
		[user.username],
	)
}

advisories contains msg if {
	some user in _users_rows
	user.password_never_expires == true
	user.phi_access == true
	msg := sprintf(
		"Advisory (library practice, not a 45 CFR requirement): User '%v' has a non-expiring password and ePHI access. Password expiration must be enforced for all ePHI users.",
		[user.username],
	)
}

advisories contains msg if {
	some acct in _privileged_accounts_rows
	not acct.mfa_enrolled == true
	msg := sprintf(
		"Advisory (library practice, not a 45 CFR requirement): Privileged account '%v' is not enrolled in MFA. All privileged accounts must use MFA.",
		[acct.username],
	)
}

# An absent privileged-account list is not "no privileged accounts" (that is an empty list): the advisory
# above iterates the list, so an uncollected list left no trace. It is stated as not collected.
advisories contains msg if {
	object.get(input, "privileged_accounts", null) == null
	msg := "Advisory (library practice, not a 45 CFR requirement): evidence missing — privileged_accounts not collected; MFA enrolment of privileged accounts was not reviewed (send an empty list when there are none)."
}

# ---------------------------------------------------------------------------
# Session authentication
# ---------------------------------------------------------------------------

advisories contains msg if {
	not input.authentication.re_authentication_for_sensitive_ops == true
	msg := "Advisory (library practice, not a 45 CFR requirement): Re-authentication is not required for sensitive ePHI operations (delete, export). Require re-auth for high-risk actions."
}

advisories contains msg if {
	input.authentication.concurrent_sessions_unlimited == true
	msg := "Advisory (library practice, not a 45 CFR requirement): Unlimited concurrent sessions are permitted. Limit concurrent sessions for ePHI access to detect credential sharing."
}

# ---------------------------------------------------------------------------
# Certificate-based authentication (service accounts)
# ---------------------------------------------------------------------------

advisories contains msg if {
	some svc in _users_rows
	svc.is_service_account == true
	svc.phi_access == true
	not svc.certificate_based_auth == true
	msg := sprintf(
		"Advisory (library practice, not a 45 CFR requirement): Service account '%v' with ePHI access uses password authentication. Service accounts should use certificate-based authentication.",
		[svc.username],
	)
}

# ---------------------------------------------------------------------------
# All violations
# ---------------------------------------------------------------------------

violations contains msg if some msg in violation_procedure
violations contains msg if some msg in violation_credentials

# ---------------------------------------------------------------------------
# Evidence typing (bad input never passes, issue #301)
# Only the booleans true and false are yes/no evidence, and only a number is a count or a period. A section
# sent as null, a string such as "true", "false" or "90", or a number where a yes/no belongs is a collection
# error: it is a finding against this standard whether the fact decides a control or only feeds an
# advisory, because the verdict cannot rest on evidence of the wrong type. A fact that is absent is handled
# by the rule that reads it (a required fact fails its control; an advisory fact is reported as an advisory).
# ---------------------------------------------------------------------------

_std := "164.312(d)"

# section -> the yes/no facts and the numeric facts this module reads from it
_typed_sections := {
	"mfa": {"bool": {"enabled_for_phi_access", "required_for_remote_access", "required_for_privileged_accounts", "stronger_method_also_available"}, "num": {}},
	"password_policy": {"bool": {"complexity_required", "lockout_enabled"}, "num": {"minimum_length", "max_age_days", "history_count", "lockout_threshold"}},
	"authentication": {"bool": {"ephi_access_requires_authentication", "re_authentication_for_sensitive_ops", "concurrent_sessions_unlimited"}, "num": {}},
}

# list -> the yes/no facts and the numeric facts this module reads from each entry
_typed_items := {
	"users": {"bool": {"using_default_password", "password_never_expires", "phi_access", "is_service_account", "certificate_based_auth"}, "num": {}},
	"privileged_accounts": {"bool": {"mfa_enrolled"}, "num": {}},
}

evidence_invalid contains msg if {
	some s, _ in _typed_sections
	v := input[s]
	not is_object(v)
	msg := sprintf("HIPAA %s: evidence invalid — input.%s is not an object (got %s)", [_std, s, type_name(v)])
}

evidence_invalid contains msg if {
	some s, _ in _typed_items
	v := input[s]
	not is_array(v)
	msg := sprintf("HIPAA %s: evidence invalid — input.%s is not a list (got %s)", [_std, s, type_name(v)])
}

evidence_invalid contains msg if {
	some s, t in _typed_sections
	some f in t.bool
	v := input[s][f]
	not is_boolean(v)
	msg := sprintf("HIPAA %s: evidence invalid — input.%s.%s is not a boolean (got %s)", [_std, s, f, type_name(v)])
}

evidence_invalid contains msg if {
	some s, t in _typed_sections
	some f in t.num
	v := input[s][f]
	not is_number(v)
	msg := sprintf("HIPAA %s: evidence invalid — input.%s.%s is not a number (got %s)", [_std, s, f, type_name(v)])
}

evidence_invalid contains msg if {
	some s, _ in _typed_items
	is_array(input[s])
	some i, item in input[s]
	not is_object(item)
	msg := sprintf("HIPAA %s: evidence invalid — input.%s[%d] is not an object (got %s)", [_std, s, i, type_name(item)])
}

# an empty entry is a row that holds no fact: it declares nothing, and must not count as the system or user in scope
evidence_invalid contains msg if {
	some s, _ in _typed_items
	is_array(input[s])
	some i, item in input[s]
	item == {}
	msg := sprintf("HIPAA %s: evidence invalid — input.%s[%d] is an empty object: it holds no fact", [_std, s, i])
}

evidence_invalid contains msg if {
	some s, t in _typed_items
	is_array(input[s])
	some i, item in input[s]
	some f in t.bool
	v := item[f]
	not is_boolean(v)
	msg := sprintf("HIPAA %s: evidence invalid — input.%s[%d].%s is not a boolean (got %s)", [_std, s, i, f, type_name(v)])
}

evidence_invalid contains msg if {
	some s, t in _typed_items
	is_array(input[s])
	some i, item in input[s]
	some f in t.num
	v := item[f]
	not is_number(v)
	msg := sprintf("HIPAA %s: evidence invalid — input.%s[%d].%s is not a number (got %s)", [_std, s, i, f, type_name(v)])
}

# section -> the list facts this module reads from it
_typed_section_lists := {"mfa": {"methods_allowed"}}

# A list fact is a list: a string or a number in its place cannot be searched and would read as "nothing found".
evidence_invalid contains msg if {
	some s, fs in _typed_section_lists
	some f in fs
	v := object.get(input, [s, f], "__absent__")
	v != "__absent__"
	not is_array(v)
	msg := sprintf("HIPAA %s: evidence invalid — input.%s.%s is not a list (got %s)", [_std, s, f, type_name(v)])
}

# and its entries are names: null or a blank entry could be one of the names searched for
evidence_invalid contains msg if {
	some s, fs in _typed_section_lists
	some f in fs
	is_array(input[s][f])
	some j, entry in input[s][f]
	not _name(entry)
	msg := sprintf("HIPAA %s: evidence invalid — input.%s.%s[%d] is not a name (got %s)", [_std, s, f, j, type_name(entry)])
}

_name(v) if {
	is_string(v)
	trim_space(v) != ""
}

violations contains msg if some msg in evidence_invalid

# ---------------------------------------------------------------------------
# Compliance
# ---------------------------------------------------------------------------

default compliant := false

compliant if {
	count(violations) == 0
}

compliance_report := {
	"section": "164.312(d)",
	"title": "Person or Entity Authentication",
	"required": true,
	"compliant": compliant,
	"violation_count": count(violations),
	"violations": violations,
	"advisories": advisories,
	"controls": {
		"authentication_procedure": count(violation_procedure) == 0,
		"credential_hygiene": count(violation_credentials) == 0,
	},
}
