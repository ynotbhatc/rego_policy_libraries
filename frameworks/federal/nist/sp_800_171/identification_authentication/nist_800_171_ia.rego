# METADATA
# title: "NIST SP 800-171 Rev 3 - Identification and Authentication (IA) Requirements"
# custom:
#   class: compliance
#   framework: nist_sp_800_171
#   source: nist
#   domains: [us-federal, security-controls]
#   coverage:
#     checks: 23
#     cited: 8
#     expected: 7
#     found: 23
#     scope: module
#     density: over
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package nist.sp800_171.identification_authentication

import rego.v1

# NIST SP 800-171 Rev 3 - Identification and Authentication (IA) Requirements
#
# Ids are NIST SP 800-171 Rev 3 element identifiers from the NIST CPRT export
# (https://csrc.nist.gov/extensions/nudp/services/json/nudp/framework/version/SP_800_171_3_0_0/export/json?element=all, sha256 19d18ef88700e468..., retrieved 2026-10-13).
# The fact checks below were written against the Rev 2 statements; each is re-keyed to the Rev 3
# requirement that carries its Rev 2 slot. A Rev 2 slot withdrawn in Rev 3 with "Incorporated into"
# is keyed to the incorporating requirement(s); one withdrawn as "Addressed by", recategorized as
# NCO, technology-specific or for consistency with SP 800-53 is retired: its rule is kept for lineage
# but it emits no violation and is not a Rev 3 control. Where the Rev 3 requirement in a Rev 2 slot is a
# different duty (audit 2026-12-14), the Rev 3 requirement has its own check written against the Rev 3
# statements and the Rev 2 rule is marked SUPERSEDED: kept for lineage, it decides no Rev 3 requirement. Rev 3 status per requirement (attestation
# plus these facts) is computed by nist_800_171_main.rego (package nist_800_171.main).
# 03.05.03 (audit 2026-12-28) is one duty that Rev 3 widened: its Rev 3 check reads the three facts of the Rev 2 3.5.3
# rule plus mfa.non_privileged_local_mfa. The Rev 2 rule is kept as multifactor_authentication for Rev 2 callers.
# Family: 03.05 Identification and Authentication — Protecting Controlled Unclassified Information (CUI)

# SUPERSEDED, decides no Rev 3 requirement (Rev 2 3.5.1; 03.05.01 is decided by user_identification_authentication below): Identify system users, processes acting on behalf of users, and devices
default system_identification := false

system_identification if {
	input.nist_800_171.identification_authentication.identification.users_identified == true
	input.nist_800_171.identification_authentication.identification.processes_identified == true
	input.nist_800_171.identification_authentication.identification.devices_identified == true
}

# SUPERSEDED, decides no Rev 3 requirement (Rev 2 3.5.2; 03.05.02 is decided by device_identification_authentication below): Authenticate (or verify) the identities of users, processes, or devices before
#         allowing access to organizational systems
default identity_authentication := false

identity_authentication if {
	input.nist_800_171.identification_authentication.authentication.required_before_access == true
	input.nist_800_171.identification_authentication.authentication.all_entry_points_covered == true
	input.nist_800_171.identification_authentication.authentication.mechanism_documented == true
}

# Rev 2 3.5.3, decides no Rev 3 requirement (03.05.03 is decided by multifactor_authentication_all_accounts below): Use multifactor authentication for local and network access to privileged accounts
#         and for network access to non-privileged accounts
default multifactor_authentication := false

multifactor_authentication if {
	input.nist_800_171.identification_authentication.mfa.privileged_local_mfa == true
	input.nist_800_171.identification_authentication.mfa.privileged_network_mfa == true
	input.nist_800_171.identification_authentication.mfa.non_privileged_network_mfa == true
}

# 03.05.03 Multi-Factor Authentication (Rev 3; source controls IA-2(1), IA-2(2)): Implement multi-factor authentication
# for access to privileged and non-privileged accounts. The Rev 3 text names no access path and has no
# organization-defined parameter, so local and network access both count, for both kinds of account.
# Facts under input.nist_800_171.identification_authentication.mfa, each the boolean true when MFA is enforced:
#   privileged_local_mfa          local access to privileged accounts
#   privileged_network_mfa        network access to privileged accounts
#   non_privileged_local_mfa      local access to non-privileged accounts (new 2026-12-28; not read by the Rev 2 rule)
#   non_privileged_network_mfa    network access to non-privileged accounts
default multifactor_authentication_all_accounts := false

multifactor_authentication_all_accounts if {
	input.nist_800_171.identification_authentication.mfa.privileged_local_mfa == true
	input.nist_800_171.identification_authentication.mfa.privileged_network_mfa == true
	input.nist_800_171.identification_authentication.mfa.non_privileged_local_mfa == true
	input.nist_800_171.identification_authentication.mfa.non_privileged_network_mfa == true
}

# 03.05.04 Replay-Resistant Authentication (Rev 2 3.5.4): Employ replay-resistant authentication mechanisms for network access to privileged
#         and non-privileged accounts
default replay_resistant_authentication := false

replay_resistant_authentication if {
	input.nist_800_171.identification_authentication.replay_resistant.mechanism_implemented == true
	input.nist_800_171.identification_authentication.replay_resistant.covers_privileged == true
	input.nist_800_171.identification_authentication.replay_resistant.covers_non_privileged == true
}

# SUPERSEDED, decides no Rev 3 requirement (03.05.05 is decided by identifier_assignment_management below; disabling
#         inactive accounts is Rev 3 03.01.01.f). Kept under its old report key rev2_3.5.5: Rev 2 3.5.5 is "Prevent reuse of
#         identifiers for a defined period" and 3.5.6 is "Disable identifiers after a defined period of inactivity". This
#         legacy rule tests the inactivity period of 3.5.6 against 35 days, a DoD / CMMC value, not an SP 800-171 figure.
default identifier_management := false

identifier_management if {
	is_number(input.nist_800_171.identification_authentication.identifier_mgmt.inactivity_period_days)
	input.nist_800_171.identification_authentication.identifier_mgmt.inactivity_period_days > 0
	input.nist_800_171.identification_authentication.identifier_mgmt.inactivity_period_days <= 35
	input.nist_800_171.identification_authentication.identifier_mgmt.disable_on_inactivity == true
	input.nist_800_171.identification_authentication.identifier_mgmt.unique_identifiers == true
}

# RETIRED, not a Rev 3 control (Rev 2 3.5.6, withdrawn in Rev 3: Consistency with SP 800-53.): Disable identifiers after a defined inactivity period
default identifier_inactivity_disable := false

identifier_inactivity_disable if {
	input.nist_800_171.identification_authentication.inactivity_disable.policy_defined == true
	input.nist_800_171.identification_authentication.inactivity_disable.automated_enforcement == true
	input.nist_800_171.identification_authentication.inactivity_disable.period_documented == true
}

# Organization-defined parameters (threshold review 2026-12-04). NIST SP 800-171 Rev 3 leaves these values to
# the organization ("[Assignment: organization-defined ...]", SP 800-171A ODP statements "... is defined";
# NIST CPRT export cited above). The organization's value is read from input.nist_800_171.org_defined.<name>.
# When a name is absent, the library default below applies: it is the number this module compared against
# before 2026-12-16 and is NOT a figure from SP 800-171. A value that is supplied but is not a number above
# zero does not pass (0 and negative values stand for "never" or "no limit" on most platforms).
_odp_defaults := {
	"password_minimum_length": 12, # 03.05.07.f: "[Assignment: organization-defined composition and complexity rules]", A.03.05.07.ODP[02]
}

_odp_supplied(name) := object.get(input, ["nist_800_171", "org_defined", name], null)

_odp(name) := _odp_defaults[name] if _odp_supplied(name) == null

_odp(name) := v if {
	v := _odp_supplied(name)
	is_number(v)
	v > 0
}

_odp_text(name) := sprintf("%v (library default, not a figure from SP 800-171; set input.nist_800_171.org_defined.%s)", [_odp_defaults[name], name]) if _odp_supplied(name) == null

_odp_text(name) := sprintf("%v (organization-defined, input.nist_800_171.org_defined.%s)", [_odp(name), name]) if {
	_odp_supplied(name) != null
	_odp(name)
}

_odp_text(name) := sprintf("not usable: input.nist_800_171.org_defined.%s is %s, and it must be a number above zero", [name, json.marshal(_odp_supplied(name))]) if {
	_odp_supplied(name) != null
	not _odp(name)
}

# 03.05.07 Password Management (Rev 2 3.5.7): Enforce a minimum password complexity and change requirements for passwords
default password_complexity := false

password_complexity if {
	is_number(input.nist_800_171.identification_authentication.password_complexity.minimum_length)
	input.nist_800_171.identification_authentication.password_complexity.minimum_length >= _odp("password_minimum_length")
	input.nist_800_171.identification_authentication.password_complexity.complexity_enforced == true
	input.nist_800_171.identification_authentication.password_complexity.change_requirements_defined == true
}

# RETIRED, not a Rev 3 control (Rev 2 3.5.8, withdrawn in Rev 3: Consistency with SP 800-53.): Prohibit password reuse for a specified number of generations (minimum 5)
default password_reuse_prohibited := false

password_reuse_prohibited if {
	is_number(input.nist_800_171.identification_authentication.password_reuse.generations_remembered)
	input.nist_800_171.identification_authentication.password_reuse.generations_remembered >= 5
	input.nist_800_171.identification_authentication.password_reuse.enforcement_automated == true
}

# RETIRED, not a Rev 3 control (Rev 2 3.5.9, withdrawn in Rev 3: Consistency with SP 800-53.): Allow temporary password use with an immediate change requirement
default temporary_password_control := false

temporary_password_control if {
	input.nist_800_171.identification_authentication.temp_password.immediate_change_required == true
	input.nist_800_171.identification_authentication.temp_password.secure_delivery == true
	input.nist_800_171.identification_authentication.temp_password.expiry_enforced == true
}

# 03.05.07 (Rev 2 3.5.10, withdrawn in Rev 3: Incorporated into 03.05.07.): Store and transmit only cryptographically-protected passwords
default password_cryptographic_protection := false

password_cryptographic_protection if {
	input.nist_800_171.identification_authentication.password_crypto.storage_hashed == true
	input.nist_800_171.identification_authentication.password_crypto.transmission_encrypted == true
	input.nist_800_171.identification_authentication.password_crypto.approved_algorithms == true
}

# 03.05.11 Authentication Feedback (Rev 2 3.5.11): Obscure feedback of authentication information during the authentication process
default authentication_feedback_obscured := false

authentication_feedback_obscured if {
	input.nist_800_171.identification_authentication.feedback.password_masked == true
	input.nist_800_171.identification_authentication.feedback.no_hint_displayed == true
	input.nist_800_171.identification_authentication.feedback.all_interfaces_covered == true
}

# 03.05.01 User Identification and Authentication (Rev 3; source controls IA-2, IA-11): a. Uniquely identify and
# authenticate system users, and associate that unique identification with processes acting on behalf of those
# users. b. Re-authenticate users when the organization-defined circumstances or situations require it.
# Facts under input.nist_800_171.identification_authentication.user_identification.
default user_identification_authentication := false

user_identification_authentication if {
	input.nist_800_171.identification_authentication.user_identification.users_uniquely_identified == true
	input.nist_800_171.identification_authentication.user_identification.users_authenticated == true
	input.nist_800_171.identification_authentication.user_identification.processes_associated_with_users == true
	input.nist_800_171.identification_authentication.user_identification.reauthentication_enforced == true
}

# 03.05.02 Device Identification and Authentication (Rev 3; source control IA-3): Uniquely identify and authenticate
# the organization-defined devices or types of devices before establishing a system connection.
# Facts under input.nist_800_171.identification_authentication.device_identification.
default device_identification_authentication := false

device_identification_authentication if {
	input.nist_800_171.identification_authentication.device_identification.device_types_defined == true
	input.nist_800_171.identification_authentication.device_identification.devices_uniquely_identified == true
	input.nist_800_171.identification_authentication.device_identification.devices_authenticated_before_connection == true
}

# 03.05.05 Identifier Management (Rev 3; source control IA-4): a. Receive authorization from organizational
# personnel or roles to assign an individual, group, role, service, or device identifier. b. Select and assign an
# identifier that identifies an individual, group, role, service, or device. c. Prevent the reuse of identifiers
# for the organization-defined time period. d. Manage individual identifiers by uniquely identifying each
# individual as the organization-defined characteristic identifying individual status.
# Facts under input.nist_800_171.identification_authentication.identifier_assignment.
default identifier_assignment_management := false

identifier_assignment_management if {
	input.nist_800_171.identification_authentication.identifier_assignment.assignment_authorized == true
	input.nist_800_171.identification_authentication.identifier_assignment.identifiers_selected_and_assigned == true
	input.nist_800_171.identification_authentication.identifier_assignment.reuse_prevented == true
	input.nist_800_171.identification_authentication.identifier_assignment.individual_status_identified == true
}

# Violations set
violations contains msg if {
	not user_identification_authentication
	msg := "NIST SP 800-171 03.05.01: fact check failed — Uniquely identify and authenticate system users, and associate that unique identification with processes acting on behalf of those users; re-authenticate users when the organization-defined circumstances or situations require re-authentication"
}

violations contains msg if {
	not device_identification_authentication
	msg := "NIST SP 800-171 03.05.02: fact check failed — Uniquely identify and authenticate the organization-defined devices or types of devices before establishing a system connection"
}

violations contains msg if {
	not multifactor_authentication_all_accounts
	msg := "NIST SP 800-171 03.05.03: fact check failed — Implement multi-factor authentication for access to privileged and non-privileged accounts, local access and network access alike"
}

violations contains msg if {
	not replay_resistant_authentication
	msg := "NIST SP 800-171 03.05.04: Replay-resistant authentication mechanisms must be employed for network access to all account types"
}

violations contains msg if {
	not identifier_assignment_management
	msg := "NIST SP 800-171 03.05.05: fact check failed — Receive authorization from organizational personnel or roles to assign an individual, group, role, service, or device identifier; select and assign an identifier that identifies an individual, group, role, service, or device; prevent the reuse of identifiers for the organization-defined time period; manage individual identifiers by uniquely identifying each individual by the organization-defined status characteristic"
}

violations contains msg if {
	not password_complexity
	msg := sprintf("NIST SP 800-171 03.05.07: Password composition and complexity rules must be enforced. The rules are organization-defined (03.05.07.f names no length): this check needs a minimum length of at least %s characters, complexity enforced and change requirements defined", [_odp_text("password_minimum_length")])
}

violations contains msg if {
	not password_cryptographic_protection
	msg := "NIST SP 800-171 03.05.07 (Rev 2 3.5.10, withdrawn in Rev 3: Incorporated into 03.05.07.): Passwords must be cryptographically hashed for storage and encrypted for transmission using approved algorithms"
}

violations contains msg if {
	not authentication_feedback_obscured
	msg := "NIST SP 800-171 03.05.11: Authentication feedback (passwords) must be obscured on all interfaces during the authentication process"
}

# Compliance aggregation
default compliant := false

compliant if count(violations) == 0

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# A parameter block that is present must be an object: a string or an array used to be ignored without a word.
# Every parameter this module applies is listed in the report (organization_parameters) with the value applied,
# this library's default and where the value came from. Each value looser than the default (a larger "max"
# limit, a smaller "min" limit) gets a notice, also listed in parameter_notices. A notice is information: it
# does not change which values pass.
_op_path := "input.nist_800_171.org_defined"

_op_limits := {"password_minimum_length": "min"}

_op_spec := {name: {"default": d, "limit": _op_limits[name]} | some name, d in _odp_defaults}

_op_block_not_object := type_name(block) if {
	block := object.get(input, ["nist_800_171", "org_defined"], {})
	not is_object(block)
}

_op_raw(name) := _odp_supplied(name)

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

violations contains msg if {
	t := _op_block_not_object
	msg := sprintf("NIST SP 800-171 organization-defined parameters: input.nist_800_171.org_defined is not an object (got %s); this library's defaults apply", [t])
}

compliance_report := {
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"family": "03.05 Identification and Authentication",
	"standard": "NIST SP 800-171 Rev 3",
	"total_controls": 7,
	"violations": violations,
	"compliant": compliant,
	"retired_rev2_checks": {
		"rev2_3.5.6_identifier_inactivity_disable": identifier_inactivity_disable,
		"rev2_3.5.8_password_reuse_prohibited": password_reuse_prohibited,
		"rev2_3.5.9_temporary_password_control": temporary_password_control,
	},
	"superseded_rev2_checks": {
		"rev2_3.5.1_system_identification": system_identification,
		"rev2_3.5.2_identity_authentication": identity_authentication,
		"rev2_3.5.3_multifactor_authentication": multifactor_authentication,
		"rev2_3.5.5_identifier_management": identifier_management,
	},
	"controls": {
		"03.05.01_user_identification_authentication": user_identification_authentication,
		"03.05.02_device_identification_authentication": device_identification_authentication,
		"03.05.03_multifactor_authentication": multifactor_authentication_all_accounts,
		"03.05.04_replay_resistant_authentication": replay_resistant_authentication,
		"03.05.05_identifier_assignment_management": identifier_assignment_management,
		"03.05.07_password_complexity": password_complexity,
		"03.05.07_password_cryptographic_protection": password_cryptographic_protection,
		"03.05.11_authentication_feedback_obscured": authentication_feedback_obscured,
	},
}
