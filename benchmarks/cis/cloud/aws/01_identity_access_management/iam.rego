# METADATA
# title: "CIS Amazon Web Services Foundations Benchmark (deprecated: ids are not the benchmark's)"
# custom:
#   deprecated: true
#   superseded_by: cis_aws.main
#   class: security
#   framework: cis_cloud
#   source: cis
#   domains: [cloud, aws]
#   coverage:
#     checks: 14
#     cited: 0
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.4.2
package cis.aws.iam

# DEPRECATED (validation 2026-12-25, decision 3): the control ids and titles in this module are the module's own and
# do not follow the published benchmark, so they cannot be matched to it. Kept, unchanged in its ids, so that
# existing callers keep working. Replacement: benchmarks/cis/aws/ (CIS AWS Foundations Benchmark v7.1.0).
# Still called from the compliance repo (examples, docs or deployment), so it stays in the OSCAL export for now.

import rego.v1

# CIS Amazon Web Services Foundations Benchmark
# Section 1: Identity and Access Management

# CIS 1.1 - IAM policies must be attached only to groups or roles
default iam_policies_not_attached_to_users := false

iam_policies_not_attached_to_users if {
	_collected_empty(input.iam_user_attached_policies)
}

# CIS 1.2 - MFA must be turned on for all IAM users that have a console password
default mfa_enabled_for_console_users := false

mfa_enabled_for_console_users if {
	is_object(input.iam_users)
	every user in input.iam_users {
		_console_user_ok(user)
	}
}

_console_user_ok(user) if user.console_access == false

_console_user_ok(user) if {
	user.console_access == true
	user.mfa_enabled == true
}

# Nothing found, as a list or a map; an empty text is not an inventory.
_collected_empty(x) if x in [[], {}]

# CIS 1.3 - credentials unused for 90 days or greater must be turned off
#   iam_users.<name>.console_access      : true when the user has a console password
#   iam_users.<name>.active_access_keys  : number of active access keys. When it is not sent, an empty input.iam_access_keys
#                                          says that nobody has one
#   iam_users.<name>.last_used           : RFC 3339 time of the latest use of any credential; absent, null, "N/A",
#                                          "no_information" or "never" for a user who never used one
#   iam_users.<name>.created_date        : RFC 3339 creation time, read for a user who never used an active credential
default old_credentials_disabled := false

old_credentials_disabled if {
	is_object(input.iam_users)
	every user in input.iam_users {
		_credentials_current(user)
	}
}

_credentials_current(user) if days_since_last_used(user.last_used) < 90

# nothing to turn off
_credentials_current(user) if {
	user.console_access == false
	_no_active_keys(user)
}

# never used: the age of the user is the longest the credential can have been unused
_credentials_current(user) if {
	_never_used(object.get(user, "last_used", null))
	days_since_created(user.created_date) < 90
}

_never_used(null)

_never_used(v) if lower(v) in {"n/a", "no_information", "never"}

_no_active_keys(user) if user.active_access_keys == 0

_no_active_keys(user) if {
	is_object(user)
	not "active_access_keys" in object.keys(user)
	_collected_empty(input.iam_access_keys)
}

days_since_last_used(last_used) := days if {
	now := time.now_ns()
	last_used_ns := time.parse_rfc3339_ns(last_used)
	days := (now - last_used_ns) / (((24 * 60) * 60) * 1000000000)
}

# CIS 1.4 - access keys must be rotated every 90 days or less
default access_keys_rotated := false

access_keys_rotated if {
	_list_or_map(input.iam_access_keys)
	every key in input.iam_access_keys {
		days_since_created(key.created_date) < 90
	}
}

_list_or_map(x) if is_array(x)

_list_or_map(x) if is_object(x)

days_since_created(created_date) := days if {
	now := time.now_ns()
	created_ns := time.parse_rfc3339_ns(created_date)
	days := (now - created_ns) / (((24 * 60) * 60) * 1000000000)
}

# CIS 1.5 - checked condition — IAM password policy requires minimum length of 14 or greater
default password_policy_min_length := false

password_policy_min_length if {
	is_number(input.iam_password_policy.minimum_password_length)
	input.iam_password_policy.minimum_password_length >= 14
}

# CIS 1.6 - checked condition — IAM password policy prevents password reuse
default password_policy_prevents_reuse := false

password_policy_prevents_reuse if {
	is_number(input.iam_password_policy.password_reuse_prevention)
	input.iam_password_policy.password_reuse_prevention >= 24
}

# CIS 1.7 - checked condition — IAM password policy requires at least one uppercase letter
default password_policy_uppercase := false

password_policy_uppercase if {
	input.iam_password_policy.require_uppercase_characters == true
}

# CIS 1.8 - checked condition — IAM password policy requires at least one lowercase letter
default password_policy_lowercase := false

password_policy_lowercase if {
	input.iam_password_policy.require_lowercase_characters == true
}

# CIS 1.9 - checked condition — IAM password policy requires at least one symbol
default password_policy_symbols := false

password_policy_symbols if {
	input.iam_password_policy.require_symbols == true
}

# CIS 1.10 - checked condition — IAM password policy requires at least one number
default password_policy_numbers := false

password_policy_numbers if {
	input.iam_password_policy.require_numbers == true
}

# CIS 1.11 - checked condition — IAM password policy expires passwords within 90 days or less
default password_policy_max_age := false

password_policy_max_age if {
	is_number(input.iam_password_policy.max_password_age)

	# MaxPasswordAge 0 means passwords never expire (the IAM default), so a ceiling alone let it pass
	input.iam_password_policy.max_password_age > 0
	input.iam_password_policy.max_password_age <= 90
}

# CIS 1.12 - checked condition — no root account access key exists
default no_root_access_keys := false

no_root_access_keys if {
	_collected_empty(input.root_access_keys)
}

# CIS 1.13 - MFA must be turned on for the root account
default root_mfa_enabled := false

root_mfa_enabled if {
	input.root_account.mfa_enabled == true
}

# CIS 1.14 - hardware MFA must be turned on for the root account
default root_hardware_mfa_enabled := false

root_hardware_mfa_enabled if {
	input.root_account.hardware_mfa_enabled == true
}

# Aggregate AWS IAM compliance
default aws_iam_compliant := false

aws_iam_compliant if {
	iam_policies_not_attached_to_users
	mfa_enabled_for_console_users
	old_credentials_disabled
	access_keys_rotated
	password_policy_min_length
	password_policy_prevents_reuse
	password_policy_uppercase
	password_policy_lowercase
	password_policy_symbols
	password_policy_numbers
	password_policy_max_age
	no_root_access_keys
	root_mfa_enabled
	root_hardware_mfa_enabled
}

# Detailed AWS IAM compliance report
aws_iam_compliance := {
	"iam_policies_not_attached_to_users": iam_policies_not_attached_to_users,
	"mfa_enabled_for_console_users": mfa_enabled_for_console_users,
	"old_credentials_disabled": old_credentials_disabled,
	"access_keys_rotated": access_keys_rotated,
	"password_policy_min_length": password_policy_min_length,
	"password_policy_prevents_reuse": password_policy_prevents_reuse,
	"password_policy_uppercase": password_policy_uppercase,
	"password_policy_lowercase": password_policy_lowercase,
	"password_policy_symbols": password_policy_symbols,
	"password_policy_numbers": password_policy_numbers,
	"password_policy_max_age": password_policy_max_age,
	"no_root_access_keys": no_root_access_keys,
	"root_mfa_enabled": root_mfa_enabled,
	"root_hardware_mfa_enabled": root_hardware_mfa_enabled,
	"overall_compliant": aws_iam_compliant,
}
