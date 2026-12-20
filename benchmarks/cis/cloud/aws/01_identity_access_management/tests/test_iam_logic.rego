package cis.aws.iam_test

import rego.v1

# Validation fix 2026-10-17: MFA / stale-credential comprehensions bound the user
# value and indexed by it (always empty -> always pass); controls lacked defaults.

test_mfa_missing_fails if {
	not data.cis.aws.iam.mfa_enabled_for_console_users with input as {"iam_users": {"alice": {"console_access": true, "mfa_enabled": false}}}
}

test_mfa_present_passes if {
	data.cis.aws.iam.mfa_enabled_for_console_users with input as {"iam_users": {"alice": {"console_access": true, "mfa_enabled": true}, "bot": {"console_access": false}}}
}

test_mfa_no_iam_users_evidence_fails if {
	not data.cis.aws.iam.mfa_enabled_for_console_users with input as {}
}

test_old_credentials_fail if {
	not data.cis.aws.iam.old_credentials_disabled with input as {"iam_users": {"alice": {"last_used": "2020-01-01T00:00:00Z"}}}
}

test_recent_credentials_pass if {
	data.cis.aws.iam.old_credentials_disabled with input as {"iam_users": {"alice": {"last_used": time.format(time.now_ns() - 86400000000000)}}}
}

test_report_populated_when_control_fails if {
	r := data.cis.aws.iam.aws_iam_compliance with input as {"iam_password_policy": {"minimum_password_length": 8}}
	r.password_policy_min_length == false
	r.overall_compliant == false
	count(r) == 15
}

# #300 type traps: a non-number must not pass password_policy_min_length.
test_password_policy_min_length_number_type_traps if {
	data.cis.aws.iam.password_policy_min_length with input as {"iam_password_policy": {"minimum_password_length": 14}}
	not data.cis.aws.iam.password_policy_min_length with input as {"iam_password_policy": {"minimum_password_length": "1"}}
	not data.cis.aws.iam.password_policy_min_length with input as {"iam_password_policy": {"minimum_password_length": null}}
	not data.cis.aws.iam.password_policy_min_length with input as {"iam_password_policy": {"minimum_password_length": "not-a-number"}}
}

# Threshold review of 2026-12-04: a maximum password age of 0 (never expires) passed the 90-day ceiling.
max_age(v) := {"iam_password_policy": {"max_password_age": v}}

test_password_max_age_inside_the_range_passes if {
	data.cis.aws.iam.password_policy_max_age with input as max_age(90)
	data.cis.aws.iam.password_policy_max_age with input as max_age(1)
}

test_password_max_age_zero_or_negative_fails if {
	not data.cis.aws.iam.password_policy_max_age with input as max_age(0)
	not data.cis.aws.iam.password_policy_max_age with input as max_age(-1)
}

test_password_max_age_over_missing_or_mistyped_fails if {
	not data.cis.aws.iam.password_policy_max_age with input as max_age(91)
	not data.cis.aws.iam.password_policy_max_age with input as max_age("90")
	not data.cis.aws.iam.password_policy_max_age with input as max_age(null)
	not data.cis.aws.iam.password_policy_max_age with input as {"iam_password_policy": {}}
}

# a credential or key without a readable time, and an inventory of another type, show nothing
test_unreadable_iam_evidence_fails if {
	every user in [
		null, "alice", {}, {"last_used": null}, {"last_used": "unknown"}, {"last_used": "2999-01-01T00:00:00Z"},
		{"console_access": false}, {"console_access": true, "active_access_keys": 0}, {"console_access": false, "active_access_keys": 1},
		{"console_access": true, "created_date": "2020-01-01T00:00:00Z"}, {"last_used": "2020-01-01T00:00:00Z", "created_date": time.format(time.now_ns())},
	] {
		not data.cis.aws.iam.old_credentials_disabled with input as {"iam_users": {"alice": user}}
	}
	every user in [null, "alice", {}, {"console_access": "true"}, {"console_access": null, "mfa_enabled": false}] {
		not data.cis.aws.iam.mfa_enabled_for_console_users with input as {"iam_users": {"alice": user}}
	}
	every keys in [null, "x", [null], [{"created_date": null}], [{"created_date": "unknown"}]] {
		not data.cis.aws.iam.access_keys_rotated with input as {"iam_access_keys": keys}
	}
	every list in [null, "", [null]] {
		not data.cis.aws.iam.no_root_access_keys with input as {"root_access_keys": list}
		not data.cis.aws.iam.iam_policies_not_attached_to_users with input as {"iam_user_attached_policies": list}
	}
	data.cis.aws.iam.no_root_access_keys with input as {"root_access_keys": []}
	data.cis.aws.iam.access_keys_rotated with input as {"iam_access_keys": [{"created_date": time.format(time.now_ns())}]}
}

# a user without a credential passes; one who never used an active credential is judged by the creation date
test_users_without_a_used_credential if {
	now := time.format(time.now_ns())
	every user in [
		{"console_access": false, "active_access_keys": 0}, {"console_access": false, "active_access_keys": 0, "last_used": "2020-01-01T00:00:00Z"},
		{"console_access": true, "created_date": now}, {"console_access": true, "last_used": null, "created_date": now},
		{"console_access": true, "last_used": "N/A", "created_date": now}, {"console_access": true, "last_used": "no_information", "created_date": now},
	] {
		data.cis.aws.iam.old_credentials_disabled with input as {"iam_users": {"alice": user}}
	}
	data.cis.aws.iam.old_credentials_disabled with input as {"iam_users": {"alice": {"console_access": false}}, "iam_access_keys": []}
	data.cis.aws.iam.old_credentials_disabled with input as {"iam_users": {"alice": {"console_access": false}}, "iam_access_keys": {}}
	not data.cis.aws.iam.old_credentials_disabled with input as {"iam_users": {"alice": {"console_access": false}}, "iam_access_keys": [{"created_date": now}]}
	data.cis.aws.iam.access_keys_rotated with input as {"iam_access_keys": {"AKIA1": {"created_date": now}}}
}
