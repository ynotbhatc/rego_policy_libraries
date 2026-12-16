package cis_vcenter_8_disabling_values_test

import rego.v1

# Threshold review of 2026-12-04: password age, lockout threshold and token lifetime had a ceiling and no
# floor, so 0 or -1 (never expires, never locks) passed. A ceiling is not met by a value that turns the
# setting off.

pkg := data.cis_vcenter_8

vc_policy(age) := {"vcenter": {"password_policy": {"min_length": 8, "complexity_required": true, "max_age_days": age}}}

sso_policy(age, threshold) := {"vcenter": {"sso": {"password_policy": {"min_length": 8, "complexity_required": true, "max_age_days": age, "lockout_threshold": threshold}}}}

sso_lockout(threshold) := {"vcenter": {"sso": {"lockout_policy": {"failed_attempts_threshold": threshold, "lockout_duration_minutes": 15}}}}

sso_token(hours) := {"vcenter": {"sso": {"token_policy": {"max_lifetime_hours": hours, "renewal_count_limited": true}}}}

test_values_inside_the_range_pass if {
	pkg.vcenter_password_policy_enforced with input as vc_policy(90)
	pkg.vcenter_password_policy_enforced with input as vc_policy(1)
	pkg.sso_password_policy_secure with input as sso_policy(90, 5)
	pkg.sso_password_policy_secure with input as sso_policy(1, 1)
	pkg.sso_lockout_policy_configured with input as sso_lockout(5)
	pkg.sso_lockout_policy_configured with input as sso_lockout(1)
	pkg.sso_token_policy_configured with input as sso_token(24)
	pkg.sso_token_policy_configured with input as sso_token(1)
}

# each of these passed before the fix
test_disabling_values_fail if {
	every v in [0, -1] {
		not pkg.vcenter_password_policy_enforced with input as vc_policy(v)
		not pkg.sso_password_policy_secure with input as sso_policy(v, 5)
		not pkg.sso_password_policy_secure with input as sso_policy(90, v)
		not pkg.sso_lockout_policy_configured with input as sso_lockout(v)
		not pkg.sso_token_policy_configured with input as sso_token(v)
	}
}

test_values_over_the_ceiling_fail if {
	not pkg.vcenter_password_policy_enforced with input as vc_policy(91)
	not pkg.sso_password_policy_secure with input as sso_policy(91, 5)
	not pkg.sso_password_policy_secure with input as sso_policy(90, 6)
	not pkg.sso_lockout_policy_configured with input as sso_lockout(6)
	not pkg.sso_token_policy_configured with input as sso_token(25)
}

test_missing_or_mistyped_values_fail if {
	every v in [null, "90", "5", true] {
		not pkg.vcenter_password_policy_enforced with input as vc_policy(v)
		not pkg.sso_password_policy_secure with input as sso_policy(v, 5)
		not pkg.sso_password_policy_secure with input as sso_policy(90, v)
		not pkg.sso_lockout_policy_configured with input as sso_lockout(v)
		not pkg.sso_token_policy_configured with input as sso_token(v)
	}
	not pkg.vcenter_password_policy_enforced with input as {"vcenter": {"password_policy": {"min_length": 8, "complexity_required": true}}}
	not pkg.sso_lockout_policy_configured with input as {"vcenter": {"sso": {"lockout_policy": {"lockout_duration_minutes": 15}}}}
	not pkg.sso_token_policy_configured with input as {"vcenter": {"sso": {"token_policy": {"renewal_count_limited": true}}}}
}
