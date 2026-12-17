package stig.rhel_8.unlock_time_test

import rego.v1

# RHEL-08-020014 / RHEL-08-020015 (issue #441): faillock unlock_time must be 0, so a locked account stays
# locked until an administrator releases it. DISA RHEL 8 STIG V2R9 check texts:
#   RHEL-08-020014 (RHEL 8.0 and 8.1; not applicable on 8.2 or newer): 'If the "unlock_time" option is not set
#     to "0" on the "preauth" and "authfail" lines with the "pam_faillock.so" module, or is missing from these
#     lines, this is a finding.'
#   RHEL-08-020015: 'If the "unlock_time" option is not set to "0", or is missing or commented out, this is a
#     finding.' Its check text has no "not applicable" note, so it is evaluated on every release; before
#     8.2 the collected fact describes the PAM lines, so this rule is Open there.
# The fact is pam_config.lockout_time, the collector's name for the configured unlock_time.

s14(i) := s if {
	s := data.stig.rhel_8.account_auth.status_rhel_08_020014 with input as i
}

s15(i) := s if {
	s := data.stig.rhel_8.account_auth.status_rhel_08_020015 with input as i
}

host(version, unlock) := {"os_release": {"version_id": version}, "pam_config": {"lockout_time": unlock}}

# --- RHEL-08-020014 ---

test_020014_unlock_time_zero_passes if {
	s14(host("8.0", 0)) == "Not_a_Finding"
	s14(host("8.1", 0)) == "Not_a_Finding"
}

test_020014_unlock_time_not_zero_is_open if {
	every v in [1, 600, 900, 86400, -1, 0.5] {
		s14(host("8.1", v)) == "Open"
	}
}

test_020014_unlock_time_missing_is_open if {
	s14({"os_release": {"version_id": "8.1"}, "pam_config": {}}) == "Open"
	s14({"os_release": {"version_id": "8.1"}}) == "Open"
	s14({"os_release": {"version_id": "8.1"}, "pam_config": {"fail_interval": 900, "lockout_attempts": 3}}) == "Open"
	s14({}) == "Open"
}

test_020014_unlock_time_wrong_type_is_open if {
	every v in [null, "0", "never", "", false, true, [0], {"value": 0}] {
		s14(host("8.1", v)) == "Open"
	}
}

test_020014_not_applicable_on_8_2_and_newer if {
	s14(host("8.2", 900)) == "Not_Applicable"
	s14(host("8.10", 0)) == "Not_Applicable"
	s14({"os_release": {"version_id": "8.10"}}) == "Not_Applicable"
}

# --- RHEL-08-020015 ---

test_020015_unlock_time_zero_passes if {
	s15(host("8.2", 0)) == "Not_a_Finding"
	s15(host("8.10", 0)) == "Not_a_Finding"
}

test_020015_unlock_time_not_zero_is_open if {
	every v in [1, 600, 900, 86400, -1, 0.5] {
		s15(host("8.10", v)) == "Open"
	}
}

test_020015_unlock_time_missing_is_open if {
	s15({"os_release": {"version_id": "8.10"}, "pam_config": {}}) == "Open"
	s15({"os_release": {"version_id": "8.10"}}) == "Open"
	s15({"os_release": {"version_id": "8.10"}, "pam_config": {"fail_interval": 900, "lockout_attempts": 3}}) == "Open"
	s15({}) == "Open"
}

test_020015_unlock_time_wrong_type_is_open if {
	every v in [null, "0", "never", "", false, true, [0], {"value": 0}] {
		s15(host("8.10", v)) == "Open"
	}
}

# The check text sets RHEL-08-020015 aside on no release, so it is never Not_Applicable. On 8.0 and 8.1 the
# fact describes the pam_faillock.so lines (RHEL-08-020014), not /etc/security/faillock.conf: it cannot vouch
# for this rule, which stays Open there.
test_020015_is_open_before_8_2_and_never_not_applicable if {
	s15(host("8.1", 0)) == "Open"
	s15(host("8.0", 0)) == "Open"
	s15(host("8.1", 900)) == "Open"
	s15({"os_release": {"version_id": "8.0"}}) == "Open"
}

# --- both ---

# release not collected or not readable: neither rule is set aside, and neither passes on a fact whose source
# is not known (it may describe the PAM lines or faillock.conf)
test_unknown_release_passes_neither_rule_on_one_fact if {
	every v in [null, 8, "9.4", "8", "8.x", ""] {
		s14(host(v, 0)) == "Open"
		s15(host(v, 0)) == "Open"
		s14(host(v, 900)) == "Open"
		s15(host(v, 900)) == "Open"
	}
	s14({"pam_config": {"lockout_time": 0}}) == "Open"
	s15({"pam_config": {"lockout_time": 0}}) == "Open"
}

# faillock.conf evidence named as such answers RHEL-08-020015 on every release, 8.0 and 8.1 included, and is
# the evidence used when it is supplied: a value other than 0 there is Open whatever pam_config says
test_020015_reads_named_faillock_conf_evidence if {
	every v in ["8.0", "8.1", "8.2", "8.10", null, "8.x"] {
		s15(object.union(host(v, 0), {"faillock_conf": {"unlock_time": 0}})) == "Not_a_Finding"
		s15(object.union(host(v, 900), {"faillock_conf": {"unlock_time": 0}})) == "Not_a_Finding"
		s15(object.union(host(v, 0), {"faillock_conf": {"unlock_time": 900}})) == "Open"
		s15(object.union(host(v, 0), {"faillock_conf": {}})) == "Open"
		every bad in ["0", null, true, [0], {"value": 0}] {
			s15(object.union(host(v, 0), {"faillock_conf": {"unlock_time": bad}})) == "Open"
		}
	}
}

test_both_rules_are_reported_and_counted if {
	fs := data.stig.rhel_8.account_auth.findings with input as host("8.10", 900)
	by_id := {f.stig_id: f | some f in fs}
	by_id["RHEL-08-020014"].status == "Not_Applicable"
	by_id["RHEL-08-020014"].vuln_id == "V-230336"
	by_id["RHEL-08-020015"].status == "Open"
	by_id["RHEL-08-020015"].vuln_id == "V-230337"
	by_id["RHEL-08-020015"].severity == "CAT II"
	v := data.stig.rhel_8.account_auth.violations with input as host("8.10", 900)
	"RHEL-08-020015" in v
	not "RHEL-08-020014" in v
}

# an input that satisfies every other rule of the module is not compliant until unlock_time is 0
test_module_not_compliant_without_unlock_time if {
	good := {
		"os_release": {"version_id": "8.10"},
		"local_accounts_with_empty_passwords": [],
		"duplicate_uids": [],
		"pam_config": {"mfa_enabled": true, "lockout_attempts": 3, "password_hash": "sha512", "fail_interval": 900, "lockout_time": 0},
		"password_policy": {"minlen": 15, "maxdays": 180, "inactive_days": 35},
	}
	data.stig.rhel_8.account_auth.compliant with input as good
	not data.stig.rhel_8.account_auth.compliant with input as json.remove(good, ["/pam_config/lockout_time"])
	not data.stig.rhel_8.account_auth.compliant with input as json.patch(good, [{"op": "replace", "path": "/pam_config/lockout_time", "value": "0"}])
	not data.stig.rhel_8.account_auth.compliant with input as json.patch(good, [{"op": "replace", "path": "/pam_config/lockout_time", "value": 900}])
}

# Third review of #454: faillock_conf that was sent and cannot be read does not fall back to pam_config.
test_020015_unreadable_faillock_conf_does_not_fall_back if {
	every bad in [false, null, "", 0, []] {
		s15(object.union(host("8.10", 0), {"faillock_conf": bad})) == "Open"
	}
	s15(host("8.10", 0)) == "Not_a_Finding"
}
