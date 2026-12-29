package golden.rhel_9.ia_5_test

import data.golden.rhel_9.fixtures_test as fixtures
import data.golden.rhel_9.ia_5 as mod
import data.golden.rhel_9.support_test as support
import rego.v1

# the two passing hosts, without the facts this control is not judged by, under names of this package: make
# check-bad-input damages them one fact at a time
host_stig := json.remove(fixtures.host_stig_facts, ["initial_setup", "services"])

host_cis := json.remove(fixtures.host_cis_facts, ["initial_setup", "services"])

cases := [
	{"check": "IA-5.01", "host": "stig", "why": "181 days", "status": "fail", "set": {"/password_policy/maxdays": 181}},
	{"check": "IA-5.01", "host": "stig", "why": "-1 sets no limit", "status": "fail", "set": {"/password_policy/maxdays": -1}},
	{"check": "IA-5.01", "host": "cis", "why": "365 satisfies CIS and not the golden default", "status": "fail", "set": {"/pam/pass_max_days": 365}},
	{"check": "IA-5.01", "host": "cis", "why": "the number as text", "status": "pass", "set": {"/pam/pass_max_days": "180"}},
	{"check": "IA-5.02", "host": "stig", "why": "an account without a limit", "status": "fail", "set": {"/shadow_maxdays_out_of_range": [{"name": "admin1", "max_days": 99999, "system_account": false}]}},
	{"check": "IA-5.02", "host": "stig", "why": "a system account", "status": "pass", "set": {"/shadow_maxdays_out_of_range": [{"name": "daemon", "max_days": 99999, "system_account": true}]}},
	{"check": "IA-5.02", "host": "cis", "why": "an account at 365", "status": "fail", "set": {"/user_group/shadow_entries/0/max_days": 365}},
	{"check": "IA-5.02", "host": "cis", "why": "an account without a value", "status": "fail", "remove": ["/user_group/shadow_entries/0/max_days"]},
	{"check": "IA-5.03", "host": "stig", "why": "0 days", "status": "fail", "set": {"/password_policy/mindays": 0}},
	{"check": "IA-5.04", "host": "stig", "why": "an account at 0", "status": "fail", "set": {"/shadow_min_age_below_one": [{"name": "admin1", "min_days": 0, "system_account": false}]}},
	{"check": "IA-5.04", "host": "cis", "why": "not a list", "status": "evidence_missing", "set": {"/shadow_min_age_below_one": "none"}},
	{"check": "IA-5.05", "host": "cis", "why": "6 days in login.defs", "status": "fail", "set": {"/pam/pass_warn_age": 6}},
	{"check": "IA-5.05", "host": "stig", "why": "an account at 3", "status": "fail", "set": {"/user_group/shadow_entries/0/warn_days": 3}},
	{"check": "IA-5.05", "host": "cis", "why": "login.defs not collected", "status": "evidence_missing", "remove": ["/pam/pass_warn_age"]},
	{"check": "IA-5.06", "host": "cis", "why": "tomorrow is not the past", "status": "fail", "set": {"/user_group/shadow_entries/0/last_change": 99999}},
	{"check": "IA-5.06", "host": "cis", "why": "a row that does not say whether it has a password", "status": "evidence_missing", "set": {"/user_group/shadow_entries/0/has_password": null}, "also": {"IA-5.02": "evidence_missing", "IA-5.05": "evidence_missing"}},
	{"check": "IA-5.06", "host": "cis", "why": "no last change: aging is off", "status": "fail", "set": {"/user_group/shadow_entries/0/last_change": null}},
	{"check": "IA-5.07", "host": "stig", "why": "14 characters", "status": "fail", "set": {"/password_policy/minlen": 14}},
	{"check": "IA-5.07", "host": "cis", "why": "14 satisfies CIS and not the golden default", "status": "fail", "edit": [["/pam/pwquality_conf_raw", "minlen = 15", "minlen = 14"]]},
	{"check": "IA-5.07", "host": "cis", "why": "a module argument overrides the file", "status": "fail", "edit": [["/pam/password_auth", "pam_pwquality.so", "pam_pwquality.so minlen=8"]]},
	{"check": "IA-5.07", "host": "stig", "why": "text for a number", "status": "evidence_missing", "set": {"/password_policy/minlen": "15"}},
	{"check": "IA-5.08", "host": "cis", "why": "2 satisfies CIS and not the golden default", "status": "fail", "edit": [["/pam/pwquality_conf_raw", "difok = 8", "difok = 2"]]},
	{"check": "IA-5.09", "host": "stig", "why": "3 classes", "status": "fail", "set": {"/password_policy/minclass": 3}},
	{"check": "IA-5.10", "host": "stig", "why": "0 requires no digit", "status": "fail", "set": {"/password_policy/dcredit": 0}},
	{"check": "IA-5.11", "host": "cis", "why": "a credit instead of a requirement", "status": "fail", "edit": [["/pam/pwquality_conf_raw", "lcredit = -1", "lcredit = 1"]]},
	{"check": "IA-5.12", "host": "stig", "why": "1", "status": "fail", "set": {"/password_policy/ocredit": 1}},
	{"check": "IA-5.13", "host": "cis", "why": "not set", "status": "fail", "edit": [["/pam/pwquality_conf_raw", "ucredit = -1\n", ""]]},
	{"check": "IA-5.14", "host": "stig", "why": "0 satisfies the STIG check and turns the test off", "status": "fail", "set": {"/password_policy/maxrepeat": 0}},
	{"check": "IA-5.14", "host": "cis", "why": "4", "status": "fail", "edit": [["/pam/pwquality_conf_raw", "maxrepeat = 3", "maxrepeat = 4"]]},
	{"check": "IA-5.15", "host": "stig", "why": "5", "status": "fail", "set": {"/password_policy/maxclassrepeat": 5}},
	{"check": "IA-5.16", "host": "cis", "why": "not set", "status": "fail", "edit": [["/pam/pwquality_conf_raw", "maxsequence = 3\n", ""]]},
	{"check": "IA-5.17", "host": "cis", "why": "turned off", "status": "fail", "edit": [["/pam/pwquality_conf_raw", "dictcheck = 1", "dictcheck = 0"]]},
	{"check": "IA-5.17", "host": "cis", "why": "not set: on by default", "status": "pass", "edit": [["/pam/pwquality_conf_raw", "dictcheck = 1\n", ""]]},
	{"check": "IA-5.18", "host": "stig", "why": "not for root", "status": "fail", "set": {"/password_policy/enforce_for_root": false}},
	{"check": "IA-5.19", "host": "cis", "why": "5 prompts", "status": "fail", "edit": [["/pam/pwquality_conf_raw", "retry = 3", "retry = 5"]]},
	{"check": "IA-5.20", "host": "cis", "why": "no pwquality", "status": "fail", "edit": [["/pam/password_auth", "password required pam_pwquality.so\n", ""]]},
	{"check": "IA-5.21", "host": "cis", "why": "no pwquality", "status": "fail", "edit": [["/pam/system_auth", "password required pam_pwquality.so\n", ""]]},
	{"check": "IA-5.21", "host": "cis", "why": "an auth line is not a password line", "status": "fail", "edit": [["/pam/system_auth", "password required pam_pwquality.so", "auth required pam_pwquality.so"]]},
	{"check": "IA-5.22", "host": "stig", "why": "no history in one stack", "status": "fail", "set": {"/pam_d/password-auth": ["password required pam_pwquality.so", "password sufficient pam_unix.so sha512 shadow use_authtok rounds=100000"]}},
	{"check": "IA-5.22", "host": "cis", "why": "no use_authtok", "status": "fail", "edit": [["/pam/system_auth", "pam_pwhistory.so use_authtok", "pam_pwhistory.so"]]},
	{"check": "IA-5.22", "host": "cis", "why": "one stack not collected", "status": "evidence_missing", "remove": ["/pam/password_auth"], "also": {"IA-5.20": "evidence_missing", "IA-5.25": "evidence_missing", "IA-5.27": "evidence_missing", "IA-5.30": "evidence_missing"}},
	{"check": "IA-5.23", "host": "cis", "why": "5 passwords", "status": "fail", "edit": [["/pam/pwhistory_conf_raw", "remember = 24", "remember = 5"]]},
	{"check": "IA-5.23", "host": "cis", "why": "a module argument overrides the file", "status": "fail", "edit": [["/pam/system_auth", "pam_pwhistory.so", "pam_pwhistory.so remember=3"]]},
	{"check": "IA-5.24", "host": "stig", "why": "not for root", "status": "fail", "edit": [["/pam/pwhistory_conf_raw", "\nenforce_for_root", ""]]},
	{"check": "IA-5.25", "host": "cis", "why": "no use_authtok", "status": "fail", "edit": [["/pam/system_auth", "shadow use_authtok", "shadow"]]},
	{"check": "IA-5.25", "host": "stig", "why": "pam_unix keeps its own history", "status": "fail", "set": {"/pam_d/system-auth": ["password required pam_pwquality.so", "password required pam_pwhistory.so use_authtok", "password sufficient pam_unix.so sha512 shadow use_authtok rounds=100000 remember=5"]}},
	{"check": "IA-5.26", "host": "stig", "why": "an old hash", "status": "fail", "set": {"/login_defs/ENCRYPT_METHOD": "MD5"}},
	{"check": "IA-5.26", "host": "cis", "why": "yescrypt satisfies CIS and not the golden default", "status": "fail", "set": {"/pam/encrypt_method": "YESCRYPT"}},
	{"check": "IA-5.27", "host": "cis", "why": "yescrypt", "status": "fail", "edit": [["/pam/password_auth", "sha512", "yescrypt"]]},
	{"check": "IA-5.27", "host": "stig", "why": "the collected lines name no scheme", "status": "fail", "set": {"/pam/password_auth": {"pam_unix_password_lines": ["password sufficient pam_unix.so shadow"]}}},
	{"check": "IA-5.28", "host": "stig", "why": "md5", "status": "fail", "set": {"/pam_d/system-auth": ["password required pam_pwquality.so", "password required pam_pwhistory.so use_authtok", "password sufficient pam_unix.so md5 shadow use_authtok rounds=100000"]}},
	{"check": "IA-5.29", "host": "stig", "why": "a stored MD5 hash", "status": "fail", "set": {"/interactive_shadow_hashes": [{"name": "admin1", "hash": "$1$"}]}},
	{"check": "IA-5.29", "host": "stig", "why": "no hash in a row", "status": "evidence_missing", "set": {"/interactive_shadow_hashes": [{"name": "admin1"}]}},
	{"check": "IA-5.30", "host": "cis", "why": "5000 rounds", "status": "fail", "edit": [["/pam/password_auth", "rounds=100000", "rounds=5000"]]},
	{"check": "IA-5.31", "host": "cis", "why": "rounds not set", "status": "fail", "edit": [["/pam/system_auth", " rounds=100000", ""]]},
	{"check": "IA-5.32", "host": "stig", "why": "md5", "status": "fail", "set": {"/libuser_conf/defaults/crypt_style": "md5"}},
	{"check": "IA-5.32", "host": "stig", "why": "not installed", "status": "not_applicable", "set": {"/packages/libuser": false}},
	{"check": "IA-5.33", "host": "cis", "why": "installed", "status": "fail", "set": {"/packages/vsftpd": true}},
	{"check": "IA-5.33", "host": "cis", "why": "not collected", "status": "evidence_missing", "remove": ["/packages/vsftpd"]},
	{"check": "IA-5.34", "host": "stig", "why": "an open key", "status": "fail", "set": {"/ssh_private_keys_without_passphrase": ["/home/admin1/.ssh/id_ed25519"]}},
	{"check": "IA-5.35", "host": "stig", "why": "cached for ever", "status": "fail", "set": {"/sssd/offline_credentials_expiration": "0"}},
	{"check": "IA-5.35", "host": "cis", "why": "not cached", "status": "pass", "set": {"/sssd/cache_credentials_values": ["false"]}, "remove": ["/sssd/offline_credentials_expiration"]},
]

test_ia_5_passes_in_both_shapes if {
	mod.compliance_report.compliant with input as host_stig
	mod.compliance_report.compliant with input as host_cis
}

test_ia_5_cases_0_to_11 if {
	count(_facts(0, 11)) == 12
	wrong := _wrong(0, 11)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ia_5_cases_12_to_23 if {
	count(_facts(12, 23)) == 12
	wrong := _wrong(12, 23)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ia_5_cases_24_to_35 if {
	count(_facts(24, 35)) == 12
	wrong := _wrong(24, 35)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ia_5_cases_36_to_47 if {
	count(_facts(36, 47)) == 12
	wrong := _wrong(36, 47)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ia_5_cases_48_to_59 if {
	count(_facts(48, 59)) == 12
	wrong := _wrong(48, 59)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ia_5_cases_60_to_61 if {
	count(_facts(60, 61)) == 2
	wrong := _wrong(60, 61)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ia_5_no_case_is_left_out if count(cases) == 62

# the damaged facts of cases lo..hi: a case whose damage cannot be applied has no facts, and the count shows it
_facts(lo, hi) := {i: support.facts(cases[i]) | some i in numbers.range(lo, hi)}

_wrong(lo, hi) := [{"why": cases[i].why, "got": got, "status": status} |
	some i, facts in _facts(lo, hi)
	results := mod.control_results with input as facts
	got := support.not_passing(results)
	status := support.status_of(results, cases[i].check)
	not _as_expected(cases[i], got, status)
]

_as_expected(c, got, status) if {
	status == c.status
	got == support.expected(c)
}

test_ia_5_every_check_has_a_failing_case if {
	object.keys(mod.CHECKS) == {id | some c in cases; some id, status in support.expected(c); status == "fail"}
}

test_ia_5_no_facts_no_pass if {
	every facts in [{}, {"hostname": "host.example.com"}, {"parameters": {}}] {
		rows := mod.control_results with input as facts
		{r.status | some r in rows} == {"evidence_missing"}
	}
}

# the STIG-shape list holds only accounts above 180 days, so it cannot show that nobody is above a stricter limit
test_ia_5_a_stricter_age_is_not_decided_by_the_stig_list if {
	host := object.union(host_stig, {"shadow_maxdays_out_of_range": [], "parameters": {"password_max_days": 90}, "password_policy": {"maxdays": 90}, "user_group": {"shadow_entries": null}})
	rows := mod.control_results with input as host
	support.status_of(rows, "IA-5.01") == "pass"
	support.status_of(rows, "IA-5.02") == "evidence_missing"
}

test_ia_5_yescrypt_allowed_by_override if {
	host := json.patch(host_cis, [
		{"op": "add", "path": "/parameters", "value": {"password_hash_methods": ["SHA512", "YESCRYPT"]}},
		{"op": "replace", "path": "/pam/encrypt_method", "value": "YESCRYPT"},
		{"op": "replace", "path": "/interactive_shadow_hashes", "value": [{"name": "admin1", "hash": "$y$"}]},
	])
	r := mod.compliance_report with input as host
	r.compliant
	[e.relation | some e in r.parameter_exceptions] == ["looser"]
}
