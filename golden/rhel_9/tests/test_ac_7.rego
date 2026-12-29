package golden.rhel_9.ac_7_test

import data.golden.rhel_9.ac_7 as mod
import data.golden.rhel_9.fixtures_test as fixtures
import data.golden.rhel_9.support_test as support
import rego.v1

# the two passing hosts, without the facts this control is not judged by, under names of this package: make
# check-bad-input damages them one fact at a time
host_stig := json.remove(fixtures.host_stig_facts, ["ssh_config"])

host_cis := fixtures.host_cis_facts

cases := [
	{"check": "AC-7.01", "host": "stig", "why": "deny above 3", "status": "fail", "set": {"/faillock_conf/deny": 4}},
	{"check": "AC-7.01", "host": "stig", "why": "deny 0 turns the lock off", "status": "fail", "set": {"/faillock_conf/deny": 0}},
	{"check": "AC-7.01", "host": "stig", "why": "deny sent as text", "status": "evidence_missing", "set": {"/faillock_conf/deny": "3"}},
	{"check": "AC-7.01", "host": "stig", "why": "deny not collected", "status": "evidence_missing", "remove": ["/faillock_conf/deny"]},
	{"check": "AC-7.01", "host": "cis", "why": "deny 5 satisfies CIS and not the golden default", "status": "fail", "edit": [["/pam/faillock_conf_raw", "deny = 3", "deny = 5"]]},
	{"check": "AC-7.01", "host": "cis", "why": "the last deny line wins", "status": "fail", "edit": [["/pam/faillock_conf_raw", "deny = 3", "deny = 3\ndeny = 9"]]},
	{"check": "AC-7.01", "host": "cis", "why": "deny not set", "status": "fail", "edit": [["/pam/faillock_conf_raw", "deny = 3\n", ""]]},
	{"check": "AC-7.01", "host": "cis", "why": "deny commented out", "status": "fail", "edit": [["/pam/faillock_conf_raw", "deny = 3", "# deny = 3"]]},
	{"check": "AC-7.01", "host": "cis", "why": "a module argument overrides the file", "status": "fail", "edit": [["/pam/system_auth", "pam_faillock.so preauth", "pam_faillock.so preauth deny=10"]]},
	{"check": "AC-7.01", "host": "stig", "why": "the two shapes disagree", "status": "fail", "set": {"/pam/faillock_conf_raw": "deny = 10\neven_deny_root\nfail_interval = 900\nunlock_time = 0\ndir = /var/log/faillock\naudit"}},
	{"check": "AC-7.02", "host": "stig", "why": "root is not locked", "status": "fail", "set": {"/faillock_conf/even_deny_root": false}},
	{"check": "AC-7.02", "host": "cis", "why": "no even_deny_root line", "status": "fail", "edit": [["/pam/faillock_conf_raw", "even_deny_root\n", ""]]},
	{"check": "AC-7.02", "host": "cis", "why": "root unlocks after 59 seconds", "status": "fail", "edit": [["/pam/faillock_conf_raw", "root_unlock_time = 60", "root_unlock_time = 59"]]},
	{"check": "AC-7.02", "host": "cis", "why": "root_unlock_time not set follows unlock_time", "status": "pass", "edit": [["/pam/faillock_conf_raw", "root_unlock_time = 60\n", ""]]},
	{"check": "AC-7.03", "host": "stig", "why": "interval above 900", "status": "fail", "set": {"/faillock_conf/fail_interval": 901}},
	{"check": "AC-7.03", "host": "cis", "why": "interval 0", "status": "fail", "edit": [["/pam/faillock_conf_raw", "fail_interval = 900", "fail_interval = 0"]]},
	{"check": "AC-7.04", "host": "stig", "why": "unlocks by itself after 15 minutes", "status": "fail", "set": {"/faillock_conf/unlock_time": 900}},
	{"check": "AC-7.04", "host": "cis", "why": "unlock_time 900 satisfies CIS and not the golden default", "status": "fail", "edit": [["/pam/faillock_conf_raw", "\nunlock_time = 0", "\nunlock_time = 900"]]},
	{"check": "AC-7.05", "host": "stig", "why": "the default directory", "status": "fail", "set": {"/faillock_conf/dir": "/var/run/faillock/"}},
	{"check": "AC-7.05", "host": "cis", "why": "dir not set", "status": "fail", "edit": [["/pam/faillock_conf_raw", "dir = /var/log/faillock\n", ""]]},
	{"check": "AC-7.06", "host": "stig", "why": "no audit option", "status": "fail", "set": {"/faillock_conf/audit": false}},
	{"check": "AC-7.06", "host": "cis", "why": "no audit line", "status": "fail", "edit": [["/pam/faillock_conf_raw", "\naudit", ""]]},
	{"check": "AC-7.07", "host": "stig", "why": "wrong SELinux type", "status": "fail", "set": {"/faillock_dir/selinux_type": "var_log_t"}},
	{"check": "AC-7.07", "host": "cis", "why": "type not collected", "status": "evidence_missing", "remove": ["/faillock_dir"]},
	{"check": "AC-7.08", "host": "stig", "why": "preauth after pam_unix", "status": "fail", "set": {"/pam_d/system-auth": ["auth sufficient pam_unix.so", "auth required pam_faillock.so preauth", "auth required pam_faillock.so authfail", "account required pam_faillock.so"]}},
	{"check": "AC-7.08", "host": "cis", "why": "no account line", "status": "fail", "edit": [["/pam/system_auth", "account required pam_faillock.so\n", ""]]},
	{"check": "AC-7.08", "host": "stig", "why": "an empty stack is not evidence", "status": "evidence_missing", "set": {"/pam_d/system-auth": []}},
	{"check": "AC-7.09", "host": "stig", "why": "no authfail line", "status": "fail", "set": {"/pam_d/password-auth": ["auth required pam_faillock.so preauth", "auth sufficient pam_unix.so", "account required pam_faillock.so"]}},
	{"check": "AC-7.09", "host": "cis", "why": "pam_faillock not used", "status": "fail", "edit": [["/pam/password_auth", "pam_faillock.so", "pam_deny.so"]]},
	{"check": "AC-7.10", "host": "cis", "why": "six attempts", "status": "fail", "edit": [["/ssh/sshd_config_raw", "maxauthtries 4", "maxauthtries 6"]]},
	{"check": "AC-7.10", "host": "stig", "why": "only a Match block sets it", "status": "fail", "edit": [["/ssh/sshd_config_raw", "maxauthtries 4", "match user a\nmaxauthtries 4"]]},
	{"check": "AC-7.10", "host": "stig", "why": "sshd not collected", "status": "evidence_missing", "remove": ["/ssh/sshd_config_raw"]},
]

test_ac_7_passes_in_both_shapes if {
	mod.compliance_report.compliant with input as host_stig
	mod.compliance_report.compliant with input as host_cis
}

test_ac_7_cases_0_to_11 if {
	count(_facts(0, 11)) == 12
	wrong := _wrong(0, 11)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_7_cases_12_to_23 if {
	count(_facts(12, 23)) == 12
	wrong := _wrong(12, 23)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_7_cases_24_to_31 if {
	count(_facts(24, 31)) == 8
	wrong := _wrong(24, 31)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_7_no_case_is_left_out if count(cases) == 32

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

test_ac_7_every_check_has_a_failing_case if {
	object.keys(mod.CHECKS) == {id | some c in cases; some id, status in support.expected(c); status == "fail"}
}

test_ac_7_no_facts_no_pass if {
	every facts in [{}, {"hostname": "host.example.com"}, {"parameters": {}}] {
		rows := mod.control_results with input as facts
		{r.status | some r in rows} == {"evidence_missing"}
	}
}

# ---- parameters

_with(host, parameters) := object.union(host, {"parameters": parameters})

test_ac_7_looser_override_is_applied_and_reported if {
	r := mod.compliance_report with input as object.union(_with(host_stig, {"faillock_deny": 5}), {"faillock_conf": {"deny": 5}})
	r.compliant
	r.parameters.faillock_deny.value == 5
	[e.relation | some e in r.parameter_exceptions] == ["looser"]
	contains(r.parameter_exceptions[0].message, "override 5 is looser than the golden default 3")
}

test_ac_7_stricter_override_is_applied if {
	r := mod.compliance_report with input as _with(host_stig, {"faillock_deny": 2})
	not r.compliant
	r.parameters.faillock_deny.relation == "stricter"
	r.parameter_exceptions == []
	some v in r.violations
	contains(v, "observed faillock_conf.deny = 3; required: deny from 1 to 2")
}

# "3" compares above every number in Rego, so an override that is not a number must never reach a comparison
test_ac_7_unusable_override_leaves_the_default_in_force if {
	every bad in ["999", 0, -1, 2.5, true, [3], {"v": 3}] {
		r := mod.compliance_report with input as object.union(_with(host_stig, {"faillock_deny": bad}), {"faillock_conf": {"deny": 4}})
		not r.compliant
		r.parameters.faillock_deny.value == 3
		[e.relation | some e in r.parameter_exceptions] == ["invalid"]
	}
}

test_ac_7_unlock_time_zero_is_the_strictest if {
	loose := _with(object.union(host_stig, {"faillock_conf": {"unlock_time": 900}}), {"faillock_unlock_time": 900})
	r := mod.compliance_report with input as loose
	r.compliant
	r.parameters.faillock_unlock_time.relation == "looser"

	# with 900 in force, 0 still passes and 600 does not
	mod.compliance_report.compliant with input as object.union(loose, {"faillock_conf": {"unlock_time": 0}})
	not mod.compliance_report.compliant with input as object.union(loose, {"faillock_conf": {"unlock_time": 600}})
}

test_ac_7_nothing_passes_without_the_parameters if {
	rows := mod.control_results with input as host_stig with data.golden.parameters.rhel_9 as {}
	every r in rows { _decided_only_without_parameters(r) }
}

_decided_only_without_parameters(r) if {
	count(r.parameters) == 0
	r.status == "pass"
}

_decided_only_without_parameters(r) if {
	count(r.parameters) > 0
	r.status == "evidence_missing"
	contains(r.findings[0], "golden parameters not loaded")
}

test_ac_7_message_names_control_check_and_sources if {
	r := mod.compliance_report with input as object.union(host_stig, {"faillock_conf": {"deny": 9}})
	r.violations == ["AC-7 (golden AC-7.01; STIG RHEL-09-411075, CIS 5.3.3.1.1): an account locks after a few failed logons — observed faillock_conf.deny = 9; required: deny from 1 to 3"]
}
