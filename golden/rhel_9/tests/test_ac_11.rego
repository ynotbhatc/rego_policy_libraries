package golden.rhel_9.ac_11_test

import data.golden.rhel_9.ac_11 as mod
import data.golden.rhel_9.fixtures_test as fixtures
import data.golden.rhel_9.support_test as support
import rego.v1

# the two passing hosts, without the facts this control is not judged by, under names of this package: make
# check-bad-input damages them one fact at a time
host_stig := json.remove(fixtures.host_stig_facts, ["services"])

host_cis := json.remove(fixtures.host_cis_facts, ["services"])

cases := [
	{"check": "AC-11.01", "host": "stig", "why": "removal does nothing", "status": "fail", "set": {"/gnome/smartcard_removal_action": "'none'"}},
	{"check": "AC-11.02", "host": "stig", "why": "not locked", "status": "fail", "set": {"/gnome_writable/smartcard_removal_action": "true"}},
	{"check": "AC-11.03", "host": "cis", "why": "no lock", "status": "fail", "set": {"/gnome/screensaver_lock_enabled": "false"}},
	{"check": "AC-11.03", "host": "stig", "why": "unreadable", "status": "evidence_missing", "set": {"/gnome/screensaver_lock_enabled": "maybe"}},
	{"check": "AC-11.04", "host": "stig", "why": "not locked", "status": "fail", "set": {"/gnome_writable/screensaver_lock_enabled": "true"}},
	{"check": "AC-11.05", "host": "stig", "why": "601 seconds", "status": "fail", "set": {"/gnome/session_idle_delay": "uint32 601"}},
	{"check": "AC-11.05", "host": "stig", "why": "0: never idle", "status": "fail", "set": {"/gnome/session_idle_delay": "uint32 0"}},
	{"check": "AC-11.05", "host": "stig", "why": "a bare decimal text", "status": "evidence_missing", "set": {"/gnome/session_idle_delay": "600"}},
	{"check": "AC-11.05", "host": "cis", "why": "900 satisfies CIS and not the golden default", "status": "fail", "set": {"/initial_setup/gdm_idle_delay": 900}},
	{"check": "AC-11.06", "host": "stig", "why": "not locked", "status": "fail", "set": {"/gnome_writable/session_idle_delay": "true"}},
	{"check": "AC-11.06", "host": "cis", "why": "one flag covers both locks", "status": "fail", "set": {"/initial_setup/gdm_lock_override_allowed": true}, "also": {"AC-11.08": "fail"}},
	{"check": "AC-11.07", "host": "stig", "why": "6 seconds", "status": "fail", "set": {"/gnome/screensaver_lock_delay": "uint32 6"}},
	{"check": "AC-11.07", "host": "cis", "why": "0 locks at once", "status": "pass", "set": {"/initial_setup/gdm_lock_delay": 0}},
	{"check": "AC-11.08", "host": "stig", "why": "not locked", "status": "fail", "set": {"/gnome_writable/screensaver_lock_delay": "true"}},
	{"check": "AC-11.09", "host": "stig", "why": "not locked", "status": "fail", "set": {"/gnome_writable/screensaver_picture_uri": "true"}},
	{"check": "AC-11.10", "host": "stig", "why": "901 seconds", "status": "fail", "set": {"/profile_tmout": [{"file": "/etc/profile.d/tmout.sh", "value": 901}]}},
	{"check": "AC-11.10", "host": "stig", "why": "not a number", "status": "fail", "set": {"/profile_tmout": [{"file": "/etc/profile.d/tmout.sh", "value": "$IDLE"}]}},
	{"check": "AC-11.10", "host": "stig", "why": "one good and one bad", "status": "fail", "set": {"/profile_tmout": [{"file": "/etc/profile.d/a.sh", "value": 600}, {"file": "/etc/profile", "value": 7200}]}},
	{"check": "AC-11.10", "host": "stig", "why": "none in profile.d", "status": "fail", "set": {"/profile_tmout": [{"file": "/etc/profile", "value": 600}]}},
	{"check": "AC-11.10", "host": "stig", "why": "no assignment at all", "status": "fail", "set": {"/profile_tmout": []}},
	{"check": "AC-11.10", "host": "stig", "why": "a row without its file", "status": "evidence_missing", "set": {"/profile_tmout": [{"value": 600}]}},
	{"check": "AC-11.10", "host": "cis", "why": "900 satisfies CIS and not the golden default", "status": "fail", "set": {"/pam/tmout": 900}},
	{"check": "AC-11.10", "host": "cis", "why": "the number as text", "status": "pass", "set": {"/pam/tmout": "600"}},
	{"check": "AC-11.11", "host": "cis", "why": "not readonly", "status": "fail", "set": {"/pam/tmout_readonly_exported": false}},
	{"check": "AC-11.09", "host": "cis", "why": "no desktop", "status": "not_applicable", "set": {"/initial_setup/gdm_installed": false}, "remove": ["/gnome", "/gnome_writable"]},
]

test_ac_11_passes_in_both_shapes if {
	mod.compliance_report.compliant with input as host_stig
	mod.compliance_report.compliant with input as host_cis
}

test_ac_11_cases_0_to_11 if {
	count(_facts(0, 11)) == 12
	wrong := _wrong(0, 11)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_11_cases_12_to_23 if {
	count(_facts(12, 23)) == 12
	wrong := _wrong(12, 23)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_11_cases_24_to_24 if {
	count(_facts(24, 24)) == 1
	wrong := _wrong(24, 24)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_11_no_case_is_left_out if count(cases) == 25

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

test_ac_11_every_check_has_a_failing_case if {
	object.keys(mod.CHECKS) == {id | some c in cases; some id, status in support.expected(c); status == "fail"}
}

test_ac_11_no_facts_no_pass if {
	every facts in [{}, {"hostname": "host.example.com"}, {"parameters": {}}] {
		rows := mod.control_results with input as facts
		{r.status | some r in rows} == {"evidence_missing"}
	}
}
