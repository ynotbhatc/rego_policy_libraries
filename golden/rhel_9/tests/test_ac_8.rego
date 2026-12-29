package golden.rhel_9.ac_8_test

import data.golden.rhel_9.ac_8 as mod
import data.golden.rhel_9.fixtures_test as fixtures
import data.golden.rhel_9.support_test as support
import rego.v1

# the two passing hosts, without the facts this control is not judged by, under names of this package: make
# check-bad-input damages them one fact at a time
host_stig := json.remove(fixtures.host_stig_facts, ["services", "ssh"])

host_cis := json.remove(fixtures.host_cis_facts, ["services"])

cases := [
	{"check": "AC-8.01", "host": "stig", "why": "another text", "status": "fail", "set": {"/login_banner/issue": "Welcome"}},
	{"check": "AC-8.01", "host": "stig", "why": "text not collected", "status": "evidence_missing", "remove": ["/login_banner"]},
	{"check": "AC-8.02", "host": "stig", "why": "the notice names the system", "status": "fail", "set": {"/initial_setup/issue_contains_sensitive_info": true}},
	{"check": "AC-8.02", "host": "cis", "why": "no file", "status": "fail", "set": {"/initial_setup/issue_exists": false}},
	{"check": "AC-8.02", "host": "cis", "why": "the flag is missing", "status": "evidence_missing", "remove": ["/initial_setup/issue_contains_sensitive_info"]},
	{"check": "AC-8.03", "host": "cis", "why": "the network notice names the system", "status": "fail", "set": {"/initial_setup/issue_net_contains_sensitive_info": true}},
	{"check": "AC-8.04", "host": "cis", "why": "the message of the day names the system", "status": "fail", "set": {"/initial_setup/motd_contains_sensitive_info": true}},
	{"check": "AC-8.04", "host": "cis", "why": "no message of the day", "status": "pass", "set": {"/initial_setup/motd_exists": false}},
	{"check": "AC-8.05", "host": "stig", "why": "Banner none", "status": "fail", "set": {"/ssh_config/Banner": "none"}},
	{"check": "AC-8.05", "host": "cis", "why": "a file nobody checked", "status": "fail", "edit": [["/ssh/sshd_config_raw", "banner /etc/issue", "banner /etc/ssh/notice"]]},
	{"check": "AC-8.05", "host": "cis", "why": "sshd's own flag", "status": "fail", "set": {"/ssh/banner_contains_sensitive_info": true}},
	{"check": "AC-8.05", "host": "stig", "why": "null: no line sets it", "status": "fail", "set": {"/ssh_config/Banner": null}},
	{"check": "AC-8.06", "host": "stig", "why": "no notice at the graphical logon", "status": "fail", "set": {"/gnome/banner_message_enable": "false"}},
	{"check": "AC-8.06", "host": "cis", "why": "not configured", "status": "fail", "set": {"/initial_setup/gdm_banner_configured": false}},
	{"check": "AC-8.07", "host": "stig", "why": "a user can change it", "status": "fail", "set": {"/gnome_writable/banner_message_enable": "true"}},
	{"check": "AC-8.07", "host": "cis", "why": "a user can change it", "status": "fail", "set": {"/initial_setup/gdm_banner_override_allowed": true}},
	{"check": "AC-8.08", "host": "stig", "why": "another text", "status": "fail", "set": {"/gnome/banner_message_text": "'Welcome'"}},
	{"check": "AC-8.08", "host": "cis", "why": "text not collected", "status": "evidence_missing", "remove": ["/gnome/banner_message_text"]},
	{"check": "AC-8.08", "host": "cis", "why": "no graphical logon", "status": "not_applicable", "set": {"/initial_setup/gdm_installed": false}, "remove": ["/gnome"]},
	{"check": "AC-8.06", "host": "stig", "why": "one fact says no desktop and the other says there is one", "status": "fail", "set": {"/gui_installed": false, "/initial_setup/gdm_installed": true, "/gnome/banner_message_enable": "false"}},
]

test_ac_8_passes_in_both_shapes if {
	mod.compliance_report.compliant with input as host_stig
	mod.compliance_report.compliant with input as host_cis
}

test_ac_8_cases_0_to_11 if {
	count(_facts(0, 11)) == 12
	wrong := _wrong(0, 11)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_8_cases_12_to_19 if {
	count(_facts(12, 19)) == 8
	wrong := _wrong(12, 19)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_8_no_case_is_left_out if count(cases) == 20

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

test_ac_8_every_check_has_a_failing_case if {
	object.keys(mod.CHECKS) == {id | some c in cases; some id, status in support.expected(c); status == "fail"}
}

test_ac_8_no_facts_no_pass if {
	every facts in [{}, {"hostname": "host.example.com"}, {"parameters": {}}] {
		rows := mod.control_results with input as facts
		{r.status | some r in rows} == {"evidence_missing"}
	}
}

test_ac_8_own_notice_replaces_the_golden_text if {
	own := "Authorised use only. Activity is recorded."
	quoted := "'Authorised use only.\\nActivity is recorded.'"
	host := object.union(host_stig, {"parameters": {"banner_text": own}, "login_banner": {"issue": "Authorised use only.\n  Activity is recorded.\n"}, "gnome": {"banner_message_text": quoted}})
	r := mod.compliance_report with input as host
	r.compliant
	[e.relation | some e in r.parameter_exceptions] == ["replaced"]
}
