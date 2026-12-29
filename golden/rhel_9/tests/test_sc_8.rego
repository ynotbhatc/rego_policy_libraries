package golden.rhel_9.sc_8_test

import data.golden.rhel_9.fixtures_test as fixtures
import data.golden.rhel_9.sc_8 as mod
import data.golden.rhel_9.support_test as support
import rego.v1

# the two passing hosts, without the facts this control is not judged by, under names of this package: make
# check-bad-input damages them one fact at a time
host_stig := json.remove(fixtures.host_stig_facts, ["initial_setup", "ssh"])

host_cis := json.remove(fixtures.host_cis_facts, ["initial_setup"])

cases := [
	{"check": "SC-8.01", "host": "stig", "why": "not installed", "status": "fail", "set": {"/packages/openssh-server": false}},
	{"check": "SC-8.02", "host": "stig", "why": "not running", "status": "fail", "set": {"/services/sshd": "failed"}},
	{"check": "SC-8.02", "host": "cis", "why": "not running", "status": "fail", "set": {"/services/sshd.service/state": "stopped"}},
	{"check": "SC-8.03", "host": "stig", "why": "not set", "status": "fail", "set": {"/ssh_config/RekeyLimit": null}},
	{"check": "SC-8.03", "host": "cis", "why": "no time limit", "status": "fail", "edit": [["/ssh/sshd_config_raw", "rekeylimit 1G 1h", "rekeylimit 1G 0"]]},
	{"check": "SC-8.04", "host": "stig", "why": "an interface", "status": "fail", "set": {"/wireless_interfaces": ["wlp2s0"]}},
	{"check": "SC-8.04", "host": "cis", "why": "the driver is loaded", "status": "fail", "set": {"/wireless_interfaces/modules/0/loaded": true}},
	{"check": "SC-8.04", "host": "cis", "why": "no modules listed", "status": "evidence_missing", "set": {"/wireless_interfaces/modules": []}},
	{"check": "SC-8.04", "host": "cis", "why": "no adapter", "status": "pass", "set": {"/wireless_interfaces": {"has_wireless": false}}},
	{"check": "SC-8.05", "host": "stig", "why": "off", "status": "fail", "set": {"/fips/fips_enabled": "0"}},
	{"check": "SC-8.06", "host": "stig", "why": "bind without the policy", "status": "fail", "set": {"/packages/bind": true, "/named": {"include_lines": []}}},
	{"check": "SC-8.06", "host": "stig", "why": "bind with the policy", "status": "pass", "set": {"/packages/bind": true, "/named": {"include_lines": ["include \"/etc/crypto-policies/back-ends/bind.config\";"]}}},
	{"check": "SC-8.06", "host": "stig", "why": "bind, configuration not collected", "status": "evidence_missing", "set": {"/packages/bind": true}},
	{"check": "SC-8.06", "host": "cis", "why": "not installed", "status": "not_applicable"},
]

test_sc_8_passes_in_both_shapes if {
	mod.compliance_report.compliant with input as host_stig
	mod.compliance_report.compliant with input as host_cis
}

test_sc_8_cases_0_to_11 if {
	count(_facts(0, 11)) == 12
	wrong := _wrong(0, 11)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_sc_8_cases_12_to_13 if {
	count(_facts(12, 13)) == 2
	wrong := _wrong(12, 13)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_sc_8_no_case_is_left_out if count(cases) == 14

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

test_sc_8_every_check_has_a_failing_case if {
	object.keys(mod.CHECKS) == {id | some c in cases; some id, status in support.expected(c); status == "fail"}
}

test_sc_8_no_facts_no_pass if {
	every facts in [{}, {"hostname": "host.example.com"}, {"parameters": {}}] {
		rows := mod.control_results with input as facts
		{r.status | some r in rows} == {"evidence_missing"}
	}
}
