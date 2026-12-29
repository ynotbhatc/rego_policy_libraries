package golden.rhel_9.ac_12_test

import data.golden.rhel_9.ac_12 as mod
import data.golden.rhel_9.fixtures_test as fixtures
import data.golden.rhel_9.support_test as support
import rego.v1

# the two passing hosts, without the facts this control is not judged by, under names of this package: make
# check-bad-input damages them one fact at a time
host_stig := json.remove(fixtures.host_stig_facts, ["ssh"])

host_cis := fixtures.host_cis_facts

cases := [
	{"check": "AC-12.01", "host": "stig", "why": "two messages", "status": "fail", "set": {"/ssh_config/ClientAliveCountMax": 2}},
	{"check": "AC-12.01", "host": "cis", "why": "0 turns it off", "status": "fail", "edit": [["/ssh/sshd_config_raw", "clientalivecountmax 1", "clientalivecountmax 0"]]},
	{"check": "AC-12.01", "host": "stig", "why": "text for a number", "status": "evidence_missing", "set": {"/ssh_config/ClientAliveCountMax": "1"}},
	{"check": "AC-12.02", "host": "stig", "why": "601 seconds", "status": "fail", "set": {"/ssh_config/ClientAliveInterval": 601}},
	{"check": "AC-12.02", "host": "cis", "why": "0 turns it off", "status": "fail", "edit": [["/ssh/sshd_config_raw", "clientaliveinterval 600", "clientaliveinterval 0"]]},
	{"check": "AC-12.02", "host": "cis", "why": "sshd not collected", "status": "evidence_missing", "remove": ["/ssh/sshd_config_raw"], "also": {"AC-12.01": "evidence_missing"}},
]

test_ac_12_passes_in_both_shapes if {
	mod.compliance_report.compliant with input as host_stig
	mod.compliance_report.compliant with input as host_cis
}

test_ac_12_cases_0_to_5 if {
	count(_facts(0, 5)) == 6
	wrong := _wrong(0, 5)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_12_no_case_is_left_out if count(cases) == 6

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

test_ac_12_every_check_has_a_failing_case if {
	object.keys(mod.CHECKS) == {id | some c in cases; some id, status in support.expected(c); status == "fail"}
}

test_ac_12_no_facts_no_pass if {
	every facts in [{}, {"hostname": "host.example.com"}, {"parameters": {}}] {
		rows := mod.control_results with input as facts
		{r.status | some r in rows} == {"evidence_missing"}
	}
}
