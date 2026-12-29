package golden.windows_server_2022.sc_13_test

import data.golden.windows_server_2022.fixtures_test as fixtures
import data.golden.windows_server_2022.sc_13 as mod
import data.golden.windows_server_2022.support_test as support
import rego.v1

# the two passing hosts with the facts this control reads, under names of this package: make check-bad-input damages them
# one fact at a time
host_member := support.narrow(fixtures.host_member, mod.CHECKS)

host_dc := support.narrow(fixtures.host_dc, mod.CHECKS)

cases := [
	{"check": "SC-13.01", "host": "member", "why": "Enabled is 2", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\FIPSAlgorithmPolicy/Enabled": 2}},
	{"check": "SC-13.01", "host": "member", "why": "the CIS collector list does not hold the value", "status": "evidence_missing", "remove": ["/registry/HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\FIPSAlgorithmPolicy/Enabled"]},
	{"check": "SC-13.01", "host": "dc", "why": "a number sent as text", "status": "evidence_missing", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\FIPSAlgorithmPolicy/Enabled": "1"}},
	{"check": "SC-13.01", "host": "dc", "why": "a SharePoint server", "status": "not_applicable", "set": {"/system_info/sharepoint_server": true, "/registry/HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\FIPSAlgorithmPolicy/Enabled": 0}},
]

test_sc_13_passes_on_both_hosts if {
	every host in [host_member, host_dc, fixtures.host_member, fixtures.host_dc] {
		mod.compliance_report.compliant with input as host
	}
}

test_sc_13_cases_0_to_3 if {
	count(_facts(0, 3)) == 4
	wrong := _wrong(0, 3)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_sc_13_no_case_is_left_out if count(cases) == 4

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

test_sc_13_every_check_has_a_failing_case if {
	object.keys(mod.CHECKS) == {id | some c in cases; some id, status in support.expected(c); status == "fail"}
}

test_sc_13_no_facts_no_pass if {
	every facts in [{}, {"hostname": "host.example.com"}, {"parameters": {}}] {
		rows := mod.control_results with input as facts
		{r.status | some r in rows} == {"evidence_missing"}
	}
}
