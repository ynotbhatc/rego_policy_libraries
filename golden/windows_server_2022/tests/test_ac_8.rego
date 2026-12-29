package golden.windows_server_2022.ac_8_test

import data.golden.windows_server_2022.ac_8 as mod
import data.golden.windows_server_2022.fixtures_test as fixtures
import data.golden.windows_server_2022.support_test as support
import rego.v1

# the two passing hosts with the facts this control reads, under names of this package: make check-bad-input damages them
# one fact at a time
host_member := support.narrow(fixtures.host_member, mod.CHECKS)

host_dc := support.narrow(fixtures.host_dc, mod.CHECKS)

cases := [
	{"check": "AC-8.01", "host": "member", "why": "LegalNoticeText is Welcome", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System/LegalNoticeText": "Welcome"}},
	{"check": "AC-8.02", "host": "dc", "why": "LegalNoticeCaption is blank", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System/LegalNoticeCaption": " "}},
	{"check": "AC-8.01", "host": "dc", "why": "only white space differs", "status": "pass", "edit": [["/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System/LegalNoticeText", " By using this IS ", "\r\n  By using this IS "]]},
	{"check": "AC-8.01", "host": "member", "why": "the notice has other text after it", "status": "fail", "edit": [["/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System/LegalNoticeText", "for details.", "for details. Welcome"]]},
	{"check": "AC-8.01", "host": "member", "why": "the notice is not set", "status": "fail", "remove": ["/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System/LegalNoticeText"]},
	{"check": "AC-8.02", "host": "member", "why": "the title is a number", "status": "evidence_missing", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System/LegalNoticeCaption": 1}},
	{"check": "AC-8.02", "host": "member", "why": "the registry was not collected", "status": "evidence_missing", "remove": ["/registry"], "also": {"AC-8.01": "evidence_missing"}},
]

test_ac_8_passes_on_both_hosts if {
	every host in [host_member, host_dc, fixtures.host_member, fixtures.host_dc] {
		mod.compliance_report.compliant with input as host
	}
}

test_ac_8_cases_0_to_6 if {
	count(_facts(0, 6)) == 7
	wrong := _wrong(0, 6)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_8_no_case_is_left_out if count(cases) == 7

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

test_ac_8_nothing_that_needs_a_parameter_passes_without_it if {
	rows := mod.control_results with input as host_member with data.golden.parameters.windows_server_2022 as {}
	every r in rows { _decided_only_without_parameters(r) }
}

_decided_only_without_parameters(r) if {
	count(r.parameters) == 0
	r.status in {"pass", "not_applicable"}
}

_decided_only_without_parameters(r) if {
	count(r.parameters) > 0
	r.status == "evidence_missing"
	contains(r.findings[0], "golden parameters not loaded")
}

test_ac_8_own_notice_replaces_the_golden_text if {
	own := "Authorised use only. Activity is recorded."
	facts := json.patch(support.host("member"), [
		{"op": "add", "path": "/parameters", "value": {"banner_text": own}},
		{"op": "add", "path": "/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System/LegalNoticeText", "value": own},
	])
	r := mod.compliance_report with input as facts
	r.compliant
	[e.relation | some e in r.parameter_exceptions] == ["replaced"]
}
