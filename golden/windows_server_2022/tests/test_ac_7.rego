package golden.windows_server_2022.ac_7_test

import data.golden.windows_server_2022.ac_7 as mod
import data.golden.windows_server_2022.fixtures_test as fixtures
import data.golden.windows_server_2022.support_test as support
import rego.v1

# the two passing hosts with the facts this control reads, under names of this package: make check-bad-input damages them
# one fact at a time
host_member := support.narrow(fixtures.host_member, mod.CHECKS)

host_dc := support.narrow(fixtures.host_dc, mod.CHECKS)

cases := [
	{"check": "AC-7.01", "host": "member", "why": "LockoutBadCount is 4", "status": "fail", "set": {"/secedit/system_access/LockoutBadCount": 4}},
	{"check": "AC-7.02", "host": "dc", "why": "LockoutDuration is 14", "status": "fail", "set": {"/secedit/system_access/LockoutDuration": 14}},
	{"check": "AC-7.03", "host": "member", "why": "ResetLockoutCount is 14", "status": "fail", "set": {"/secedit/system_access/ResetLockoutCount": 14}},
	{"check": "AC-7.01", "host": "member", "why": "0 turns the lock off", "status": "fail", "set": {"/secedit/system_access/LockoutBadCount": 0}},
	{"check": "AC-7.01", "host": "member", "why": "a number sent as text", "status": "evidence_missing", "set": {"/secedit/system_access/LockoutBadCount": "5"}},
	{"check": "AC-7.01", "host": "dc", "why": "the policy was exported without the lockout", "status": "fail", "remove": ["/secedit/system_access/LockoutBadCount"]},
	{"check": "AC-7.02", "host": "member", "why": "-1 is until an administrator unlocks", "status": "pass", "set": {"/secedit/system_access/LockoutDuration": -1}},
	{"check": "AC-7.02", "host": "member", "why": "0 is until an administrator unlocks", "status": "pass", "set": {"/secedit/system_access/LockoutDuration": 0}},
	{"check": "AC-7.02", "host": "member", "why": "-2 is no duration", "status": "fail", "set": {"/secedit/system_access/LockoutDuration": -2}},
	{"check": "AC-7.01", "host": "member", "why": "nothing was exported", "status": "evidence_missing", "set": {"/secedit/system_access": {}}, "also": {"AC-7.02": "evidence_missing", "AC-7.03": "evidence_missing"}},
	{"check": "AC-7.01", "host": "member", "why": "the export is not readable", "status": "evidence_missing", "set": {"/secedit/system_access": "[System Access]"}, "also": {"AC-7.02": "evidence_missing", "AC-7.03": "evidence_missing"}},
]

test_ac_7_passes_on_both_hosts if {
	every host in [host_member, host_dc, fixtures.host_member, fixtures.host_dc] {
		mod.compliance_report.compliant with input as host
	}
}

test_ac_7_cases_0_to_10 if {
	count(_facts(0, 10)) == 11
	wrong := _wrong(0, 10)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_7_no_case_is_left_out if count(cases) == 11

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

# ---- parameters. `stricter` fails the passing host; `looser` is applied, so that `fact` passes, and is reported. null: the
# parameter has no such value, or the passing host meets it.
overrides := [
	{"parameter": "lockout_threshold", "check": "AC-7.01", "host": "member", "stricter": 2, "looser": 6, "path": "/secedit/system_access/LockoutBadCount", "fact": 6},
	{"parameter": "lockout_duration", "check": "AC-7.02", "host": "dc", "stricter": 0, "looser": 14, "path": "/secedit/system_access/LockoutDuration", "fact": 14},
	{"parameter": "lockout_window", "check": "AC-7.03", "host": "member", "stricter": 16, "looser": 14, "path": "/secedit/system_access/ResetLockoutCount", "fact": 14},
]

test_ac_7_a_stricter_override_is_applied if {
	wrong := [o.parameter |
		some o in overrides
		o.stricter != null
		r := mod.compliance_report with input as json.patch(support.host(o.host), [_override(o.parameter, o.stricter)])
		not _stricter_applied(r, o)
	]
	print("wrong:", wrong)
	count(wrong) == 0
}

_override(name, value) := {"op": "add", "path": "/parameters", "value": {name: value}}

_stricter_applied(r, o) if {
	support.not_passing(r.control_results) == {o.check: "fail"}
	r.parameters[o.parameter].relation == "stricter"
	r.parameter_exceptions == []
}

test_ac_7_a_looser_override_is_applied_and_reported if {
	wrong := [o.parameter |
		some o in overrides
		o.looser != null
		facts := json.patch(support.host(o.host), [_override(o.parameter, o.looser), {"op": "add", "path": o.path, "value": o.fact}])
		r := mod.compliance_report with input as facts
		not _looser_applied(r, o)
	]
	print("wrong:", wrong)
	count(wrong) == 0
}

_looser_applied(r, o) if {
	r.compliant
	[[e.parameter, e.relation] | some e in r.parameter_exceptions] == [[o.parameter, "looser"]]
}

test_ac_7_an_unusable_override_leaves_the_default_in_force if {
	every o in overrides {
		r := mod.compliance_report with input as json.patch(support.host(o.host), [_override(o.parameter, {"value": 1})])
		r.compliant
		[e.relation | some e in r.parameter_exceptions] == ["invalid"]
	}
}

test_ac_7_nothing_that_needs_a_parameter_passes_without_it if {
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

test_ac_7_message_names_control_check_and_sources if {
	r := mod.compliance_report with input as object.union(host_member, {"secedit": {"system_access": {"LockoutBadCount": 9}}})
	r.violations == ["AC-7 (golden AC-7.01; STIG WN22-AC-000020, CIS 1.2.2): an account locks after a few failed logons — observed secedit.system_access.LockoutBadCount = 9; required: LockoutBadCount from 1 to 3"]
}
