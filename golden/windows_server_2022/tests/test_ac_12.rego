package golden.windows_server_2022.ac_12_test

import data.golden.windows_server_2022.ac_12 as mod
import data.golden.windows_server_2022.fixtures_test as fixtures
import data.golden.windows_server_2022.support_test as support
import rego.v1

# the two passing hosts with the facts this control reads, under names of this package: make check-bad-input damages them
# one fact at a time
host_member := support.narrow(fixtures.host_member, mod.CHECKS)

host_dc := support.narrow(fixtures.host_dc, mod.CHECKS)

cases := [
	{"check": "AC-12.01", "host": "member", "why": "MaxIdleTime is 900001", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services/MaxIdleTime": 900001}},
	{"check": "AC-12.02", "host": "dc", "why": "AutoDisconnect is 16", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters/AutoDisconnect": 16}},
	{"check": "AC-12.03", "host": "member", "why": "enableforcedlogoff is 2", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters/enableforcedlogoff": 2}},
	{"check": "AC-12.01", "host": "member", "why": "0 is no limit", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services/MaxIdleTime": 0}},
	{"check": "AC-12.02", "host": "dc", "why": "0 suspends at once", "status": "pass", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters/AutoDisconnect": 0}},
	{"check": "AC-12.03", "host": "dc", "why": "null is not a value", "status": "evidence_missing", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters/enableforcedlogoff": null}},
	{"check": "AC-12.04", "host": "dc", "why": "the limit is 301 seconds", "status": "fail", "set": {"/directory_service/max_conn_idle_time": 301}},
	{"check": "AC-12.04", "host": "dc", "why": "the directory does not specify a limit", "status": "fail", "set": {"/directory_service/max_conn_idle_time": null}},
	{"check": "AC-12.04", "host": "dc", "why": "a number sent as text", "status": "evidence_missing", "set": {"/directory_service/max_conn_idle_time": "300"}},
	{"check": "AC-12.04", "host": "dc", "why": "the policy was not read", "status": "evidence_missing", "remove": ["/directory_service"]},
	{"check": "AC-12.04", "host": "member", "why": "a check for a domain controller", "status": "not_applicable", "remove": ["/directory_service"]},
]

test_ac_12_passes_on_both_hosts if {
	every host in [host_member, host_dc, fixtures.host_member, fixtures.host_dc] {
		mod.compliance_report.compliant with input as host
	}
}

test_ac_12_cases_0_to_10 if {
	count(_facts(0, 10)) == 11
	wrong := _wrong(0, 10)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_12_no_case_is_left_out if count(cases) == 11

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

# ---- parameters. `stricter` fails the passing host; `looser` is applied, so that `fact` passes, and is reported. null: the
# parameter has no such value, or the passing host meets it.
overrides := [
	{"parameter": "rdp_idle_limit", "check": "AC-12.01", "host": "member", "stricter": 899999, "looser": 900001, "path": "/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services/MaxIdleTime", "fact": 900001},
	{"parameter": "smb_idle_limit", "check": "AC-12.02", "host": "dc", "stricter": 14, "looser": 16, "path": "/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters/AutoDisconnect", "fact": 16},
	{"parameter": "ldap_idle_limit", "check": "AC-12.04", "host": "dc", "stricter": 299, "looser": 301, "path": "/directory_service/max_conn_idle_time", "fact": 301},
]

test_ac_12_a_stricter_override_is_applied if {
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

test_ac_12_a_looser_override_is_applied_and_reported if {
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

test_ac_12_an_unusable_override_leaves_the_default_in_force if {
	every o in overrides {
		r := mod.compliance_report with input as json.patch(support.host(o.host), [_override(o.parameter, {"value": 1})])
		r.compliant
		[e.relation | some e in r.parameter_exceptions] == ["invalid"]
	}
}

test_ac_12_nothing_that_needs_a_parameter_passes_without_it if {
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
