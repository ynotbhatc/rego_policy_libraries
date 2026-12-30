package golden.windows_server_2022.ac_11_test

import data.golden.windows_server_2022.ac_11 as mod
import data.golden.windows_server_2022.fixtures_test as fixtures
import data.golden.windows_server_2022.support_test as support
import rego.v1

# the two passing hosts with the facts this control reads, under names of this package: make check-bad-input damages them
# one fact at a time
host_member := support.narrow(fixtures.host_member, mod.CHECKS)

host_dc := support.narrow(fixtures.host_dc, mod.CHECKS)

cases := [
	{"check": "AC-11.01", "host": "member", "why": "InactivityTimeoutSecs is 901", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System/InactivityTimeoutSecs": 901}},
	{"check": "AC-11.02", "host": "dc", "why": "DisableLockScreenAppNotifications is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System/DisableLockScreenAppNotifications": 2}},
	{"check": "AC-11.03", "host": "member", "why": "NoToastApplicationNotificationOnLockScreen is 2 in one profile", "status": "fail", "set": {"/registry_users/S-1-5-21-1000000001-1000000002-1000000003-1002/Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\PushNotifications/NoToastApplicationNotificationOnLockScreen": 2}},
	{"check": "AC-11.01", "host": "member", "why": "0 turns the lock off", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System/InactivityTimeoutSecs": 0}},
	{"check": "AC-11.01", "host": "dc", "why": "a number sent as text", "status": "evidence_missing", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System/InactivityTimeoutSecs": "900"}},
	{"check": "AC-11.01", "host": "dc", "why": "the limit is not set", "status": "fail", "remove": ["/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System/InactivityTimeoutSecs"]},
	{"check": "AC-11.01", "host": "dc", "why": "the same key in another spelling disagrees", "status": "fail", "set": {"/registry/HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System": {"inactivitytimeoutsecs": 901}}},
	{"check": "AC-11.01", "host": "member", "why": "the key is not readable", "status": "evidence_missing", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System": "access denied"}},
	{"check": "AC-11.03", "host": "member", "why": "one profile lacks the setting", "status": "fail", "set": {"/registry_users/S-1-5-21-1000000001-1000000002-1000000003-1002": {"Software\\Policies\\Microsoft\\Windows\\CurrentVersion\\PushNotifications": {}}}},
	{"check": "AC-11.03", "host": "member", "why": "a profile is not readable", "status": "evidence_missing", "set": {"/registry_users/S-1-5-21-1000000001-1000000002-1000000003-1002": "access denied"}},
	{"check": "AC-11.03", "host": "member", "why": "no real account has a loaded profile", "status": "evidence_missing", "set": {"/registry_users": {"S-1-5-18": {}}}},
	{"check": "AC-11.03", "host": "member", "why": "one profile was sent without the key", "status": "evidence_missing", "set": {"/registry_users/S-1-5-21-1000000001-1000000002-1000000003-1002": {}}},
	{"check": "AC-11.01", "host": "member", "why": "the key was looked up and holds no value", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System": {}}},
	{"check": "AC-11.01", "host": "member", "why": "the key is not in the facts", "status": "evidence_missing", "remove": ["/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"]},
]

test_ac_11_passes_on_both_hosts if {
	every host in [host_member, host_dc, fixtures.host_member, fixtures.host_dc] {
		mod.compliance_report.compliant with input as host
	}
}

test_ac_11_cases_0_to_13 if {
	count(_facts(0, 13)) == 14
	wrong := _wrong(0, 13)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_11_no_case_is_left_out if count(cases) == 14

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

# ---- parameters. `stricter` fails the passing host; `looser` is applied, so that `fact` passes, and is reported. null: the
# parameter has no such value, or the passing host meets it.
overrides := [{"parameter": "inactivity_limit", "check": "AC-11.01", "host": "member", "stricter": 899, "looser": 901, "path": "/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System/InactivityTimeoutSecs", "fact": 901}]

test_ac_11_a_stricter_override_is_applied if {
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

test_ac_11_a_looser_override_is_applied_and_reported if {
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

test_ac_11_an_unusable_override_leaves_the_default_in_force if {
	every o in overrides {
		r := mod.compliance_report with input as json.patch(support.host(o.host), [_override(o.parameter, {"value": 1})])
		r.compliant
		[e.relation | some e in r.parameter_exceptions] == ["invalid"]
	}
}

test_ac_11_nothing_that_needs_a_parameter_passes_without_it if {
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
