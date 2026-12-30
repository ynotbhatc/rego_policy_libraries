package golden.windows_server_2022.ac_17_test

import data.golden.windows_server_2022.ac_17 as mod
import data.golden.windows_server_2022.fixtures_test as fixtures
import data.golden.windows_server_2022.support_test as support
import rego.v1

# the two passing hosts with the facts this control reads, under names of this package: make check-bad-input damages them
# one fact at a time
host_member := support.narrow(fixtures.host_member, mod.CHECKS)

host_dc := support.narrow(fixtures.host_dc, mod.CHECKS)

cases := [
	{"check": "AC-17.01", "host": "member", "why": "fEncryptRPCTraffic is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services/fEncryptRPCTraffic": 2}},
	{"check": "AC-17.02", "host": "dc", "why": "MinEncryptionLevel is 4", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services/MinEncryptionLevel": 4}},
	{"check": "AC-17.03", "host": "member", "why": "SecurityLayer is 3", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services/SecurityLayer": 3}},
	{"check": "AC-17.04", "host": "dc", "why": "UserAuthentication is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services/UserAuthentication": 2}},
	{"check": "AC-17.05", "host": "dc", "why": "Everyone holds the right", "status": "fail", "set": {"/secedit/privilege_rights/SeRemoteInteractiveLogonRight": ["S-1-5-32-544", "S-1-1-0"]}},
	{"check": "AC-17.06", "host": "member", "why": "Everyone holds the right", "status": "fail", "set": {"/secedit/privilege_rights/SeRemoteInteractiveLogonRight": ["S-1-5-32-544", "S-1-1-0"]}},
	{"check": "AC-17.07", "host": "dc", "why": "Guests are not refused", "status": "fail", "set": {"/secedit/privilege_rights/SeDenyRemoteInteractiveLogonRight": ["S-1-5-113"]}},
	{"check": "AC-17.08", "host": "member", "why": "Guests are not refused", "status": "fail", "set": {"/secedit/privilege_rights/SeDenyRemoteInteractiveLogonRight": ["S-1-5-113", "S-1-5-21-1000000001-1000000002-1000000003-512", "S-1-5-21-1000000001-1000000002-1000000003-519"]}},
	{"check": "AC-17.09", "host": "member", "why": "fAllowUnsolicited is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services/fAllowUnsolicited": 1}},
	{"check": "AC-17.10", "host": "dc", "why": "fAllowToGetHelp is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services/fAllowToGetHelp": 1}},
	{"check": "AC-17.06", "host": "member", "why": "the right was sent as text", "status": "evidence_missing", "set": {"/secedit/privilege_rights/SeRemoteInteractiveLogonRight": "S-1-5-32-544"}},
	{"check": "AC-17.06", "host": "member", "why": "nobody may log on", "status": "pass", "remove": ["/secedit/privilege_rights/SeRemoteInteractiveLogonRight"]},
	{"check": "AC-17.08", "host": "member", "why": "nobody is refused", "status": "fail", "remove": ["/secedit/privilege_rights/SeDenyRemoteInteractiveLogonRight"], "also": {"AC-17.11": "fail"}},
	{"check": "AC-17.05", "host": "dc", "why": "the rights were not collected", "status": "evidence_missing", "set": {"/secedit/privilege_rights": {}}, "also": {"AC-17.07": "evidence_missing"}},
	{"check": "AC-17.05", "host": "member", "why": "a check for a domain controller", "status": "not_applicable"},
	{"check": "AC-17.06", "host": "dc", "why": "a check for a member server", "status": "not_applicable"},
	{"check": "AC-17.05", "host": "dc", "why": "the role is not known", "status": "evidence_missing", "remove": ["/system_info"], "also": {"AC-17.06": "evidence_missing", "AC-17.07": "evidence_missing", "AC-17.08": "evidence_missing", "AC-17.11": "evidence_missing"}},
	{"check": "AC-17.05", "host": "dc", "why": "the two role facts disagree", "status": "evidence_missing", "set": {"/cis_profile": {"role": "member_server"}}, "also": {"AC-17.06": "evidence_missing", "AC-17.07": "evidence_missing", "AC-17.08": "evidence_missing", "AC-17.11": "evidence_missing"}},
	{"check": "AC-17.05", "host": "dc", "why": "the role has an unknown name", "status": "evidence_missing", "set": {"/system_info/domain_role": "server"}, "also": {"AC-17.06": "evidence_missing", "AC-17.07": "evidence_missing", "AC-17.08": "evidence_missing", "AC-17.11": "evidence_missing"}},
	{"check": "AC-17.06", "host": "dc", "why": "a standalone server is judged as a member server", "status": "pass", "set": {"/system_info/domain_role": "standalone"}},
	{"check": "AC-17.11", "host": "member", "why": "Enterprise Admins are not refused", "status": "fail", "set": {"/secedit/privilege_rights/SeDenyRemoteInteractiveLogonRight": ["S-1-5-32-546", "S-1-5-113", "S-1-5-21-1000000001-1000000002-1000000003-512"]}},
	{"check": "AC-17.11", "host": "member", "why": "Domain Admins are not refused", "status": "fail", "set": {"/secedit/privilege_rights/SeDenyRemoteInteractiveLogonRight": ["S-1-5-32-546", "S-1-5-113", "S-1-5-21-1000000001-1000000002-1000000003-519"]}},
	{"check": "AC-17.11", "host": "member", "why": "SIDs that only end like the groups", "status": "fail", "set": {"/secedit/privilege_rights/SeDenyRemoteInteractiveLogonRight": ["S-1-5-32-546", "S-1-5-113", "S-1-5-32-512", "S-1-5-32-519"]}},
	{"check": "AC-17.11", "host": "dc", "why": "a standalone server has no domain groups", "status": "not_applicable", "set": {"/system_info/domain_role": "standalone", "/secedit/privilege_rights/SeDenyRemoteInteractiveLogonRight": ["S-1-5-32-546", "S-1-5-113"]}},
	{"check": "AC-17.11", "host": "dc", "why": "a member of a domain has", "status": "fail", "set": {"/system_info/domain_role": "member", "/secedit/privilege_rights/SeDenyRemoteInteractiveLogonRight": ["S-1-5-32-546", "S-1-5-113"]}},
	{"check": "AC-17.08", "host": "member", "why": "the right under another spelling refuses nobody", "status": "fail", "set": {"/secedit/privilege_rights/sedenyremoteinteractivelogonright": []}, "also": {"AC-17.11": "fail"}},
	{"check": "AC-17.06", "host": "member", "why": "the right under another spelling is held by Everyone", "status": "fail", "remove": ["/secedit/privilege_rights/SeRemoteInteractiveLogonRight"], "set": {"/secedit/privilege_rights/seremoteinteractivelogonright": ["S-1-1-0"]}},
]

test_ac_17_passes_on_both_hosts if {
	every host in [host_member, host_dc, fixtures.host_member, fixtures.host_dc] {
		mod.compliance_report.compliant with input as host
	}
}

test_ac_17_cases_0_to_19 if {
	count(_facts(0, 19)) == 20
	wrong := _wrong(0, 19)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_17_cases_20_to_26 if {
	count(_facts(20, 26)) == 7
	wrong := _wrong(20, 26)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ac_17_no_case_is_left_out if count(cases) == 27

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

test_ac_17_every_check_has_a_failing_case if {
	object.keys(mod.CHECKS) == {id | some c in cases; some id, status in support.expected(c); status == "fail"}
}

test_ac_17_no_facts_no_pass if {
	every facts in [{}, {"hostname": "host.example.com"}, {"parameters": {}}] {
		rows := mod.control_results with input as facts
		{r.status | some r in rows} == {"evidence_missing"}
	}
}

# ---- parameters. `stricter` fails the passing host; `looser` is applied, so that `fact` passes, and is reported. null: the
# parameter has no such value, or the passing host meets it.
overrides := [
	{"parameter": "rdp_logon_domain_controller", "check": "AC-17.05", "host": "dc", "stricter": null, "looser": ["S-1-5-32-544", "S-1-5-32-547"], "path": "/secedit/privilege_rights/SeRemoteInteractiveLogonRight", "fact": ["S-1-5-32-544", "S-1-5-32-547"]},
	{"parameter": "rdp_logon_member_server", "check": "AC-17.06", "host": "member", "stricter": null, "looser": ["S-1-5-32-544", "S-1-5-32-555", "S-1-5-32-547"], "path": "/secedit/privilege_rights/SeRemoteInteractiveLogonRight", "fact": ["S-1-5-32-544", "S-1-5-32-555", "S-1-5-32-547"]},
	{"parameter": "rdp_denied_domain_controller", "check": "AC-17.07", "host": "dc", "stricter": ["S-1-5-32-546", "S-1-5-32-547"], "looser": ["S-1-5-32-547"], "path": "/secedit/privilege_rights/SeDenyRemoteInteractiveLogonRight", "fact": ["S-1-5-32-547"]},
	{"parameter": "rdp_denied_member_server", "check": "AC-17.08", "host": "member", "stricter": ["S-1-5-32-546", "S-1-5-113", "S-1-5-32-547"], "looser": ["S-1-5-32-547"], "path": "/secedit/privilege_rights/SeDenyRemoteInteractiveLogonRight", "fact": ["S-1-5-32-547", "S-1-5-21-1000000001-1000000002-1000000003-512", "S-1-5-21-1000000001-1000000002-1000000003-519"]},
]

test_ac_17_a_stricter_override_is_applied if {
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

test_ac_17_a_looser_override_is_applied_and_reported if {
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

test_ac_17_an_unusable_override_leaves_the_default_in_force if {
	every o in overrides {
		r := mod.compliance_report with input as json.patch(support.host(o.host), [_override(o.parameter, {"value": 1})])
		r.compliant
		[e.relation | some e in r.parameter_exceptions] == ["invalid"]
	}
}

test_ac_17_nothing_that_needs_a_parameter_passes_without_it if {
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
