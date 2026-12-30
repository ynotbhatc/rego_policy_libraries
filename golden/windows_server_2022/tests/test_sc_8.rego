package golden.windows_server_2022.sc_8_test

import data.golden.windows_server_2022.fixtures_test as fixtures
import data.golden.windows_server_2022.sc_8 as mod
import data.golden.windows_server_2022.support_test as support
import rego.v1

# the two passing hosts with the facts this control reads, under names of this package: make check-bad-input damages them
# one fact at a time
host_member := support.narrow(fixtures.host_member, mod.CHECKS)

host_dc := support.narrow(fixtures.host_dc, mod.CHECKS)

cases := [
	{"check": "SC-8.01", "host": "member", "why": "RequireSignOrSeal is 2", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters/RequireSignOrSeal": 2}},
	{"check": "SC-8.02", "host": "dc", "why": "SealSecureChannel is 2", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters/SealSecureChannel": 2}},
	{"check": "SC-8.03", "host": "member", "why": "SignSecureChannel is 2", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters/SignSecureChannel": 2}},
	{"check": "SC-8.04", "host": "dc", "why": "RequireStrongKey is 2", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters/RequireStrongKey": 2}},
	{"check": "SC-8.05", "host": "member", "why": "RequireSecuritySignature is 2", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters/RequireSecuritySignature": 2}},
	{"check": "SC-8.06", "host": "dc", "why": "EnableSecuritySignature is 2", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters/EnableSecuritySignature": 2}},
	{"check": "SC-8.07", "host": "member", "why": "RequireSecuritySignature is 2", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters/RequireSecuritySignature": 2}},
	{"check": "SC-8.08", "host": "dc", "why": "EnableSecuritySignature is 2", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters/EnableSecuritySignature": 2}},
	{"check": "SC-8.09", "host": "dc", "why": "LDAPServerIntegrity is 3", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters/LDAPServerIntegrity": 3}},
	{"check": "SC-8.10", "host": "dc", "why": "LdapEnforceChannelBinding is 3", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters/LdapEnforceChannelBinding": 3}},
	{"check": "SC-8.11", "host": "dc", "why": "VulnerableChannelAllowList is set", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters/VulnerableChannelAllowList": "O:BAG:BAD:(A;;RC;;;BA)"}},
	{"check": "SC-8.12", "host": "dc", "why": "MinSmb2Dialect is 784", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanServer/MinSmb2Dialect": 784}},
	{"check": "SC-8.13", "host": "member", "why": "RequireEncryption is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanWorkstation/RequireEncryption": 2}},
	{"check": "SC-8.14", "host": "dc", "why": "RpcAuthnLevelPrivacyEnabled is 2", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Control\\Print/RpcAuthnLevelPrivacyEnabled": 2}},
	{"check": "SC-8.15", "host": "member", "why": "AllowEncryptionOracle is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\CredSSP\\Parameters/AllowEncryptionOracle": 1}},
	{"check": "SC-8.06", "host": "member", "why": "the value is not set", "status": "fail", "remove": ["/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters/EnableSecuritySignature"]},
	{"check": "SC-8.09", "host": "member", "why": "a check for a domain controller", "status": "not_applicable"},
	{"check": "SC-8.11", "host": "dc", "why": "the key was read and holds no list of exceptions", "status": "pass", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters": {"RequireSignOrSeal": 1, "SealSecureChannel": 1, "SignSecureChannel": 1, "RequireStrongKey": 1}}},
	{"check": "SC-8.11", "host": "dc", "why": "the key was not collected, so nothing shows the list is absent", "status": "evidence_missing", "remove": ["/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters"], "also": {"SC-8.01": "evidence_missing", "SC-8.02": "evidence_missing", "SC-8.03": "evidence_missing", "SC-8.04": "evidence_missing"}},
	{"check": "SC-8.11", "host": "dc", "why": "only the LDAP key was collected", "status": "evidence_missing", "set": {"/registry": {"HKLM\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters": {"LDAPServerIntegrity": 2, "LdapEnforceChannelBinding": 2}}}, "also": {"SC-8.01": "evidence_missing", "SC-8.02": "evidence_missing", "SC-8.03": "evidence_missing", "SC-8.04": "evidence_missing", "SC-8.05": "evidence_missing", "SC-8.07": "evidence_missing", "SC-8.12": "evidence_missing", "SC-8.13": "evidence_missing", "SC-8.14": "evidence_missing", "SC-8.15": "evidence_missing", "SC-8.06": "evidence_missing", "SC-8.08": "evidence_missing"}},
	{"check": "SC-8.11", "host": "dc", "why": "the key is not readable", "status": "evidence_missing", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters": "access denied"}, "also": {"SC-8.01": "evidence_missing", "SC-8.02": "evidence_missing", "SC-8.03": "evidence_missing", "SC-8.04": "evidence_missing"}},
	{"check": "SC-8.11", "host": "dc", "why": "an empty list of exceptions", "status": "pass", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters/VulnerableChannelAllowList": ""}},
]

test_sc_8_passes_on_both_hosts if {
	every host in [host_member, host_dc, fixtures.host_member, fixtures.host_dc] {
		mod.compliance_report.compliant with input as host
	}
}

test_sc_8_cases_0_to_19 if {
	count(_facts(0, 19)) == 20
	wrong := _wrong(0, 19)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_sc_8_cases_20_to_21 if {
	count(_facts(20, 21)) == 2
	wrong := _wrong(20, 21)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_sc_8_no_case_is_left_out if count(cases) == 22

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

# ---- parameters. `stricter` fails the passing host; `looser` is applied, so that `fact` passes, and is reported. null: the
# parameter has no such value, or the passing host meets it.
overrides := [{"parameter": "smb_min_dialect", "check": "SC-8.12", "host": "dc", "stricter": 786, "looser": 784, "path": "/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanServer/MinSmb2Dialect", "fact": 784}]

test_sc_8_a_stricter_override_is_applied if {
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

test_sc_8_a_looser_override_is_applied_and_reported if {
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

test_sc_8_an_unusable_override_leaves_the_default_in_force if {
	every o in overrides {
		r := mod.compliance_report with input as json.patch(support.host(o.host), [_override(o.parameter, {"value": 1})])
		r.compliant
		[e.relation | some e in r.parameter_exceptions] == ["invalid"]
	}
}

test_sc_8_nothing_that_needs_a_parameter_passes_without_it if {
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
