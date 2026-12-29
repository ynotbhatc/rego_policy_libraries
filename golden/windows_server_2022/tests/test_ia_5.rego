package golden.windows_server_2022.ia_5_test

import data.golden.windows_server_2022.fixtures_test as fixtures
import data.golden.windows_server_2022.ia_5 as mod
import data.golden.windows_server_2022.support_test as support
import rego.v1

# the two passing hosts with the facts this control reads, under names of this package: make check-bad-input damages them
# one fact at a time
host_member := support.narrow(fixtures.host_member, mod.CHECKS)

host_dc := support.narrow(fixtures.host_dc, mod.CHECKS)

cases := [
	{"check": "IA-5.01", "host": "member", "why": "PasswordHistorySize is 23", "status": "fail", "set": {"/secedit/system_access/PasswordHistorySize": 23}},
	{"check": "IA-5.02", "host": "dc", "why": "MaximumPasswordAge is 366", "status": "fail", "set": {"/secedit/system_access/MaximumPasswordAge": 366}},
	{"check": "IA-5.03", "host": "member", "why": "MinimumPasswordAge is 0", "status": "fail", "set": {"/secedit/system_access/MinimumPasswordAge": 0}},
	{"check": "IA-5.04", "host": "dc", "why": "MinimumPasswordLength is 13", "status": "fail", "set": {"/secedit/system_access/MinimumPasswordLength": 13}},
	{"check": "IA-5.05", "host": "member", "why": "PasswordComplexity is 2", "status": "fail", "set": {"/secedit/system_access/PasswordComplexity": 2}},
	{"check": "IA-5.06", "host": "member", "why": "RelaxMinimumPasswordLengthLimits is 2", "status": "fail", "set": {"/registry/HKLM\\System\\CurrentControlSet\\Control\\SAM/RelaxMinimumPasswordLengthLimits": 2}},
	{"check": "IA-5.07", "host": "member", "why": "ClearTextPassword is 1", "status": "fail", "set": {"/secedit/system_access/ClearTextPassword": 1}},
	{"check": "IA-5.08", "host": "dc", "why": "EnablePlainTextPassword is 1", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanmanWorkstation\\Parameters/EnablePlainTextPassword": 1}},
	{"check": "IA-5.09", "host": "member", "why": "NoLMHash is 2", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa/NoLMHash": 2}},
	{"check": "IA-5.10", "host": "dc", "why": "ForceKeyProtection is 3", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Cryptography/ForceKeyProtection": 3}},
	{"check": "IA-5.11", "host": "member", "why": "PasswordExpiryWarning is 4", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon/PasswordExpiryWarning": 4}},
	{"check": "IA-5.11", "host": "member", "why": "PasswordExpiryWarning is 15", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon/PasswordExpiryWarning": 15}},
	{"check": "IA-5.12", "host": "dc", "why": "DisableDomainCreds is 2", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa/DisableDomainCreds": 2}},
	{"check": "IA-5.13", "host": "member", "why": "AutoAdminLogon is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon/AutoAdminLogon": "1"}},
	{"check": "IA-5.14", "host": "dc", "why": "AllowDomainPINLogon is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\System/AllowDomainPINLogon": 1}},
	{"check": "IA-5.15", "host": "member", "why": "EnableMPR is 1", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System/EnableMPR": 1}},
	{"check": "IA-5.16", "host": "dc", "why": "SamNGCKeyROCAValidation is 3", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\SAM/SamNGCKeyROCAValidation": 3}},
	{"check": "IA-5.17", "host": "member", "why": "BackupDirectory is 3", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS/BackupDirectory": 3}},
	{"check": "IA-5.18", "host": "member", "why": "PasswordExpirationProtectionEnabled is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS/PasswordExpirationProtectionEnabled": 2}},
	{"check": "IA-5.19", "host": "member", "why": "ADPasswordEncryptionEnabled is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS/ADPasswordEncryptionEnabled": 2}},
	{"check": "IA-5.20", "host": "member", "why": "PasswordComplexity is 5", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS/PasswordComplexity": 5}},
	{"check": "IA-5.21", "host": "member", "why": "PasswordLength is 14", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS/PasswordLength": 14}},
	{"check": "IA-5.22", "host": "member", "why": "PasswordAgeDays is 31", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS/PasswordAgeDays": 31}},
	{"check": "IA-5.23", "host": "member", "why": "PostAuthenticationResetDelay is 9", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS/PostAuthenticationResetDelay": 9}},
	{"check": "IA-5.24", "host": "member", "why": "PostAuthenticationActions is 12", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS/PostAuthenticationActions": 12}},
	{"check": "IA-5.02", "host": "member", "why": "0 means a password never expires", "status": "fail", "set": {"/secedit/system_access/MaximumPasswordAge": 0}},
	{"check": "IA-5.02", "host": "dc", "why": "-1 means a password never expires", "status": "fail", "set": {"/secedit/system_access/MaximumPasswordAge": -1}},
	{"check": "IA-5.10", "host": "member", "why": "the CIS collector list does not hold the value", "status": "evidence_missing", "remove": ["/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Cryptography/ForceKeyProtection"]},
	{"check": "IA-5.13", "host": "member", "why": "a text value sent as a number", "status": "evidence_missing", "set": {"/registry/HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon/AutoAdminLogon": 0}},
	{"check": "IA-5.17", "host": "dc", "why": "LAPS is judged on a member server", "status": "not_applicable"},
]

test_ia_5_passes_on_both_hosts if {
	every host in [host_member, host_dc, fixtures.host_member, fixtures.host_dc] {
		mod.compliance_report.compliant with input as host
	}
}

test_ia_5_cases_0_to_19 if {
	count(_facts(0, 19)) == 20
	wrong := _wrong(0, 19)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ia_5_cases_20_to_29 if {
	count(_facts(20, 29)) == 10
	wrong := _wrong(20, 29)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_ia_5_no_case_is_left_out if count(cases) == 30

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

test_ia_5_every_check_has_a_failing_case if {
	object.keys(mod.CHECKS) == {id | some c in cases; some id, status in support.expected(c); status == "fail"}
}

test_ia_5_no_facts_no_pass if {
	every facts in [{}, {"hostname": "host.example.com"}, {"parameters": {}}] {
		rows := mod.control_results with input as facts
		{r.status | some r in rows} == {"evidence_missing"}
	}
}

# ---- parameters. `stricter` fails the passing host; `looser` is applied, so that `fact` passes, and is reported. null: the
# parameter has no such value, or the passing host meets it.
overrides := [
	{"parameter": "password_history", "check": "IA-5.01", "host": "member", "stricter": 25, "looser": 23, "path": "/secedit/system_access/PasswordHistorySize", "fact": 23},
	{"parameter": "password_max_age", "check": "IA-5.02", "host": "dc", "stricter": 364, "looser": 366, "path": "/secedit/system_access/MaximumPasswordAge", "fact": 366},
	{"parameter": "password_min_age", "check": "IA-5.03", "host": "member", "stricter": 2, "looser": null, "path": "/secedit/system_access/MinimumPasswordAge", "fact": null},
	{"parameter": "password_min_length", "check": "IA-5.04", "host": "dc", "stricter": 15, "looser": 13, "path": "/secedit/system_access/MinimumPasswordLength", "fact": 13},
	{"parameter": "password_expiry_warning_min", "check": "IA-5.11", "host": "member", "stricter": 15, "looser": 4, "path": "/registry/HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon/PasswordExpiryWarning", "fact": 4},
	{"parameter": "password_expiry_warning_max", "check": "IA-5.11", "host": "member", "stricter": 13, "looser": 15, "path": "/registry/HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon/PasswordExpiryWarning", "fact": 15},
	{"parameter": "laps_password_length", "check": "IA-5.21", "host": "member", "stricter": 16, "looser": 14, "path": "/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS/PasswordLength", "fact": 14},
	{"parameter": "laps_password_age", "check": "IA-5.22", "host": "member", "stricter": 29, "looser": 31, "path": "/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS/PasswordAgeDays", "fact": 31},
	{"parameter": "laps_reset_delay", "check": "IA-5.23", "host": "member", "stricter": 7, "looser": 9, "path": "/registry/HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS/PostAuthenticationResetDelay", "fact": 9},
]

test_ia_5_a_stricter_override_is_applied if {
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

test_ia_5_a_looser_override_is_applied_and_reported if {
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

test_ia_5_an_unusable_override_leaves_the_default_in_force if {
	every o in overrides {
		r := mod.compliance_report with input as json.patch(support.host(o.host), [_override(o.parameter, {"value": 1})])
		r.compliant
		[e.relation | some e in r.parameter_exceptions] == ["invalid"]
	}
}

test_ia_5_nothing_that_needs_a_parameter_passes_without_it if {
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
