package golden.windows_server_2022.au_12_test

import data.golden.windows_server_2022.au_12 as mod
import data.golden.windows_server_2022.fixtures_test as fixtures
import data.golden.windows_server_2022.support_test as support
import rego.v1

# the two passing hosts with the facts this control reads, under names of this package: make check-bad-input damages them
# one fact at a time
host_member := support.narrow(fixtures.host_member, mod.CHECKS)

host_dc := support.narrow(fixtures.host_dc, mod.CHECKS)

cases := [
	{"check": "AU-12.01", "host": "member", "why": "SCENoApplyLegacyAuditPolicy is 2", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa/SCENoApplyLegacyAuditPolicy": 2}},
	{"check": "AU-12.02", "host": "dc", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce923f-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.03", "host": "dc", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce9242-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.04", "host": "dc", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce9240-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.05", "host": "member", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce9239-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.06", "host": "dc", "why": "only failures", "status": "fail", "set": {"/audit_policy/{0cce9236-69ae-11d9-bed3-505054503030}": 2}},
	{"check": "AU-12.07", "host": "dc", "why": "only failures", "status": "fail", "set": {"/audit_policy/{0cce9238-69ae-11d9-bed3-505054503030}": 2}},
	{"check": "AU-12.08", "host": "dc", "why": "only failures", "status": "fail", "set": {"/audit_policy/{0cce923a-69ae-11d9-bed3-505054503030}": 2}},
	{"check": "AU-12.09", "host": "member", "why": "only failures", "status": "fail", "set": {"/audit_policy/{0cce9237-69ae-11d9-bed3-505054503030}": 2}},
	{"check": "AU-12.10", "host": "dc", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce9235-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.11", "host": "member", "why": "only failures", "status": "fail", "set": {"/audit_policy/{0cce9248-69ae-11d9-bed3-505054503030}": 2}},
	{"check": "AU-12.12", "host": "dc", "why": "only failures", "status": "fail", "set": {"/audit_policy/{0cce922b-69ae-11d9-bed3-505054503030}": 2}},
	{"check": "AU-12.13", "host": "dc", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce923b-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.14", "host": "dc", "why": "only failures", "status": "fail", "set": {"/audit_policy/{0cce923c-69ae-11d9-bed3-505054503030}": 2}},
	{"check": "AU-12.15", "host": "member", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce9217-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.16", "host": "dc", "why": "only failures", "status": "fail", "set": {"/audit_policy/{0cce9249-69ae-11d9-bed3-505054503030}": 2}},
	{"check": "AU-12.17", "host": "member", "why": "only failures", "status": "fail", "set": {"/audit_policy/{0cce9216-69ae-11d9-bed3-505054503030}": 2}},
	{"check": "AU-12.18", "host": "dc", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce9215-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.19", "host": "member", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce921c-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.20", "host": "dc", "why": "only failures", "status": "fail", "set": {"/audit_policy/{0cce921b-69ae-11d9-bed3-505054503030}": 2}},
	{"check": "AU-12.21", "host": "member", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce9244-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.22", "host": "dc", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce9224-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.23", "host": "member", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce9227-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.24", "host": "dc", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce9245-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.25", "host": "member", "why": "only failures", "status": "fail", "set": {"/audit_policy/{0cce922f-69ae-11d9-bed3-505054503030}": 2}},
	{"check": "AU-12.26", "host": "dc", "why": "only failures", "status": "fail", "set": {"/audit_policy/{0cce9230-69ae-11d9-bed3-505054503030}": 2}},
	{"check": "AU-12.27", "host": "member", "why": "only failures", "status": "fail", "set": {"/audit_policy/{0cce9231-69ae-11d9-bed3-505054503030}": 2}},
	{"check": "AU-12.28", "host": "dc", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce9232-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.29", "host": "member", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce9234-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.30", "host": "dc", "why": "only failures", "status": "fail", "set": {"/audit_policy/{0cce9228-69ae-11d9-bed3-505054503030}": 2}},
	{"check": "AU-12.31", "host": "member", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce9213-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.32", "host": "dc", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce9214-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.33", "host": "member", "why": "only failures", "status": "fail", "set": {"/audit_policy/{0cce9210-69ae-11d9-bed3-505054503030}": 2}},
	{"check": "AU-12.34", "host": "dc", "why": "only failures", "status": "fail", "set": {"/audit_policy/{0cce9211-69ae-11d9-bed3-505054503030}": 2}},
	{"check": "AU-12.35", "host": "member", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce9212-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.36", "host": "dc", "why": "AuditReceivingNTLMTraffic is 3", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0/AuditReceivingNTLMTraffic": 3}},
	{"check": "AU-12.37", "host": "dc", "why": "AuditNTLMInDomain is 8", "status": "fail", "set": {"/registry/HKLM\\SYSTEM\\CurrentControlSet\\Services\\Netlogon\\Parameters/AuditNTLMInDomain": 8}},
	{"check": "AU-12.38", "host": "dc", "why": "EnableOneSettingsAuditing is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\DataCollection/EnableOneSettingsAuditing": 2}},
	{"check": "AU-12.39", "host": "member", "why": "LogDroppedPackets is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile\\Logging/LogDroppedPackets": 2}},
	{"check": "AU-12.40", "host": "dc", "why": "LogSuccessfulConnections is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\DomainProfile\\Logging/LogSuccessfulConnections": 2}},
	{"check": "AU-12.41", "host": "member", "why": "LogDroppedPackets is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile\\Logging/LogDroppedPackets": 2}},
	{"check": "AU-12.42", "host": "dc", "why": "LogSuccessfulConnections is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PrivateProfile\\Logging/LogSuccessfulConnections": 2}},
	{"check": "AU-12.43", "host": "member", "why": "LogDroppedPackets is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile\\Logging/LogDroppedPackets": 2}},
	{"check": "AU-12.44", "host": "dc", "why": "LogSuccessfulConnections is 2", "status": "fail", "set": {"/registry/HKLM\\SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\PublicProfile\\Logging/LogSuccessfulConnections": 2}},
	{"check": "AU-12.02", "host": "member", "why": "the subcategory was not collected", "status": "evidence_missing", "remove": ["/audit_policy/{0cce923f-69ae-11d9-bed3-505054503030}"]},
	{"check": "AU-12.02", "host": "member", "why": "the setting was sent as text", "status": "evidence_missing", "set": {"/audit_policy/{0cce923f-69ae-11d9-bed3-505054503030}": "3"}},
	{"check": "AU-12.02", "host": "member", "why": "4 is no audit setting", "status": "evidence_missing", "set": {"/audit_policy/{0cce923f-69ae-11d9-bed3-505054503030}": 4}},
	{"check": "AU-12.09", "host": "member", "why": "auditing more than required", "status": "pass", "set": {"/audit_policy/{0cce9237-69ae-11d9-bed3-505054503030}": 3}},
	{"check": "AU-12.03", "host": "member", "why": "a check for a domain controller", "status": "not_applicable"},
	{"check": "AU-12.08", "host": "member", "why": "the STIG asks a member server for it too", "status": "fail", "set": {"/audit_policy/{0cce923a-69ae-11d9-bed3-505054503030}": 2}},
	{"check": "AU-12.13", "host": "dc", "why": "only failures", "status": "fail", "set": {"/audit_policy/{0cce923b-69ae-11d9-bed3-505054503030}": 2}},
	{"check": "AU-12.25", "host": "dc", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce922f-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.30", "host": "member", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce9228-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.45", "host": "member", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce9223-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.46", "host": "dc", "why": "only successes", "status": "fail", "set": {"/audit_policy/{0cce921e-69ae-11d9-bed3-505054503030}": 1}},
	{"check": "AU-12.46", "host": "dc", "why": "the subcategory was not collected", "status": "evidence_missing", "remove": ["/audit_policy/{0cce921e-69ae-11d9-bed3-505054503030}"]},
	{"check": "AU-12.47", "host": "member", "why": "Everyone holds the right", "status": "fail", "set": {"/secedit/privilege_rights/SeSecurityPrivilege": ["S-1-5-32-544", "S-1-1-0"]}},
	{"check": "AU-12.47", "host": "dc", "why": "the rights were not collected", "status": "evidence_missing", "set": {"/secedit/privilege_rights": {}}},
]

test_au_12_passes_on_both_hosts if {
	every host in [host_member, host_dc, fixtures.host_member, fixtures.host_dc] {
		mod.compliance_report.compliant with input as host
	}
}

test_au_12_cases_0_to_19 if {
	count(_facts(0, 19)) == 20
	wrong := _wrong(0, 19)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_au_12_cases_20_to_39 if {
	count(_facts(20, 39)) == 20
	wrong := _wrong(20, 39)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_au_12_cases_40_to_57 if {
	count(_facts(40, 57)) == 18
	wrong := _wrong(40, 57)
	print("wrong:", wrong)
	count(wrong) == 0
}

test_au_12_no_case_is_left_out if count(cases) == 58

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

test_au_12_every_check_has_a_failing_case if {
	object.keys(mod.CHECKS) == {id | some c in cases; some id, status in support.expected(c); status == "fail"}
}

test_au_12_no_facts_no_pass if {
	every facts in [{}, {"hostname": "host.example.com"}, {"parameters": {}}] {
		rows := mod.control_results with input as facts
		{r.status | some r in rows} == {"evidence_missing"}
	}
}

# ---- parameters. `stricter` fails the passing host; `looser` is applied, so that `fact` passes, and is reported. null: the
# parameter has no such value, or the passing host meets it.
overrides := [
	{"parameter": "audit_credential_validation", "check": "AU-12.02", "host": "dc", "stricter": ["Success", "Failure", "Other"], "looser": ["Success"], "path": "/audit_policy/{0cce923f-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_kerberos_authentication", "check": "AU-12.03", "host": "dc", "stricter": ["Success", "Failure", "Other"], "looser": ["Success"], "path": "/audit_policy/{0cce9242-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_kerberos_service_tickets", "check": "AU-12.04", "host": "dc", "stricter": ["Success", "Failure", "Other"], "looser": ["Success"], "path": "/audit_policy/{0cce9240-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_application_groups", "check": "AU-12.05", "host": "member", "stricter": ["Success", "Failure", "Other"], "looser": ["Success"], "path": "/audit_policy/{0cce9239-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_computer_accounts", "check": "AU-12.06", "host": "dc", "stricter": ["Success", "Failure"], "looser": ["Failure"], "path": "/audit_policy/{0cce9236-69ae-11d9-bed3-505054503030}", "fact": 2},
	{"parameter": "audit_distribution_groups", "check": "AU-12.07", "host": "dc", "stricter": ["Success", "Failure"], "looser": ["Failure"], "path": "/audit_policy/{0cce9238-69ae-11d9-bed3-505054503030}", "fact": 2},
	{"parameter": "audit_other_account_management", "check": "AU-12.08", "host": "dc", "stricter": ["Success", "Failure"], "looser": ["Failure"], "path": "/audit_policy/{0cce923a-69ae-11d9-bed3-505054503030}", "fact": 2},
	{"parameter": "audit_security_groups", "check": "AU-12.09", "host": "member", "stricter": ["Success", "Failure"], "looser": ["Failure"], "path": "/audit_policy/{0cce9237-69ae-11d9-bed3-505054503030}", "fact": 2},
	{"parameter": "audit_user_accounts", "check": "AU-12.10", "host": "dc", "stricter": ["Success", "Failure", "Other"], "looser": ["Success"], "path": "/audit_policy/{0cce9235-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_plug_and_play", "check": "AU-12.11", "host": "member", "stricter": ["Success", "Failure"], "looser": ["Failure"], "path": "/audit_policy/{0cce9248-69ae-11d9-bed3-505054503030}", "fact": 2},
	{"parameter": "audit_process_creation", "check": "AU-12.12", "host": "dc", "stricter": ["Success", "Failure"], "looser": ["Failure"], "path": "/audit_policy/{0cce922b-69ae-11d9-bed3-505054503030}", "fact": 2},
	{"parameter": "audit_directory_access", "check": "AU-12.13", "host": "dc", "stricter": ["Success", "Failure", "Other"], "looser": ["Success"], "path": "/audit_policy/{0cce923b-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_directory_changes", "check": "AU-12.14", "host": "dc", "stricter": ["Success", "Failure"], "looser": ["Failure"], "path": "/audit_policy/{0cce923c-69ae-11d9-bed3-505054503030}", "fact": 2},
	{"parameter": "audit_account_lockout", "check": "AU-12.15", "host": "member", "stricter": ["Success", "Failure"], "looser": ["Success"], "path": "/audit_policy/{0cce9217-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_group_membership", "check": "AU-12.16", "host": "dc", "stricter": ["Success", "Failure"], "looser": ["Failure"], "path": "/audit_policy/{0cce9249-69ae-11d9-bed3-505054503030}", "fact": 2},
	{"parameter": "audit_logoff", "check": "AU-12.17", "host": "member", "stricter": ["Success", "Failure"], "looser": ["Failure"], "path": "/audit_policy/{0cce9216-69ae-11d9-bed3-505054503030}", "fact": 2},
	{"parameter": "audit_logon", "check": "AU-12.18", "host": "dc", "stricter": ["Success", "Failure", "Other"], "looser": ["Success"], "path": "/audit_policy/{0cce9215-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_other_logon_events", "check": "AU-12.19", "host": "member", "stricter": ["Success", "Failure", "Other"], "looser": ["Success"], "path": "/audit_policy/{0cce921c-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_special_logon", "check": "AU-12.20", "host": "dc", "stricter": ["Success", "Failure"], "looser": ["Failure"], "path": "/audit_policy/{0cce921b-69ae-11d9-bed3-505054503030}", "fact": 2},
	{"parameter": "audit_detailed_file_share", "check": "AU-12.21", "host": "member", "stricter": ["Success", "Failure"], "looser": ["Success"], "path": "/audit_policy/{0cce9244-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_file_share", "check": "AU-12.22", "host": "dc", "stricter": ["Success", "Failure", "Other"], "looser": ["Success"], "path": "/audit_policy/{0cce9224-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_other_object_access", "check": "AU-12.23", "host": "member", "stricter": ["Success", "Failure", "Other"], "looser": ["Success"], "path": "/audit_policy/{0cce9227-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_removable_storage", "check": "AU-12.24", "host": "dc", "stricter": ["Success", "Failure", "Other"], "looser": ["Success"], "path": "/audit_policy/{0cce9245-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_audit_policy_change", "check": "AU-12.25", "host": "member", "stricter": ["Success", "Failure", "Other"], "looser": ["Failure"], "path": "/audit_policy/{0cce922f-69ae-11d9-bed3-505054503030}", "fact": 2},
	{"parameter": "audit_authentication_policy_change", "check": "AU-12.26", "host": "dc", "stricter": ["Success", "Failure"], "looser": ["Failure"], "path": "/audit_policy/{0cce9230-69ae-11d9-bed3-505054503030}", "fact": 2},
	{"parameter": "audit_authorization_policy_change", "check": "AU-12.27", "host": "member", "stricter": ["Success", "Failure"], "looser": ["Failure"], "path": "/audit_policy/{0cce9231-69ae-11d9-bed3-505054503030}", "fact": 2},
	{"parameter": "audit_firewall_rule_change", "check": "AU-12.28", "host": "dc", "stricter": ["Success", "Failure", "Other"], "looser": ["Success"], "path": "/audit_policy/{0cce9232-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_other_policy_change", "check": "AU-12.29", "host": "member", "stricter": ["Success", "Failure"], "looser": ["Success"], "path": "/audit_policy/{0cce9234-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_sensitive_privilege_use", "check": "AU-12.30", "host": "dc", "stricter": ["Success", "Failure", "Other"], "looser": ["Failure"], "path": "/audit_policy/{0cce9228-69ae-11d9-bed3-505054503030}", "fact": 2},
	{"parameter": "audit_ipsec_driver", "check": "AU-12.31", "host": "member", "stricter": ["Success", "Failure", "Other"], "looser": ["Success"], "path": "/audit_policy/{0cce9213-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_other_system_events", "check": "AU-12.32", "host": "dc", "stricter": ["Success", "Failure", "Other"], "looser": ["Success"], "path": "/audit_policy/{0cce9214-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_security_state_change", "check": "AU-12.33", "host": "member", "stricter": ["Success", "Failure"], "looser": ["Failure"], "path": "/audit_policy/{0cce9210-69ae-11d9-bed3-505054503030}", "fact": 2},
	{"parameter": "audit_security_system_extension", "check": "AU-12.34", "host": "dc", "stricter": ["Success", "Failure"], "looser": ["Failure"], "path": "/audit_policy/{0cce9211-69ae-11d9-bed3-505054503030}", "fact": 2},
	{"parameter": "audit_system_integrity", "check": "AU-12.35", "host": "member", "stricter": ["Success", "Failure", "Other"], "looser": ["Success"], "path": "/audit_policy/{0cce9212-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_handle_manipulation", "check": "AU-12.45", "host": "member", "stricter": ["Success", "Failure"], "looser": ["Success"], "path": "/audit_policy/{0cce9223-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_registry", "check": "AU-12.46", "host": "dc", "stricter": ["Success", "Failure", "Other"], "looser": ["Success"], "path": "/audit_policy/{0cce921e-69ae-11d9-bed3-505054503030}", "fact": 1},
	{"parameter": "audit_log_managers", "check": "AU-12.47", "host": "member", "stricter": null, "looser": ["S-1-5-32-544", "S-1-5-32-573"], "path": "/secedit/privilege_rights/SeSecurityPrivilege", "fact": ["S-1-5-32-544", "S-1-5-32-573"]},
]

test_au_12_a_stricter_override_is_applied if {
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

test_au_12_a_looser_override_is_applied_and_reported if {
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

test_au_12_an_unusable_override_leaves_the_default_in_force if {
	every o in overrides {
		r := mod.compliance_report with input as json.patch(support.host(o.host), [_override(o.parameter, {"value": 1})])
		r.compliant
		[e.relation | some e in r.parameter_exceptions] == ["invalid"]
	}
}

test_au_12_nothing_that_needs_a_parameter_passes_without_it if {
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
