# What the golden benchmark for Windows Server 2022 says about the two benchmarks it compares, checked against their own
# modules, in every server role.
#
#   1. A host that passes every golden check at the golden defaults passes every STIG rule and every CIS recommendation
#      the checks cite. So "the stricter value wins" is tested, not claimed.
#   2. The values golden/parameters/windows_server_2022/data.json records for the STIG and for CIS are the values those
#      modules enforce: each module accepts its recorded value and refuses the next looser one.
#
# The STIG rules that a person decides, or that another control checks, are in NOT_COVERED.
package golden_windows_server_2022_and_benchmarks_test

import data.cis_windows_server_2022 as cis
import data.golden.windows_server_2022 as golden
import data.golden.windows_server_2022.fixtures_test as fixtures
import data.stig.windows_server_2022 as stig
import rego.v1

_parameters := data.golden.parameters.windows_server_2022

# the golden modules match a registry key without regard to case and the two benchmark modules do not, so the host holds
# the keys in both spellings
_registry := object.union(fixtures.registry_member, fixtures.registry_dc)

_host(stig_role, cis_role) := object.union(fixtures.host_member, {
	"registry": _registry,
	"system_info": {"domain_role": stig_role},
	"cis_profile": {"role": cis_role},
})

_hosts := {
	"domain controller": _host("domain_controller", "domain_controller"),
	"member server": _host("member", "member_server"),
	"standalone server": _host("standalone", "member_server"),
}

_cited(lane) := {id | some check in golden.control_results; some id in check[lane]}

_stig_results[name] := {r.id: r.status | some r in rows} if {
	some name, host in _hosts
	rows := stig.compliance_report.control_results with input as host
}

_cis_results[name] := statuses if {
	some name, host in _hosts
	statuses := cis.lib.results with input as host
}

test_the_hosts_pass_every_golden_check if {
	every host in _hosts {
		golden.compliance_report.compliant with input as host
	}
}

test_a_golden_pass_is_a_pass_of_every_cited_stig_rule if {
	cited := _cited("stig")
	count(cited) == 95
	open := [[name, id] | some name, results in _stig_results; some id in cited; not results[id] in {"pass", "not_applicable"}]
	print("open STIG rules:", open)
	count(open) == 0

	# and no rule is only ever not applicable
	cited == {id | some results in _stig_results; some id in cited; results[id] == "pass"}
}

test_a_golden_pass_is_a_pass_of_every_cited_cis_recommendation if {
	cited := _cited("cis")
	count(cited) == 181
	open := [[name, id] | some name, results in _cis_results; some id in cited; not results[id] in {"pass", "not_applicable"}]
	print("open CIS recommendations:", open)
	count(open) == 0
	cited == {id | some results in _cis_results; some id in cited; results[id] == "pass"}
}

# ---- the recorded numbers

_system := "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System"

_winlogon := "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"

_laps := "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\LAPS"

_terminal := "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services"

# [parameter, recommendation, path of the fact, step to the next looser value]
_cis_numbers := [
	["lockout_threshold", "1.2.2", ["secedit", "system_access", "LockoutBadCount"], 1],
	["lockout_duration", "1.2.1", ["secedit", "system_access", "LockoutDuration"], -1],
	["lockout_window", "1.2.4", ["secedit", "system_access", "ResetLockoutCount"], -1],
	["password_history", "1.1.1", ["secedit", "system_access", "PasswordHistorySize"], -1],
	["password_max_age", "1.1.2", ["secedit", "system_access", "MaximumPasswordAge"], 1],
	["password_min_age", "1.1.3", ["secedit", "system_access", "MinimumPasswordAge"], -1],
	["password_min_length", "1.1.4", ["secedit", "system_access", "MinimumPasswordLength"], -1],
	["password_expiry_warning_min", "2.3.7.7", ["registry", _winlogon, "PasswordExpiryWarning"], -1],
	["password_expiry_warning_max", "2.3.7.7", ["registry", _winlogon, "PasswordExpiryWarning"], 1],
	["laps_password_length", "18.9.26.5", ["registry", _laps, "PasswordLength"], -1],
	["laps_password_age", "18.9.26.6", ["registry", _laps, "PasswordAgeDays"], 1],
	["laps_reset_delay", "18.9.26.7", ["registry", _laps, "PostAuthenticationResetDelay"], 1],
	["inactivity_limit", "2.3.7.3", ["registry", _system, "InactivityTimeoutSecs"], 1],
	["rdp_idle_limit", "18.10.57.3.10.1", ["registry", _terminal, "MaxIdleTime"], 1],
	["smb_idle_limit", "2.3.9.1", ["registry", "HKLM\\SYSTEM\\CurrentControlSet\\Services\\LanManServer\\Parameters", "AutoDisconnect"], 1],
	["smb_min_dialect", "18.6.7.1", ["registry", "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\LanmanServer", "MinSmb2Dialect"], -1],
]

_at(path, value) := json.patch(_hosts["member server"], [{"op": "replace", "path": path, "value": value}])

_cis_status(id, path, value) := s if {
	s := cis.lib.results[id] with input as _at(path, value)
}

test_recorded_cis_values_are_the_cis_module_s if {
	wrong := [name |
		some [name, id, path, step] in _cis_numbers
		v := _parameters[name].cis.value
		[_cis_status(id, path, v), _cis_status(id, path, v + step)] != ["pass", "fail"]
	]
	print("wrong:", wrong)
	count(wrong) == 0
}

# [parameter, rule, server role, path of the fact, step to the next looser value]
_stig_numbers := [
	["inactivity_limit", "WN22-SO-000120", "member server", ["registry", _system, "InactivityTimeoutSecs"], 1],
	["lockout_threshold", "WN22-AC-000020", "member server", ["secedit", "system_access", "LockoutBadCount"], 1],
	["lockout_duration", "WN22-AC-000010", "member server", ["secedit", "system_access", "LockoutDuration"], -1],
	["lockout_window", "WN22-AC-000030", "member server", ["secedit", "system_access", "ResetLockoutCount"], -1],
	["password_history", "WN22-AC-000040", "member server", ["secedit", "system_access", "PasswordHistorySize"], -1],
	["password_max_age", "WN22-AC-000050", "member server", ["secedit", "system_access", "MaximumPasswordAge"], 1],
	["password_min_age", "WN22-AC-000060", "member server", ["secedit", "system_access", "MinimumPasswordAge"], -1],
	["password_min_length", "WN22-AC-000070", "member server", ["secedit", "system_access", "MinimumPasswordLength"], -1],
	["ldap_idle_limit", "WN22-DC-000160", "domain controller", ["directory_service", "max_conn_idle_time"], 1],
]

_stig_status(rule, host, path, value) := s if {
	facts := json.patch(_hosts[host], [{"op": "replace", "path": path, "value": value}])
	rows := stig.compliance_report.control_results with input as facts
	some r in rows
	r.id == rule
	s := r.status
}

test_recorded_stig_values_are_the_stig_module_s if {
	wrong := [name |
		some [name, rule, host, path, step] in _stig_numbers
		v := _parameters[name].stig.value
		[_stig_status(rule, host, path, v), _stig_status(rule, host, path, v + step)] != ["pass", "fail"]
	]
	print("wrong:", wrong)
	count(wrong) == 0
}

# every number either benchmark states is compared above
test_every_recorded_number_is_covered if {
	kinds := {"at_most", "at_least", "zero_or_at_least"}
	{n | some n, p in _parameters; p.kind in kinds; is_number(p.cis.value)} == {row[0] | some row in _cis_numbers}
	{n | some n, p in _parameters; p.kind in kinds; is_number(p.stig.value)} == {row[0] | some row in _stig_numbers}
}

# CIS accepts an account that stays locked until an administrator unlocks it, written as 0 or as -1
test_cis_accepts_a_lock_without_end if {
	every v in [0, -1] {
		_cis_status("1.2.1", ["secedit", "system_access", "LockoutDuration"], v) == "pass"
	}
}

# ---- the recorded lists, against the rows of the CIS module

test_recorded_audit_events_are_the_cis_module_s if {
	events := {1: {"Success"}, 2: {"Failure"}, 3: {"Success", "Failure"}}
	recorded := {id: {e | some e in p.cis.value} | some name, p in _parameters; startswith(name, "audit_"); name != "audit_log_managers"; some id in p.cis.ids}
	recorded == {id: events[row.bits] | some id, row in cis.advanced_audit.controls}
}

test_recorded_audit_events_are_the_stig_module_s if {
	rules := stig.audit_policy.RULES
	every name, p in _parameters {
		_events_agree(name, p, rules)
	}

	# and no rule on these controls is left out of the parameters
	recorded := {id | some name, p in _parameters; startswith(name, "audit_"); some id in p.stig.ids}
	cited := {id | some id in _cited("stig"); rules[id]}
	recorded - {"WN22-UR-000170"} == cited
}

_events_agree(name, _, _) if not startswith(name, "audit_")

_events_agree("audit_log_managers", _, _)

_events_agree(name, p, _) if {
	startswith(name, "audit_")
	p.stig.value == null
}

_events_agree(name, p, rules) if {
	startswith(name, "audit_")
	{e | some e in p.stig.value} == {rules[id].event | some id in p.stig.ids}
}

test_recorded_right_holders_are_the_stig_module_s if {
	rules := stig.user_rights.RULES
	{s | some s in _parameters.audit_log_managers.stig.value} == {s | some s in rules["WN22-UR-000170"].only}
	{s | some s in _parameters.rdp_denied_domain_controller.stig.value} == {s | some s in rules["WN22-DC-000410"].holds}
	member := rules["WN22-MS-000120"]
	{s | some s in _parameters.rdp_denied_member_server.stig.value} == {s | some s in array.concat(member.holds, member.domain_holds)}
}

test_recorded_right_holders_are_the_cis_module_s if {
	rights := {[name, id]: object.union(p, {"id": id}) | some name, p in _parameters; name in _right_parameters; some id in p.cis.ids}
	count(rights) == 6
	every p in rights {
		row := cis.local_policies.controls[p.id]
		{s | some s in p.cis.value} == {s | some s in row.sids}
		row.mode == {"allowed": "only", "required": "include"}[p.kind]
	}
}

_right_parameters := {"rdp_logon_domain_controller", "rdp_logon_member_server", "rdp_denied_domain_controller", "rdp_denied_member_server", "audit_log_managers"}

test_the_golden_notice_is_the_stig_s_text if {
	_parameters.banner_text["default"] == stig.registry_so._dod_banner
}

# a parameter without a STIG value says why, and never that the library lacks the source
test_a_missing_stig_value_is_explained if {
	every p in _parameters {
		_stig_value_explained(p)
	}
}

_stig_value_explained(p) if p.stig.value != null

_stig_value_explained(p) if {
	p.stig.value == null
	startswith(p.stig.note, "The STIG ")
}
