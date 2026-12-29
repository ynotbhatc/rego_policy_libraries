# What the golden benchmark for Windows Server 2022 says about the two benchmarks it compares, checked against their own
# modules, in every server role.
#
#   1. A host that passes every golden check at the golden defaults passes every STIG rule and every CIS recommendation
#      the checks cite. So "the stricter value wins" is tested, not claimed.
#   2. The values golden/parameters/windows_server_2022/data.json records for the STIG and for CIS are the values those
#      modules enforce: each module accepts its recorded value and refuses the next looser one.
#
# The STIG rules the library does not implement are in NOT_COVERED: nothing here compares a golden value with them.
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
	count(cited) == 33
	open := [[name, id] | some name, results in _stig_results; some id in cited; not results[id] in {"pass", "not_applicable"}]
	print("open STIG rules:", open)
	count(open) == 0

	# and no rule is only ever not applicable
	cited == {id | some results in _stig_results; some id in cited; results[id] == "pass"}
}

test_a_golden_pass_is_a_pass_of_every_cited_cis_recommendation if {
	cited := _cited("cis")
	count(cited) == 179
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

test_recorded_stig_inactivity_limit_is_the_stig_module_s if {
	v := _parameters.inactivity_limit.stig.value
	path := ["registry", _system, "InactivityTimeoutSecs"]
	stig.registry_so.finding_r_wn22_so_000120.status == "Not_a_Finding" with input as _at(path, v)
	stig.registry_so.finding_r_wn22_so_000120.status == "Open" with input as _at(path, v + 1)
}

# every number either benchmark states is compared above
test_every_recorded_number_is_covered if {
	kinds := {"at_most", "at_least", "zero_or_at_least"}
	{n | some n, p in _parameters; p.kind in kinds; is_number(p.cis.value)} == {row[0] | some row in _cis_numbers}
	{n | some n, p in _parameters; p.kind in kinds; is_number(p.stig.value)} == {"inactivity_limit"}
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
	recorded := {id: {e | some e in p.cis.value} | some name, p in _parameters; startswith(name, "audit_"); some id in p.cis.ids}
	recorded == {id: events[row.bits] | some id, row in cis.advanced_audit.controls}
}

test_recorded_right_holders_are_the_cis_module_s if {
	rights := {name: p | some name, p in _parameters; startswith(name, "rdp_"); p.kind in {"allowed", "required"}}
	count(rights) == 4
	every p in rights {
		row := cis.local_policies.controls[p.cis.ids[0]]
		{s | some s in p.cis.value} == {s | some s in row.sids}
		row.mode == {"allowed": "only", "required": "include"}[p.kind]
	}
}

test_the_golden_notice_is_the_stig_s_text if {
	_parameters.banner_text["default"] == stig.registry_so._dod_banner
}

# a parameter whose STIG value the library does not hold says so
test_an_unknown_stig_value_is_marked if {
	every p in _parameters {
		_stig_value_stated(p)
	}
}

_stig_value_stated(p) if p.stig.value != null

_stig_value_stated(p) if {
	p.stig.value == null
	startswith(p.stig.note, "source not in library")
}
