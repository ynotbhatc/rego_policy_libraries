# What the golden benchmark for RHEL 9 says about the two benchmarks it compares, checked against their own modules.
#
#   1. A host that passes every golden check at the golden defaults passes every STIG rule and every CIS recommendation
#      the checks cite. So "the stricter value wins" is tested, not claimed.
#   2. The values golden/parameters/rhel_9/data.json records for the STIG and for CIS are the values those modules
#      enforce: each module accepts its recorded value and refuses the next looser one.
package golden_rhel_9_and_benchmarks_test

import data.cis_rhel9
import data.golden.rhel_9 as golden
import data.golden.rhel_9.fixtures_test as fixtures
import data.stig.rhel_9 as stig
import rego.v1

_parameters := data.golden.parameters.rhel_9

# Two facts have one name and two shapes. The STIG module reads crypto_policy as the policy's name; the golden module
# reads it either way, and the text of CURRENT.pol needs the other one.
_stig_host := object.union(object.remove(fixtures.host_stig_facts, ["crypto_policy"]), {
	# three facts only the STIG module needs, because the golden modules read the same settings from others
	"pam": {"password_auth": {"pam_unix_password_lines": ["password sufficient pam_unix.so sha512 shadow use_authtok"]}},
	"shadow_maxdays_out_of_range": [],
	"crypto_policy": "FIPS",
	"crypto_policy_state": {"hash": _parameters.crypto_policy_hashes["default"], "min_rsa_size": 2048},
})

# the profile, and two facts the CIS module wants reported where the golden module needs them only when they are bad news
_cis_host := object.union(fixtures.host_cis_facts, {
	"profile": "level2_server",
	"packages": {"audit-libs": true},
	"initial_setup": {"gdm_installed": true},
})

_cited(lane) := {id | some check in golden.control_results; some id in check[lane]}

_open(results, cited) := [{"id": r.id, "status": r.status, "findings": r.findings} |
	some r in results
	r.id in cited
	not r.status in {"pass", "not_applicable"}
]

test_a_golden_pass_is_a_pass_of_every_cited_stig_rule if {
	golden.compliance_report.compliant with input as fixtures.host_stig_facts
	results := stig.compliance_report.control_results with input as _stig_host
	cited := _cited("stig")
	count(cited) > 150
	cited - {r.id | some r in results} == set()
	open := _open(results, cited)
	print("open STIG rules:", open)
	count(open) == 0
}

test_a_golden_pass_is_a_pass_of_every_cited_cis_recommendation if {
	golden.compliance_report.compliant with input as fixtures.host_cis_facts
	results := cis_rhel9.control_results with input as _cis_host
	cited := _cited("cis")
	count(cited) > 100
	cited - {r.id | some r in results} == set()
	open := _open(results, cited)
	print("open CIS recommendations:", open)
	count(open) == 0
}

# ---- the recorded values

# [parameter, STIG rule, path of the fact, step to the next looser value]
_stig_numbers := [
	["faillock_deny", "RHEL-09-411075", "/faillock_conf/deny", 1],
	["faillock_fail_interval", "RHEL-09-411085", "/faillock_conf/fail_interval", 1],
	["desktop_idle_delay", "RHEL-09-271065", "/gnome/session_idle_delay", 1],
	["desktop_lock_delay", "RHEL-09-271075", "/gnome/screensaver_lock_delay", 1],
	["shell_timeout", "RHEL-09-412035", "/profile_tmout/0/value", 1],
	["sshd_client_alive_count_max", "RHEL-09-255095", "/ssh_config/ClientAliveCountMax", 1],
	["sshd_client_alive_interval", "RHEL-09-255100", "/ssh_config/ClientAliveInterval", 1],
	["password_max_days", "RHEL-09-411010", "/password_policy/maxdays", 1],
	["password_min_days", "RHEL-09-611075", "/password_policy/mindays", -1],
	["password_min_length", "RHEL-09-611090", "/password_policy/minlen", -1],
	["password_min_changed", "RHEL-09-611115", "/password_policy/difok", -1],
	["password_min_classes", "RHEL-09-611130", "/password_policy/minclass", -1],
	["password_class_credit", "RHEL-09-611070", "/password_policy/dcredit", 1],
	["password_max_repeat", "RHEL-09-611125", "/password_policy/maxrepeat", 1],
	["password_max_class_repeat", "RHEL-09-611120", "/password_policy/maxclassrepeat", 1],
	["password_retry", "RHEL-09-611010", "/password_policy/retry", 1],
	["crypto_policy_min_rsa", "RHEL-09-215105", "/crypto_policy_state/min_rsa_size", -1],
]

# one finding of the module that holds the rule, so that the other 444 rules are not evaluated for every value
_stig_status(rule, path, value) := s if {
	name := sprintf("finding_%s", [replace(lower(rule), "-", "_")])
	host := json.patch(_stig_host, [{"op": "replace", "path": path, "value": value}])
	s := _stig_finding(name).status with input as host
}

_stig_finding(name) := stig.account_auth[name]

_stig_finding(name) := stig.ssh_config[name]

_stig_finding(name) := stig.configuration_management[name]

test_recorded_stig_values_are_the_stig_module_s if {
	wrong := [name |
		some [name, rule, path, step] in _stig_numbers
		v := _parameters[name].stig.value
		not _boundary(_stig_status(rule, path, v), _stig_status(rule, path, v + step), "Not_a_Finding", "Open")
	]
	print("wrong:", wrong)
	count(wrong) == 0
}

_boundary(at, beyond, good, bad) if {
	at == good
	beyond == bad
}

# [parameter, recommendation, path of the fact, text before the value (null: the fact is the value), step]
_cis_numbers := [
	["faillock_deny", "5.3.3.1.1", "/pam/faillock_conf_raw", "deny = ", 1],
	["faillock_unlock_time", "5.3.3.1.2", "/pam/faillock_conf_raw", "\nunlock_time = ", -1],
	["faillock_root_unlock_time", "5.3.3.1.3", "/pam/faillock_conf_raw", "root_unlock_time = ", -1],
	["password_min_changed", "5.3.3.2.1", "/pam/pwquality_conf_raw", "difok = ", -1],
	["password_min_length", "5.3.3.2.2", "/pam/pwquality_conf_raw", "minlen = ", -1],
	["password_max_repeat", "5.3.3.2.4", "/pam/pwquality_conf_raw", "maxrepeat = ", 1],
	["password_max_sequence", "5.3.3.2.5", "/pam/pwquality_conf_raw", "maxsequence = ", 1],
	["password_history", "5.3.3.3.1", "/pam/pwhistory_conf_raw", "remember = ", -1],
	["sshd_max_auth_tries", "5.1.17", "/ssh/sshd_config_raw", "maxauthtries ", 1],
	["sshd_login_grace_time", "5.1.15", "/ssh/sshd_config_raw", "logingracetime ", 1],
	["password_max_days", "5.4.1.1", "/pam/pass_max_days", null, 1],
	["password_warn_days", "5.4.1.3", "/pam/pass_warn_age", null, -1],
	["shell_timeout", "5.4.3.2", "/pam/tmout", null, 1],
	["desktop_idle_delay", "1.8.3", "/initial_setup/gdm_idle_delay", null, 1],
	["desktop_lock_delay", "1.8.3", "/initial_setup/gdm_lock_delay", null, 1],
]

_cis_status(id, path, value) := s if {
	statuses := object.union_n([
		cis_rhel9.ssh.control_status,
		cis_rhel9.pam.control_status,
		cis_rhel9.initial_setup.control_status,
	]) with input as json.patch(_cis_host, [{"op": "replace", "path": path, "value": value}])
	s := statuses[id]
}

_written(_, null, value) := value

_written(path, before, value) := regex.replace(object.get(_cis_host, split(trim_prefix(path, "/"), "/"), ""), sprintf("%s-?[0-9]+", [before]), sprintf("%s%d", [before, value])) if is_string(before)

test_recorded_cis_values_are_the_cis_module_s if {
	wrong := [name |
		some [name, id, path, before, step] in _cis_numbers
		v := _parameters[name].cis.value
		not _boundary(_cis_status(id, path, _written(path, before, v)), _cis_status(id, path, _written(path, before, v + step)), "pass", "fail")
	]
	print("wrong:", wrong)
	count(wrong) == 0
}

# every number either benchmark states is in one of the two tables above
test_every_recorded_number_is_covered if {
	kinds := {"at_most", "at_least", "zero_or_at_least"}
	{n | some n, p in _parameters; p.kind in kinds; is_number(p.cis.value)} == {row[0] | some row in _cis_numbers}
	{n | some n, p in _parameters; p.kind in kinds; is_number(p.stig.value)} == {row[0] | some row in _stig_numbers} | {"faillock_unlock_time", "password_hash_rounds"}
}

# the two numbers the first table cannot step: 0 has no looser neighbour that the rule reads as a limit, and rounds= is text
test_recorded_stig_unlock_time_and_rounds if {
	_stig_status("RHEL-09-411090", "/faillock_conf/unlock_time", _parameters.faillock_unlock_time.stig.value) == "Not_a_Finding"
	_stig_status("RHEL-09-411090", "/faillock_conf/unlock_time", 900) == "Open"
	n := _parameters.password_hash_rounds.stig.value
	line := "password sufficient pam_unix.so sha512 rounds=%d"
	_stig_status("RHEL-09-611050", "/pam_d/password-auth", [sprintf(line, [n])]) == "Not_a_Finding"
	_stig_status("RHEL-09-611050", "/pam_d/password-auth", [sprintf(line, [n - 1])]) == "Open"
}

# the values that are not numbers and that CIS alone accepts
test_recorded_cis_lists_are_the_cis_module_s if {
	_cis_status("5.1.16", "/ssh/sshd_config_raw", replace(_cis_host.ssh.sshd_config_raw, "loglevel VERBOSE", "loglevel INFO")) == "pass"
	_cis_status("5.1.16", "/ssh/sshd_config_raw", replace(_cis_host.ssh.sshd_config_raw, "loglevel VERBOSE", "loglevel DEBUG")) == "fail"
	_cis_status("5.4.1.4", "/pam/encrypt_method", "YESCRYPT") == "pass"
	_cis_status("5.4.1.4", "/pam/encrypt_method", "SHA256") == "fail"
	_cis_status("5.1.18", "/ssh/sshd_config_raw", replace(_cis_host.ssh.sshd_config_raw, "10:30:60", "10:30:61")) == "fail"
	_mode_status("0640") == "pass"
	_mode_status("0644") == "fail"
}

_mode_status(mode) := s if {
	host := json.patch(_cis_host, [{"op": "replace", "path": "/auditd/config_permissions/0/stat/mode", "value": mode}])
	s := cis_rhel9.auditd.control_status["6.2.4.5"] with input as host
}

test_the_golden_notice_is_the_stig_s_text if {
	_parameters.banner_text["default"] == stig.configuration_management.dod_banner
}
