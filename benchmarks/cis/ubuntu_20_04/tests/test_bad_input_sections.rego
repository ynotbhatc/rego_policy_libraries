package cis_ubuntu_20_04_bad_input_sections_test

# (top-level package name on purpose: the smoke test evaluates everything under data.cis_ubuntu_20_04)
#
# Bad evidence in the section modules (bad-input backlog, 2026-12): what each section reports when OPA is
# queried with no input document, when a list or a text fact arrives as another type, and when a collector's
# own summary flag disagrees with the fact it summarises. Each case mutates the section's all-pass input and
# asserts the exact finding.

import rego.v1

sections := [
	"apparmor", "auditd", "boot_security", "cron", "file_permissions", "initial_setup", "logging", "network",
	"pam", "services", "ssh", "sudo", "user_group",
]

# No input document at all is the same as an empty one: the report is defined, fails, and carries the same findings.
# (No `with input as`: the query below runs with input undefined.)
test_no_input_document_reports_like_empty_input if {
	every s in sections {
		none := data.cis_ubuntu_20_04[s].report
		empty := data.cis_ubuntu_20_04[s].report with input as {}
		none.compliant == false
		none.total_violations > 0
		none.total_violations == empty.total_violations
	}
}

test_filesystem_no_input_document_reports_like_empty_input if {
	none := data.cis_ubuntu_20_04.filesystem.compliance_report
	empty := data.cis_ubuntu_20_04.filesystem.compliance_report with input as {}
	none.compliant == false
	none.total_violations > 0
	none.total_violations == empty.total_violations
}

# ── apparmor: a profile mode is one of the known modes ──
# 1.6.1.3 and 1.6.1.4 are answered by the profile rows or by the two tallies; one all-pass input for each
apparmor_flags := {
	"installed": true, "utils_installed": true, "bootloader_enabled": true,
	"grub_cmdline": "apparmor=1 security=apparmor", "service_active": true, "service_enabled": true,
}

apparmor_good := {"apparmor": object.union(apparmor_flags, {"profiles": [{"name": "usr.sbin.sshd", "mode": "enforce"}]})}

apparmor_tallies := {"apparmor": object.union(apparmor_flags, {"unloaded_profiles": 0, "complain_profiles": 0})}

test_apparmor_tallies_pass if data.cis_ubuntu_20_04.apparmor.report.compliant with input as apparmor_tallies

test_apparmor_without_rows_and_tallies_fails if {
	r := data.cis_ubuntu_20_04.apparmor.report with input as {"apparmor": apparmor_flags}
	"CIS 1.6.1.3: evidence missing - apparmor.unloaded_profiles (or apparmor.profiles) not collected" in r.violations
	"CIS 1.6.1.4: evidence missing - apparmor.complain_profiles (or apparmor.profiles) not collected" in r.violations
}

test_apparmor_good_passes if data.cis_ubuntu_20_04.apparmor.report.compliant with input as apparmor_good

test_apparmor_unknown_profile_mode_fails if {
	some bad in ["false", "true", "no", "enforcing"]
	i := json.patch(apparmor_good, [{"op": "replace", "path": "/apparmor/profiles/0/mode", "value": bad}])
	r := data.cis_ubuntu_20_04.apparmor.report with input as i
	not r.compliant
	sprintf("CIS 1.6.1.3: evidence invalid — apparmor.profiles[0].mode is not a profile mode (got %q)", [bad]) in r.violations
}

test_apparmor_known_profile_modes_keep_their_meaning if {
	c := data.cis_ubuntu_20_04.apparmor.report with input as json.patch(apparmor_good, [{"op": "replace", "path": "/apparmor/profiles/0/mode", "value": "complain"}])
	c.violations == ["CIS 1.6.1.4: AppArmor profile 'usr.sbin.sshd' is in complain mode, should be enforce"]
	u := data.cis_ubuntu_20_04.apparmor.report with input as json.patch(apparmor_good, [{"op": "replace", "path": "/apparmor/profiles/0/mode", "value": "unloaded"}])
	u.violations == ["CIS 1.6.1.3: AppArmor profile 'usr.sbin.sshd' is not loaded"]
}

# ── file permissions: the sweep count decides, not the collector's summary flag ──
fp_good := data.cis_ubuntu_20_04.file_permissions_test.good

test_file_permissions_good_passes if data.cis_ubuntu_20_04.file_permissions.report.compliant with input as fp_good

test_sweep_count_is_a_finding_whatever_the_summary_says if {
	some [section, msg] in [
		["world_writable", "CIS 6.1.10: 3 world-writable files found on system"],
		["unowned_files", "CIS 6.1.11: 3 unowned files found on system"],
		["ungrouped_files", "CIS 6.1.12: 3 ungrouped files found on system"],
	]
	i := json.patch(fp_good, [
		{"op": "add", "path": sprintf("/%s/count", [section]), "value": 3},
		{"op": "add", "path": sprintf("/%s/compliant", [section]), "value": true},
	])
	r := data.cis_ubuntu_20_04.file_permissions.report with input as i
	not r.compliant
	msg in r.violations
}

test_critical_files_tally_must_be_a_number if {
	some [bad, type] in [["0", "string"], [true, "boolean"]]
	i := json.patch(fp_good, [{"op": "add", "path": "/critical_files/non_compliant_count", "value": bad}])
	r := data.cis_ubuntu_20_04.file_permissions.report with input as i
	not r.compliant
	sprintf("CIS 6.1.x: evidence missing — critical_files.non_compliant_count is not a number (got %s)", [type]) in r.violations
}

test_critical_files_tally_is_optional if {
	i := json.patch(fp_good, [{"op": "add", "path": "/critical_files/non_compliant_count", "value": 0}])
	data.cis_ubuntu_20_04.file_permissions.report.compliant with input as i
	data.cis_ubuntu_20_04.file_permissions.report.compliant with input as json.remove(i, ["/critical_files/non_compliant_count"])
}

# ── network ──
net_good := data.cis_ubuntu_20_04.network_test.good

test_network_good_passes if data.cis_ubuntu_20_04.network.report.compliant with input as net_good

test_forwarding_is_a_finding_whatever_the_collector_verdict_says if {
	some [key, flag, msg] in [
		["ipv4_forwarding", "ipv4_compliant", "CIS 3.1.1: IPv4 forwarding is enabled (value: 1, expected: 0)"],
		["ipv6_forwarding", "ipv6_compliant", "CIS 3.1.1: IPv6 forwarding is enabled (value: 1, expected: 0)"],
	]
	i := json.patch(net_good, [
		{"op": "add", "path": sprintf("/ip_forwarding/%s", [key]), "value": 1},
		{"op": "add", "path": sprintf("/ip_forwarding/%s", [flag]), "value": true},
	])
	r := data.cis_ubuntu_20_04.network.report with input as i
	not r.compliant
	msg in r.violations
}

test_network_tallies_must_be_numbers if {
	some [path, name, prefix] in [
		["/sysctl_parameters/non_compliant_count", "sysctl_parameters.non_compliant_count", "CIS 3.x"],
		["/wireless_interfaces/count", "wireless_interfaces.count", "CIS 3.3.2"],
	]
	r := data.cis_ubuntu_20_04.network.report with input as json.patch(net_good, [{"op": "add", "path": path, "value": "00"}])
	not r.compliant
	sprintf("%s: evidence missing — %s is not a number (got string)", [prefix, name]) in r.violations
	data.cis_ubuntu_20_04.network.report.compliant with input as json.remove(json.patch(net_good, [{"op": "add", "path": path, "value": 0}]), [path])
}

# 3.3.1 reads ipv6.address_count only on a host that must have IPv6 off and reports it on: an all-pass input
# at that setting (no IPv6 address configured), so the fact is seen scored.
network_ipv6_required_off := json.patch(net_good, [
	{"op": "add", "path": "/require_ipv6_disabled", "value": true},
	{"op": "add", "path": "/ipv6", "value": {"disabled": false, "address_count": 0, "status": "enabled"}},
])

test_ipv6_required_off_fixture_passes if data.cis_ubuntu_20_04.network.report.compliant with input as network_ipv6_required_off

test_ipv6_address_count_is_scored_when_ipv6_must_be_off if {
	on := data.cis_ubuntu_20_04.network.report with input as json.patch(network_ipv6_required_off, [{"op": "replace", "path": "/ipv6/address_count", "value": 2}])
	"CIS 3.3.1: IPv6 is enabled but should be disabled (status: enabled, addresses: 2)" in on.violations
	str := data.cis_ubuntu_20_04.network.report with input as json.patch(network_ipv6_required_off, [{"op": "replace", "path": "/ipv6/address_count", "value": "00"}])
	"CIS 3.3.1: evidence missing — ipv6.address_count is not a number" in str.violations
	gone := data.cis_ubuntu_20_04.network.report with input as json.remove(network_ipv6_required_off, ["/ipv6/address_count"])
	"CIS 3.3.1: evidence missing — ipv6.address_count not collected" in gone.violations
}

# ── initial setup: the repository and key lists are lists ──
is_good := data.cis_ubuntu_20_04.initial_setup_test.good

test_initial_setup_good_passes if data.cis_ubuntu_20_04.initial_setup.report.compliant with input as is_good

test_repo_and_key_lists_must_be_lists if {
	some [key, ctl] in [["enabled_repos", "1.2.1"], ["gpg_keys", "1.2.2"]]
	some [bad, type] in [[null, "null"], ["main", "string"], [true, "boolean"], [1, "number"]]
	i := json.patch(is_good, [{"op": "replace", "path": sprintf("/initial_setup/%s", [key]), "value": bad}])
	r := data.cis_ubuntu_20_04.initial_setup.report with input as i
	not r.compliant
	sprintf("CIS %s: evidence missing — initial_setup.%s is not a list (got %s)", [ctl, key, type]) in r.violations
}

# ── ssh: host key lists are lists of rows, the configuration is text ──
ssh_good := {"ssh": data.cis_ubuntu_20_04.ssh_test.good_ssh}

test_ssh_good_passes if data.cis_ubuntu_20_04.ssh.report.compliant with input as ssh_good

test_host_key_lists_must_be_lists if {
	some [key, ctl] in [["private_key_files", "5.2.2"], ["public_key_files", "5.2.3"]]
	some bad in [null, "/etc/ssh/ssh_host_rsa_key", true]
	i := json.patch(ssh_good, [{"op": "replace", "path": sprintf("/ssh/%s", [key]), "value": bad}])
	r := data.cis_ubuntu_20_04.ssh.report with input as i
	not r.compliant
	sprintf("CIS %s: evidence missing — ssh.%s not collected", [ctl, key]) in r.violations
}

test_host_key_rows_must_be_objects if {
	some [key, ctl] in [["private_key_files", "5.2.2"], ["public_key_files", "5.2.3"]]
	i := json.patch(ssh_good, [{"op": "replace", "path": sprintf("/ssh/%s", [key]), "value": ["0600"]}])
	r := data.cis_ubuntu_20_04.ssh.report with input as i
	not r.compliant
	sprintf("CIS %s: evidence missing — ssh.%s[0] is not an object (got string)", [ctl, key]) in r.violations
}

test_sshd_config_must_be_text if {
	some bad in [null, false, true, 1]
	r := data.cis_ubuntu_20_04.ssh.report with input as json.patch(ssh_good, [{"op": "replace", "path": "/ssh/sshd_config_raw", "value": bad}])
	not r.compliant
	"CIS 5.2.x: evidence missing — ssh.sshd_config_raw not collected" in r.violations
}

# ── cron, sudo: a path fact that is absent or null is "not collected"; a wrong type is reported with its value ──
cron_good := data.cis_ubuntu_20_04.cron_test.good

test_cron_good_passes if data.cis_ubuntu_20_04.cron.report.compliant with input as cron_good

cron_path_facts := {
	"crontab_mode": "5.1.2", "crontab_owner": "5.1.2", "crontab_group": "5.1.2",
	"cron_hourly_mode": "5.1.3", "cron_hourly_owner": "5.1.3", "cron_daily_mode": "5.1.4", "cron_daily_owner": "5.1.4",
	"cron_weekly_mode": "5.1.5", "cron_weekly_owner": "5.1.5", "cron_monthly_mode": "5.1.6", "cron_monthly_owner": "5.1.6",
	"cron_d_mode": "5.1.7", "cron_d_owner": "5.1.7",
}

test_cron_path_fact_absent_or_null_is_not_collected if {
	every key, ctl in cron_path_facts {
		msg := sprintf("CIS %s: evidence missing — cron.%s not collected", [ctl, key])
		gone := data.cis_ubuntu_20_04.cron.report with input as json.remove(cron_good, [sprintf("/cron/%s", [key])])
		msg in gone.violations
		null_ := data.cis_ubuntu_20_04.cron.report with input as json.patch(cron_good, [{"op": "replace", "path": sprintf("/cron/%s", [key]), "value": null}])
		msg in null_.violations
	}
}

test_cron_path_fact_of_wrong_type_fails if {
	every key, _ in cron_path_facts {
		some bad in [false, "false", "true", "no"]
		r := data.cis_ubuntu_20_04.cron.report with input as json.patch(cron_good, [{"op": "replace", "path": sprintf("/cron/%s", [key]), "value": bad}])
		not r.compliant
	}
}

test_cron_allow_mode_is_required_when_the_file_exists if {
	some [key, ctl] in [["cron_allow_mode", "5.1.8"], ["at_allow_mode", "5.1.9"]]
	some i in [
		json.remove(cron_good, [sprintf("/cron/%s", [key])]),
		json.patch(cron_good, [{"op": "replace", "path": sprintf("/cron/%s", [key]), "value": null}]),
	]
	r := data.cis_ubuntu_20_04.cron.report with input as i
	sprintf("CIS %s: evidence missing — cron.%s not collected", [ctl, key]) in r.violations
}

sudo_good := data.cis_ubuntu_20_04.sudo_test.good

test_sudoers_mode_absent_null_or_wrong_type_fails if {
	gone := data.cis_ubuntu_20_04.sudo.report with input as json.remove(sudo_good, ["/sudo/sudoers_mode"])
	"CIS 5.3.8: evidence missing — sudo.sudoers_mode not collected" in gone.violations
	null_ := data.cis_ubuntu_20_04.sudo.report with input as json.patch(sudo_good, [{"op": "replace", "path": "/sudo/sudoers_mode", "value": null}])
	"CIS 5.3.8: evidence missing — sudo.sudoers_mode not collected" in null_.violations
	bool := data.cis_ubuntu_20_04.sudo.report with input as json.patch(sudo_good, [{"op": "replace", "path": "/sudo/sudoers_mode", "value": false}])
	"CIS 5.3.8: evidence invalid — sudo.sudoers_mode cannot be read as a file mode (got boolean false): send a string of octal digits such as \"0644\"; a JSON number is not read as octal" in bool.violations
	not "CIS 5.3.8: /etc/sudoers has mode false, should be 0440 or more restrictive" in bool.violations
}

# ── pam, auditd: collected files are text ──
pam_good := {"pam": data.cis_ubuntu_20_04.pam_test.good_pam}

test_pam_good_passes if data.cis_ubuntu_20_04.pam.report.compliant with input as pam_good

test_pam_text_facts_must_be_text if {
	some [key, msg] in [
		["pwquality_conf_raw", "CIS 5.4.1: evidence missing — pam.pwquality_conf_raw not collected"],
		["common_password_raw", "CIS 5.4.4: evidence missing — pam.common_password_raw not collected"],
	]
	some i in [
		json.remove(pam_good, [sprintf("/pam/%s", [key])]),
		json.patch(pam_good, [{"op": "replace", "path": sprintf("/pam/%s", [key]), "value": null}]),
		json.patch(pam_good, [{"op": "replace", "path": sprintf("/pam/%s", [key]), "value": false}]),
		json.patch(pam_good, [{"op": "replace", "path": sprintf("/pam/%s", [key]), "value": 1}]),
	]
	r := data.cis_ubuntu_20_04.pam.report with input as i
	not r.compliant
	msg in r.violations
}

test_pam_default_umask_absent_null_or_not_octal_fails if {
	gone := data.cis_ubuntu_20_04.pam.report with input as json.remove(pam_good, ["/pam/default_umask"])
	"CIS 5.5.x: evidence missing — pam.default_umask not collected" in gone.violations
	null_ := data.cis_ubuntu_20_04.pam.report with input as json.patch(pam_good, [{"op": "replace", "path": "/pam/default_umask", "value": null}])
	"CIS 5.5.x: evidence missing — pam.default_umask not collected" in null_.violations
	some bad in [false, "false", "no"]
	r := data.cis_ubuntu_20_04.pam.report with input as json.patch(pam_good, [{"op": "replace", "path": "/pam/default_umask", "value": bad}])
	sprintf("CIS 5.5.x: evidence invalid — pam.default_umask cannot be read as a umask (got %s %s): send a string of octal digits such as \"027\"; a JSON number is not read as octal", [type_name(bad), json.marshal(bad)]) in r.violations
}

# (the auditd test input carries no audit rules, so it is a base for mutation, not an all-pass input)
auditd_good := data.cis_ubuntu_20_04.auditd_test.good

test_auditd_sections_and_texts_are_typed if {
	some [path, msg] in [
		["/services/auditd.service", "CIS 4.1.1.2: evidence missing — services.auditd.service not collected"],
		["/bootloader/grub_config", "CIS 4.1.1.3: evidence missing — bootloader.grub_config not collected"],
		["/auditd/config", "CIS 4.1.2.1: evidence missing — auditd.config not collected"],
		["/auditd/log_permissions", "CIS 4.1.4.1: evidence missing — auditd.log_permissions not collected"],
	]
	some i in [
		json.remove(auditd_good, [path]),
		json.patch(auditd_good, [{"op": "replace", "path": path, "value": null}]),
		json.patch(auditd_good, [{"op": "replace", "path": path, "value": false}]),
		json.patch(auditd_good, [{"op": "replace", "path": path, "value": 1}]),
	]
	r := data.cis_ubuntu_20_04.auditd.report with input as i
	not r.compliant
	msg in r.violations
}

# ── filesystem: a module row's loaded / disabled facts are read when sent ──
fs_good := json.patch(data.cis_ubuntu_20_04.filesystem_test.good, [{
	"op": "replace", "path": "/disabled_filesystem_modules/modules",
	"value": [{"module": "cramfs", "compliant": true, "loaded": false, "disabled": true}],
}])

test_filesystem_good_passes if data.cis_ubuntu_20_04.filesystem.compliance_report.compliant with input as fs_good

test_module_loaded_or_not_disabled_fails_whatever_the_row_verdict_says if {
	loaded := data.cis_ubuntu_20_04.filesystem.compliance_report with input as json.patch(fs_good, [{"op": "replace", "path": "/disabled_filesystem_modules/modules/0/loaded", "value": true}])
	loaded.violations == ["CIS 1.1.1.x: Filesystem module 'cramfs' is not disabled (loaded: true, disabled: true)"]
	enabled := data.cis_ubuntu_20_04.filesystem.compliance_report with input as json.patch(fs_good, [{"op": "replace", "path": "/disabled_filesystem_modules/modules/0/disabled", "value": false}])
	enabled.violations == ["CIS 1.1.1.x: Filesystem module 'cramfs' is not disabled (loaded: false, disabled: false)"]
}

test_module_loaded_and_disabled_are_booleans_when_sent if {
	some key in ["loaded", "disabled"]
	some [bad, type] in [["true", "string"], ["false", "string"], ["no", "string"], [1, "number"]]
	i := json.patch(fs_good, [{"op": "replace", "path": sprintf("/disabled_filesystem_modules/modules/0/%s", [key]), "value": bad}])
	r := data.cis_ubuntu_20_04.filesystem.compliance_report with input as i
	not r.compliant
	sprintf("CIS 1.1.1.x: evidence missing — disabled_filesystem_modules.modules[0].%s is not a boolean (got %s)", [key, type]) in r.violations
}

# the two facts are optional detail: the row's own verdict (compliant, a required boolean) answers without them
test_module_row_verdict_answers_without_the_detail if {
	some key in ["loaded", "disabled"]
	data.cis_ubuntu_20_04.filesystem.compliance_report.compliant with input as json.remove(fs_good, [sprintf("/disabled_filesystem_modules/modules/0/%s", [key])])
	data.cis_ubuntu_20_04.filesystem.compliance_report.compliant with input as json.patch(fs_good, [{"op": "replace", "path": sprintf("/disabled_filesystem_modules/modules/0/%s", [key]), "value": null}])
}

# ── sudo: timestamp_timeout unset passes 5.3.6 (sudo's default is 5 minutes; decision 2026-10-19) ──
test_timestamp_timeout_absent_passes_by_decision if {
	data.cis_ubuntu_20_04.sudo.report.compliant with input as json.remove(data.cis_ubuntu_20_04.sudo_test.good, ["/sudo/timestamp_timeout"])
}

test_timestamp_timeout_sent_must_be_a_number_in_range if {
	some [bad, msg] in [
		["5", "CIS 5.3.6: evidence missing — sudo.timestamp_timeout is not a number"],
		[null, "CIS 5.3.6: evidence missing — sudo.timestamp_timeout is not a number"],
		[30, "CIS 5.3.6: sudo timestamp_timeout is 30 minutes, should be 15 or less"],
	]
	r := data.cis_ubuntu_20_04.sudo.report with input as json.patch(data.cis_ubuntu_20_04.sudo_test.good, [{"op": "replace", "path": "/sudo/timestamp_timeout", "value": bad}])
	msg in r.violations
}
