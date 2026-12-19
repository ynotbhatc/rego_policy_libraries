package cis.rhel_10.all_pass_fixture_test

import rego.v1

# One complete, compliant host for the CIS Red Hat Enterprise Linux 10 policy: every fact the policy reads, nested fields
# included, set to a value it accepts (the policy has no profile selector). Written by hand from the rules of cis_rhel_10.rego.
# scripts/check_bad_input_fails.py finds this object by evaluation and mutates it fact by fact;
# schemas/input/ takes its types from it.

fixture_compliant := {
	"ansible_facts": {
		"ansible_modprobe_config": [
			{
				"filesystem": "squashfs",
				"state": "disabled",
			},
		],
		"grub_config": {
			"owner": "root",
			"group": "root",
			"mode": "0600",
		},
		"ansible_sysctl": {
			"fs.suid_dumpable": "0",
			"net.ipv6.conf.all.disable_ipv6": "0",
			"net.ipv6.conf.default.disable_ipv6": "0",
		},
		"security_limits": [
			{
				"domain": "*",
				"limit_type": "hard",
				"limit_item": "core",
				"value": "0",
			},
		],
		"ansible_interfaces": [
			{
				"name": "eth0",
				"ipv6": [
					{
						"address": "2001:db8::10",
						"prefix": "64",
					},
				],
			},
		],
		"ansible_packages": {
			"audit": {
				"version": "4.0.2",
			},
		},
		"postfix_config": {
			"inet_interfaces": "localhost",
		},
		"nftables_config": {
			"tables": [
				{
					"name": "filter",
					"chains": [
						"input",
						"forward",
						"output",
					],
					"input_policy": "drop",
					"forward_policy": "drop",
					"output_policy": "drop",
				},
			],
			"rules": [
				{
					"interface": "lo",
					"action": "accept",
				},
				{
					"connection_state": "established",
					"action": "accept",
				},
			],
		},
		"ansible_services": {
			"crond": {
				"state": "running",
				"enabled": true,
			},
		},
		"file_permissions": {
			"/etc/cron.allow": {
				"owner": "root",
				"group": "root",
				"mode": "0600",
			},
			"/etc/at.allow": {
				"owner": "root",
				"group": "root",
				"mode": "0600",
			},
		},
		"pam_config": {
			"faillock": {
				"deny": 5,
				"unlock_time": 900,
				"configured": true,
			},
			"pwquality": {
				"minlen": 14,
				"minclass": 4,
			},
			"su_restricted": true,
		},
		"shell_timeout": 900,
		"system_files": [
			{
				"path": "/etc/passwd",
				"permissions_correct": true,
			},
		],
		"root_path": {
			"directories": [
				"/usr/local/sbin",
				"/usr/local/bin",
				"/usr/sbin",
				"/usr/bin",
			],
		},
		"directory_permissions": {
			"/usr/local/sbin": {
				"owner": "root",
				"world_writable": false,
			},
			"/usr/local/bin": {
				"owner": "root",
				"world_writable": false,
			},
			"/usr/sbin": {
				"owner": "root",
				"world_writable": false,
			},
			"/usr/bin": {
				"owner": "root",
				"world_writable": false,
			},
		},
		"podman_config": {
			"rootless_mode": true,
			"seccomp_enabled": true,
			"network_policy_enabled": true,
		},
		"systemd_services": [
			{
				"name": "app.service",
				"custom": true,
				"user_directive": true,
			},
		],
	},
}

test_cis_rhel10_all_pass_fixture_is_compliant if {
	r := data.cis_rhel10.main.compliance_report with input as fixture_compliant
	r.compliant == true
	count(r.violations) == 0
	r.total_controls > 0
	r.compliance_percentage == 100
	r.failed_controls == 0
}

test_cis_rhel_10_all_pass_fixture_is_compliant if {
	r := data.cis.rhel_10.main.compliance_report with input as fixture_compliant
	r.compliant == true
	count(r.violations) == 0
	r.total_controls > 0
	r.compliance_percentage == 100
	r.failed_controls == 0
}

# a wrong value (/ansible_facts/grub_config/mode) is reported against recommendation UNMAPPED-RHEL10-1.2
test_cis_rhel10_wrong_value_is_not_compliant if {
	r := data.cis_rhel10.main.compliance_report with input as json.patch(fixture_compliant, [{"op": "replace", "path": "/ansible_facts/grub_config/mode", "value": "0777"}])
	r.compliant == false
	some v in r.violations
	startswith(v, "UNMAPPED-RHEL10-1.2: ")
}

# a value of the wrong type (/ansible_facts/ansible_services/crond/enabled) is reported against recommendation 5.1.1
test_cis_rhel10_wrong_type_is_not_compliant if {
	r := data.cis_rhel10.main.compliance_report with input as json.patch(fixture_compliant, [{"op": "replace", "path": "/ansible_facts/ansible_services/crond/enabled", "value": "true"}])
	r.compliant == false
	some v in r.violations
	startswith(v, "5.1.1: ")
}

# a missing section (/ansible_facts/ansible_modprobe_config) is reported against recommendation 1.1.1.1
test_cis_rhel10_missing_is_not_compliant if {
	r := data.cis_rhel10.main.compliance_report with input as json.remove(fixture_compliant, ["/ansible_facts/ansible_modprobe_config"])
	r.compliant == false
	some v in r.violations
	startswith(v, "1.1.1.1: ")
}

# one world-writable directory among secure ones in root's PATH fails 6.2 (every directory must be secure, not one of them)
test_cis_rhel10_one_world_writable_path_directory_fails if {
	r := data.cis_rhel10.main.compliance_report with input as json.patch(fixture_compliant, [{"op": "replace", "path": "/ansible_facts/directory_permissions/~1usr~1local~1bin/world_writable", "value": true}])
	r.compliant == false
	some v in r.violations
	startswith(v, "UNMAPPED-RHEL10-6.2: ")
}

# world_writable sent as the string "false" is not the boolean false
test_cis_rhel10_world_writable_text_is_not_false if {
	r := data.cis_rhel10.main.compliance_report with input as json.patch(fixture_compliant, [{"op": "replace", "path": "/ansible_facts/directory_permissions/~1usr~1bin/world_writable", "value": "false"}])
	r.compliant == false
	some v in r.violations
	startswith(v, "UNMAPPED-RHEL10-6.2: ")
}

# an absent systemd unit list is evidence missing, not a pass
test_cis_rhel10_missing_unit_list_is_reported if {
	r := data.cis_rhel10.main.compliance_report with input as json.remove(fixture_compliant, ["/ansible_facts/systemd_services"])
	r.compliant == false
	some v in r.violations
	startswith(v, "8.1.1: ")
}

# user_directive sent as the string "false" does not satisfy 8.1.1
test_cis_rhel10_user_directive_text_fails if {
	r := data.cis_rhel10.main.compliance_report with input as json.patch(fixture_compliant, [{"op": "replace", "path": "/ansible_facts/systemd_services/0/user_directive", "value": "false"}])
	r.compliant == false
	some v in r.violations
	startswith(v, "8.1.1: ")
}

# an absent interface list is evidence missing for 3.1.1, not proof that IPv6 is off
test_cis_rhel10_missing_interface_list_is_reported if {
	r := data.cis_rhel10.main.compliance_report with input as json.remove(fixture_compliant, ["/ansible_facts/ansible_interfaces"])
	r.compliant == false
	some v in r.violations
	startswith(v, "3.1.1: ")
}
