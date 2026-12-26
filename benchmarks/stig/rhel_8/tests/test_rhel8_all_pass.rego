# All-pass fixture for the RHEL 8 STIG (stig.rhel_8.main and the key stig_rhel8.main): one fact set on which
# every implemented rule is Not_a_Finding or Not_Applicable. Hand-written module, hand-written fixture: the
# rules read the facts below (see each module under benchmarks/stig/rhel_8), at the limits the rules state
# (password length 15, lockout 3, inactive 35 days, fail_interval 900, ClientAliveInterval 600).
package stig.rhel_8.all_pass_test

import data.stig.rhel_8.configuration_management as cm
import data.stig.rhel_8.main
import data.stig_rhel8.main as key_main
import rego.v1

# Where a rule accepts either of two facts (firewall.active or services.firewalld, pam_config.mfa_enabled or
# sssd_mfa, password_policy.sha512 or pam_config.password_hash, auditd_config.space_left_action or the attestation,
# kernel_modules bluetooth; services.bluetooth no longer counts since 2026-12-25), the fixture holds one, so each fact it holds is one the verdict
# depends on. system_info only labels the assessed host and is left out.
# RHEL 8.10: RHEL-08-020012 and -020014 (RHEL 8.0 and 8.1 only) are Not_Applicable; -020013 and -020015 apply.
all_pass_rhel8 := {
	"os_release": {"version_id": "8.10"},
	"pam_config": {
		"mfa_enabled": true,
		"lockout_attempts": 3,
		"fail_interval": 900,
	},
	"faillock_conf": {"unlock_time": 0},
	"password_policy": {"sha512": true, "minlen": 15, "maxdays": 60, "inactive_days": 35},
	"local_accounts_with_empty_passwords": [],
	"duplicate_uids": [],
	"services": {
		"auditd": "active",
		"firewalld": "active",
		"autofs": "inactive",
		"ctrl-alt-del.target": "masked",
	},
	"packages": {"aide": true, "telnet-server": false, "tftp-server": false},
	"aide_config": {"cron_job": true},
	"auditd_config": {"space_left_action": "email"},
	"audit_rules": [
		"-a always,exit -F arch=b32 -S execve -C uid!=euid -F euid=0 -k execpriv", "-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k execpriv", "-a always,exit -F arch=b32 -S execve -C gid!=egid -F egid=0 -k execpriv", "-a always,exit -F arch=b64 -S execve -C gid!=egid -F egid=0 -k execpriv",
		"-a always,exit -F arch=b32 -S chown,fchown,fchownat,lchown -F auid>=1000 -F auid!=unset -k perm_mod", "-a always,exit -F arch=b64 -S chown,fchown,fchownat,lchown -F auid>=1000 -F auid!=unset -k perm_mod",
		"-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod", "-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod",
		"-w /etc/sudoers -p wa -k identity",
		"-w /etc/passwd -p wa -k identity",
		"-a always,exit -F path=/usr/bin/sudo -F perm=x -F auid>=1000 -F auid!=-1 -k priv_cmd",
		"-a always,exit -F arch=b64 -S all -F path=/usr/sbin/useradd -F perm=x -k useradd",
		"-e 2",
	],
	"crypto_policy": "FIPS",
	"crypto_policy_state": {
		"hash": ["SHA2-256", "SHA2-384", "SHA2-512", "SHA2-224", "SHA3-256", "SHA3-384", "SHA3-512"],
		"min_rsa_size": 2048,
	},
	"openssl_cnf": {"lines": [".include /etc/crypto-policies/back-ends/opensslcnf.config"]},
	"sshd_sysconfig": {"lines": ["# CRYPTO_POLICY= is left unset so sshd uses the system crypto policy"]},
	"grub_config": {"password_set": true},
	"selinux": {"status": "enforcing", "policy": "targeted"},
	"certificates": {"dod_root_ca_installed": true},
	"login_banner": {"issue": cm.dod_banner},
	"kernel_params": {
		"kernel.randomize_va_space": "2",
		"kernel.dmesg_restrict": "1",
		"net.ipv4.conf.all.forwarding": "0",
		"net.ipv4.conf.all.accept_redirects": "0",
		"net.ipv4.conf.default.accept_redirects": "0",
		"net.ipv4.conf.all.send_redirects": "0",
		"net.ipv4.conf.all.accept_source_route": "0",
		"net.ipv4.conf.all.rp_filter": "1",
	},
	"kernel_modules": {"usb-storage": {"blacklisted": true}, "bluetooth": {"blacklisted": true}},
	"wireless_interfaces": [],
	"filesystem_mounts": [{"mount": "/tmp"}, {"mount": "/var/log"}, {"mount": "/var/log/audit"}],
	"file_permissions": {"unowned_files": [], "library_files_ok": true, "insecure_home_dirs": []},
	"ssh_config": {
		"PermitEmptyPasswords": "no",
		"PermitRootLogin": "no",
		"ClientAliveInterval": 600,
		"Banner": "/etc/issue",
		"banner_text": cm.dod_banner,
	},
	# /etc/crypto-policies/back-ends/opensshserver.config (RHEL-08-010290 / -010291 read the back-end, not sshd_config)
	"opensshserver_config": {
		"Ciphers": "aes256-gcm@openssh.com,aes256-ctr,aes128-gcm@openssh.com,aes128-ctr",
		"MACs": "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256",
	},
}

# every implemented rule passes, yet the report is not compliant: 59 of the 371 V2R9 rules are assessed
# (2026-12-25 decision 1: compliant only when the whole standard is assessed)
test_all_pass_rhel8_is_compliant if {
	r := main.compliance_report with input as all_pass_rhel8
	r.open_findings == []
	r.failed_controls == 0
	r.assessed_controls < r.standard_total
	r.standard_total == 371
	r.compliant == false
	r.violation_count == 0
	r.total_controls > 0
}

test_all_pass_rhel8_key_entrypoint_is_compliant if {
	r := key_main.compliance_report with input as all_pass_rhel8
	r.open_findings == []
	r.compliant == false
	r.total_controls > 0
}

_open(doc) := {f.stig_id | some f in data.stig.rhel_8.main.compliance_report.open_findings with input as doc}

_patched(path, value) := json.patch(all_pass_rhel8, [{"op": "replace", "path": path, "value": value}])

test_all_pass_rhel8_root_login_names_the_rule if {
	_open(_patched("/ssh_config/PermitRootLogin", "yes")) == {"RHEL-08-010550"}
}

test_all_pass_rhel8_short_password_names_the_rule if {
	_open(_patched("/password_policy/minlen", 14)) == {"RHEL-08-020230"}
}

test_all_pass_rhel8_aslr_as_number_names_the_rule if {
	_open(_patched("/kernel_params/kernel.randomize_va_space", 2)) == {"RHEL-08-010430"}
}

test_all_pass_rhel8_missing_audit_rules_names_the_rules if {
	doc := json.patch(all_pass_rhel8, [{"op": "remove", "path": "/audit_rules"}])
	"RHEL-08-030565" in _open(doc)
	not data.stig.rhel_8.main.compliance_report.compliant with input as doc
}

# 2026-12-25 validation, both ways for each changed rule
test_val_ip_forward_reads_all_forwarding if {
	_open(_patched("/kernel_params/net.ipv4.conf.all.forwarding", "1")) == {"RHEL-08-040259"}
}

test_val_rp_filter_loose_mode_is_open if {
	_open(_patched("/kernel_params/net.ipv4.conf.all.rp_filter", "2")) == {"RHEL-08-040285"}
}

test_val_bluetooth_service_inactive_is_not_the_blacklist if {
	doc := json.patch(all_pass_rhel8, [
		{"op": "remove", "path": "/kernel_modules/bluetooth"},
		{"op": "add", "path": "/services/bluetooth", "value": "inactive"},
	])
	_open(doc) == {"RHEL-08-040111"}
}

test_val_ciphers_aes192_names_the_rule if {
	_open(_patched("/opensshserver_config/Ciphers", "aes256-ctr,aes192-ctr")) == {"RHEL-08-010291"}
}

test_val_macs_umac_names_the_rule if {
	_open(_patched("/opensshserver_config/MACs", "umac-64@openssh.com")) == {"RHEL-08-010290"}
}
