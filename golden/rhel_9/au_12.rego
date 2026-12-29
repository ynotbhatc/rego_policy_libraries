# METADATA
# title: "AAC Golden Benchmark, RHEL 9 - AU-12: audit record generation"
# custom:
#   class: security
#   framework: golden_rhel_9
#   source: aac
#   domains: [linux, rhel]
#   coverage:
#     checks: 73
#     cited: 73
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package golden.rhel_9.au_12

# auditd runs from boot and records the events the two benchmarks name: changes of permissions, accounts, time, kernel
# modules and security files, refused access, and use of privileged programs.
# This is the library's own benchmark: a pass here is not a STIG or a CIS result (docs/GOLDEN_BENCHMARK.md).
# Compared: DISA STIG for RHEL 9 V2R10 and CIS RHEL 9 Benchmark v3.0.0; golden defaults in golden/parameters/rhel_9/data.json.
#
# Input (the facts the STIG and CIS RHEL 9 modules read; either shape is enough, and both must agree when both are sent):
#   packages.audit, services.auditd, services["auditd.service"]
#   audit_rules, auditd.active_rules                       the loaded rules, one string per line of `auditctl -l`
#   auditd.rules, audit_rules_d                            the rules on disk (/etc/audit/rules.d/*.rules), one per line
#   audit_rules_file                                       the active lines of /etc/audit/audit.rules
#   auditd.privileged_commands                             list of paths of set-user-ID and set-group-ID programs
#   auditd.augenrules_check                                output of `augenrules --check`
#   sudo.sudoers_content                                   text of the sudoers files
#   grub.kernel_args, grub.default_cmdline_linux / bootloader.grub_config
#   auditd_config.local_events / auditd.config             auditd.conf, as fields or as text
#   file_permissions.audit_config_files                    list of {mode}
#   auditd.config_permissions                              list of {stat: {mode}}
#   usbguard_daemon_conf.AuditBackend, virtual_machine, usb_peripherals
#
# Both the loaded rules and the rules on disk are needed, and every list supplied must hold the rule: the loaded rules show
# what is audited now, the rules on disk what is audited after a restart. A rule counts when nothing narrows it: one with exe=, uid= or a similar field does not
# audit everybody.
#
# Rules for the use of sudo by another user (execve with uid!=euid) are on AC-6 on the spine, the failure mode of the
# audit system on AU-5 and the immutable flag on AU-9; those modules own them.

import rego.v1

CONTROL := "AU-12"

CHECKS := {
	"AU-12.01": {
		"title": "the audit packages are installed",
		"requirement": "the audit and audit-libs packages are installed",
		"stig": ["RHEL-09-653010"],
		"cis": ["6.2.1.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["packages.audit with packages.audit-libs"],
	},
	"AU-12.02": {
		"title": "auditd is running",
		"requirement": "auditd.service is enabled and running",
		"stig": ["RHEL-09-653015"],
		"cis": ["6.2.1.4"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["services.auditd", "services[auditd.service]"],
	},
	"AU-12.03": {
		"title": "processes that start before auditd are audited",
		"requirement": "audit=1 on every boot entry and in GRUB_CMDLINE_LINUX",
		"stig": ["RHEL-09-212055"],
		"cis": ["6.2.1.2"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["grub.kernel_args with grub.default_cmdline_linux", "bootloader.grub_config"],
	},
	"AU-12.04": {
		"title": "auditd records this host's own events",
		"requirement": "local_events is yes",
		"stig": ["RHEL-09-653075"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["auditd_config.local_events", "auditd.config"],
	},
	"AU-12.05": {
		"title": "only root can change the audit configuration",
		"requirement": "every audit rule and configuration file has mode {audit_config_mode} or less",
		"stig": ["RHEL-09-653110"],
		"cis": ["6.2.4.5"],
		"origin": "benchmark",
		"parameters": ["audit_config_mode"],
		"facts": ["file_permissions.audit_config_files", "auditd.config_permissions"],
	},
	"AU-12.06": {
		"title": "a logon id cannot be changed after logon",
		"requirement": "--loginuid-immutable is in audit.rules",
		"stig": ["RHEL-09-654270"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["audit_rules_file"],
	},
	"AU-12.07": {
		"title": "USBGuard events reach the audit log",
		"requirement": "AuditBackend is LinuxAudit",
		"stig": ["RHEL-09-291025"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["usbguard_daemon_conf.AuditBackend"],
	},
	"AU-12.08": {
		"title": "permission changes are audited",
		"requirement": "each of {audit_mode_syscalls} is audited for b32 and b64",
		"stig": ["RHEL-09-654015"],
		"cis": ["6.2.3.18"],
		"origin": "benchmark",
		"parameters": ["audit_mode_syscalls"],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "auid",
	},
	"AU-12.09": {
		"title": "ownership changes are audited",
		"requirement": "each of {audit_owner_syscalls} is audited for b32 and b64",
		"stig": ["RHEL-09-654020"],
		"cis": ["6.2.3.19"],
		"origin": "benchmark",
		"parameters": ["audit_owner_syscalls"],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "auid",
	},
	"AU-12.10": {
		"title": "changes of extended attributes are audited",
		"requirement": "each of {audit_attribute_syscalls} is audited for b32 and b64",
		"stig": ["RHEL-09-654025"],
		"cis": ["6.2.3.20"],
		"origin": "benchmark",
		"parameters": ["audit_attribute_syscalls"],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "auid",
	},
	"AU-12.11": {
		"title": "deletions and renames are audited",
		"requirement": "each of {audit_delete_syscalls} is audited for b32 and b64",
		"stig": ["RHEL-09-654065"],
		"cis": ["6.2.3.24", "6.2.3.25"],
		"origin": "benchmark",
		"parameters": ["audit_delete_syscalls"],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "auid",
	},
	"AU-12.12": {
		"title": "refused file access is audited",
		"requirement": "each of {audit_access_syscalls} is audited for b32 and b64",
		"stig": ["RHEL-09-654070"],
		"cis": ["6.2.3.11"],
		"origin": "benchmark",
		"parameters": ["audit_access_syscalls"],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "refused",
	},
	"AU-12.13": {
		"title": "removal of a kernel module is audited",
		"requirement": "each of {audit_module_unload_syscalls} is audited for b32 and b64",
		"stig": ["RHEL-09-654075"],
		"cis": ["6.2.3.33"],
		"origin": "benchmark",
		"parameters": ["audit_module_unload_syscalls"],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "auid",
	},
	"AU-12.14": {
		"title": "loading of a kernel module is audited",
		"requirement": "each of {audit_module_load_syscalls} is audited for b32 and b64",
		"stig": ["RHEL-09-654080"],
		"cis": ["6.2.3.32"],
		"origin": "benchmark",
		"parameters": ["audit_module_load_syscalls"],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "auid",
	},
	"AU-12.15": {
		"title": "changes of the system time are audited",
		"requirement": "each of {audit_time_syscalls} is audited for b32 and b64",
		"stig": [],
		"cis": ["6.2.3.4"],
		"origin": "benchmark",
		"parameters": ["audit_time_syscalls"],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "any",
	},
	"AU-12.16": {
		"title": "changes of the host name are audited",
		"requirement": "each of {audit_hostname_syscalls} is audited for b32 and b64",
		"stig": [],
		"cis": ["6.2.3.5"],
		"origin": "benchmark",
		"parameters": ["audit_hostname_syscalls"],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "any",
	},
	"AU-12.17": {
		"title": "mounts are audited",
		"requirement": "each of {audit_mount_syscalls} is audited for b32 and b64",
		"stig": [],
		"cis": ["6.2.3.21"],
		"origin": "benchmark",
		"parameters": ["audit_mount_syscalls"],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "auid",
	},
	"AU-12.18": {
		"title": "the umount system call is audited",
		"requirement": "umount is audited for b32",
		"stig": ["RHEL-09-654205"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "umount",
	},
	"AU-12.19": {
		"title": "the umount2 system call is audited",
		"requirement": "umount2 is audited for b32 and b64",
		"stig": ["RHEL-09-654210"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "umount2",
	},
	"AU-12.20": {
		"title": "programs that cron starts are audited",
		"requirement": "execve by crond_t is audited for b32 and b64, as root and as a user",
		"stig": ["RHEL-09-654097"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "cron",
	},
	"AU-12.21": {
		"title": "use of umount is audited",
		"requirement": "a rule audits execution of /usr/bin/umount",
		"stig": ["RHEL-09-654030"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/bin/umount"],
	},
	"AU-12.22": {
		"title": "use of chacl is audited",
		"requirement": "a rule audits execution of /usr/bin/chacl",
		"stig": ["RHEL-09-654035"],
		"cis": ["6.2.3.29"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/bin/chacl"],
	},
	"AU-12.23": {
		"title": "use of setfacl is audited",
		"requirement": "a rule audits execution of /usr/bin/setfacl",
		"stig": ["RHEL-09-654040"],
		"cis": ["6.2.3.28"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/bin/setfacl"],
	},
	"AU-12.24": {
		"title": "use of chcon is audited",
		"requirement": "a rule audits execution of /usr/bin/chcon",
		"stig": ["RHEL-09-654045"],
		"cis": ["6.2.3.27"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/bin/chcon"],
	},
	"AU-12.25": {
		"title": "use of semanage is audited",
		"requirement": "a rule audits execution of /usr/sbin/semanage",
		"stig": ["RHEL-09-654050"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/sbin/semanage"],
	},
	"AU-12.26": {
		"title": "use of setfiles is audited",
		"requirement": "a rule audits execution of /usr/sbin/setfiles",
		"stig": ["RHEL-09-654055"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/sbin/setfiles"],
	},
	"AU-12.27": {
		"title": "use of setsebool is audited",
		"requirement": "a rule audits execution of /usr/sbin/setsebool",
		"stig": ["RHEL-09-654060"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/sbin/setsebool"],
	},
	"AU-12.28": {
		"title": "use of chage is audited",
		"requirement": "a rule audits execution of /usr/bin/chage",
		"stig": ["RHEL-09-654085"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/bin/chage"],
	},
	"AU-12.29": {
		"title": "use of chsh is audited",
		"requirement": "a rule audits execution of /usr/bin/chsh",
		"stig": ["RHEL-09-654090"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/bin/chsh"],
	},
	"AU-12.30": {
		"title": "use of crontab is audited",
		"requirement": "a rule audits execution of /usr/bin/crontab",
		"stig": ["RHEL-09-654095"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/bin/crontab"],
	},
	"AU-12.31": {
		"title": "use of gpasswd is audited",
		"requirement": "a rule audits execution of /usr/bin/gpasswd",
		"stig": ["RHEL-09-654100"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/bin/gpasswd"],
	},
	"AU-12.32": {
		"title": "use of kmod is audited",
		"requirement": "a rule audits execution of /usr/bin/kmod",
		"stig": ["RHEL-09-654105"],
		"cis": ["6.2.3.31"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/bin/kmod"],
	},
	"AU-12.33": {
		"title": "use of newgrp is audited",
		"requirement": "a rule audits execution of /usr/bin/newgrp",
		"stig": ["RHEL-09-654110"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/bin/newgrp"],
	},
	"AU-12.34": {
		"title": "use of pam_timestamp_check is audited",
		"requirement": "a rule audits execution of /usr/sbin/pam_timestamp_check",
		"stig": ["RHEL-09-654115"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/sbin/pam_timestamp_check"],
	},
	"AU-12.35": {
		"title": "use of passwd is audited",
		"requirement": "a rule audits execution of /usr/bin/passwd",
		"stig": ["RHEL-09-654120"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/bin/passwd"],
	},
	"AU-12.36": {
		"title": "use of postdrop is audited",
		"requirement": "a rule audits execution of /usr/sbin/postdrop",
		"stig": ["RHEL-09-654125"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/sbin/postdrop"],
	},
	"AU-12.37": {
		"title": "use of postqueue is audited",
		"requirement": "a rule audits execution of /usr/sbin/postqueue",
		"stig": ["RHEL-09-654130"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/sbin/postqueue"],
	},
	"AU-12.38": {
		"title": "use of ssh-agent is audited",
		"requirement": "a rule audits execution of /usr/bin/ssh-agent",
		"stig": ["RHEL-09-654135"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/bin/ssh-agent"],
	},
	"AU-12.39": {
		"title": "use of ssh-keysign is audited",
		"requirement": "a rule audits execution of /usr/libexec/openssh/ssh-keysign",
		"stig": ["RHEL-09-654140"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/libexec/openssh/ssh-keysign"],
	},
	"AU-12.40": {
		"title": "use of su is audited",
		"requirement": "a rule audits execution of /usr/bin/su",
		"stig": ["RHEL-09-654145"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/bin/su"],
	},
	"AU-12.41": {
		"title": "use of sudo is audited",
		"requirement": "a rule audits execution of /usr/bin/sudo",
		"stig": ["RHEL-09-654150"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/bin/sudo"],
	},
	"AU-12.42": {
		"title": "use of sudoedit is audited",
		"requirement": "a rule audits execution of /usr/bin/sudoedit",
		"stig": ["RHEL-09-654155"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/bin/sudoedit"],
	},
	"AU-12.43": {
		"title": "use of unix_chkpwd is audited",
		"requirement": "a rule audits execution of /usr/sbin/unix_chkpwd",
		"stig": ["RHEL-09-654160"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/sbin/unix_chkpwd"],
	},
	"AU-12.44": {
		"title": "use of unix_update is audited",
		"requirement": "a rule audits execution of /usr/sbin/unix_update",
		"stig": ["RHEL-09-654165"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/sbin/unix_update"],
	},
	"AU-12.45": {
		"title": "use of userhelper is audited",
		"requirement": "a rule audits execution of /usr/sbin/userhelper",
		"stig": ["RHEL-09-654170"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/sbin/userhelper"],
	},
	"AU-12.46": {
		"title": "use of usermod is audited",
		"requirement": "a rule audits execution of /usr/sbin/usermod",
		"stig": ["RHEL-09-654175"],
		"cis": ["6.2.3.30"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/sbin/usermod"],
	},
	"AU-12.47": {
		"title": "use of mount is audited",
		"requirement": "a rule audits execution of /usr/bin/mount",
		"stig": ["RHEL-09-654180"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/bin/mount"],
	},
	"AU-12.48": {
		"title": "use of init is audited",
		"requirement": "a rule audits execution of /usr/sbin/init",
		"stig": ["RHEL-09-654185"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/sbin/init"],
	},
	"AU-12.49": {
		"title": "use of poweroff is audited",
		"requirement": "a rule audits execution of /usr/sbin/poweroff",
		"stig": ["RHEL-09-654190"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/sbin/poweroff"],
	},
	"AU-12.50": {
		"title": "use of reboot is audited",
		"requirement": "a rule audits execution of /usr/sbin/reboot",
		"stig": ["RHEL-09-654195"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/sbin/reboot"],
	},
	"AU-12.51": {
		"title": "use of shutdown is audited",
		"requirement": "a rule audits execution of /usr/sbin/shutdown",
		"stig": ["RHEL-09-654200"],
		"cis": [],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "x",
		"paths": ["/usr/sbin/shutdown"],
	},
	"AU-12.52": {
		"title": "use of every privileged command is audited",
		"requirement": "a rule audits execution of every set-user-ID and set-group-ID program of the host",
		"stig": [],
		"cis": ["6.2.3.10"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["auditd.privileged_commands with the audit rules"],
		"rule": "privileged",
	},
	"AU-12.53": {
		"title": "changes of the sudoers file are audited",
		"requirement": "a rule watches /etc/sudoers for writes and attribute changes",
		"stig": ["RHEL-09-654215"],
		"cis": ["6.2.3.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "wa",
		"paths": ["/etc/sudoers"],
	},
	"AU-12.54": {
		"title": "changes of the sudoers drop-in directory are audited",
		"requirement": "a rule watches /etc/sudoers.d for writes and attribute changes",
		"stig": ["RHEL-09-654220"],
		"cis": ["6.2.3.1"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "wa",
		"paths": ["/etc/sudoers.d"],
	},
	"AU-12.55": {
		"title": "changes of the group file are audited",
		"requirement": "a rule watches /etc/group for writes and attribute changes",
		"stig": ["RHEL-09-654225"],
		"cis": ["6.2.3.12"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "wa",
		"paths": ["/etc/group"],
	},
	"AU-12.56": {
		"title": "changes of the group password file are audited",
		"requirement": "a rule watches /etc/gshadow for writes and attribute changes",
		"stig": ["RHEL-09-654230"],
		"cis": ["6.2.3.14"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "wa",
		"paths": ["/etc/gshadow"],
	},
	"AU-12.57": {
		"title": "changes of the password history file are audited",
		"requirement": "a rule watches /etc/security/opasswd for writes and attribute changes",
		"stig": ["RHEL-09-654235"],
		"cis": ["6.2.3.15"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "wa",
		"paths": ["/etc/security/opasswd"],
	},
	"AU-12.58": {
		"title": "changes of the account file are audited",
		"requirement": "a rule watches /etc/passwd for writes and attribute changes",
		"stig": ["RHEL-09-654240"],
		"cis": ["6.2.3.13"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "wa",
		"paths": ["/etc/passwd"],
	},
	"AU-12.59": {
		"title": "changes of the password file are audited",
		"requirement": "a rule watches /etc/shadow for writes and attribute changes",
		"stig": ["RHEL-09-654245"],
		"cis": ["6.2.3.14"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "wa",
		"paths": ["/etc/shadow"],
	},
	"AU-12.60": {
		"title": "changes of the lockout records are audited",
		"requirement": "a rule watches /var/log/faillock and /var/run/faillock for writes and attribute changes",
		"stig": ["RHEL-09-654250"],
		"cis": ["6.2.3.23"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "wa",
		"paths": ["/var/log/faillock", "/var/run/faillock"],
	},
	"AU-12.61": {
		"title": "changes of the last-logon record are audited",
		"requirement": "a rule watches /var/log/lastlog for writes and attribute changes",
		"stig": ["RHEL-09-654255"],
		"cis": ["6.2.3.23"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "wa",
		"paths": ["/var/log/lastlog"],
	},
	"AU-12.62": {
		"title": "changes of the time zone are audited",
		"requirement": "a rule watches /etc/localtime for writes and attribute changes",
		"stig": [],
		"cis": ["6.2.3.4"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "wa",
		"paths": ["/etc/localtime"],
	},
	"AU-12.63": {
		"title": "changes of the logon notices are audited",
		"requirement": "a rule watches /etc/issue and /etc/issue.net for writes and attribute changes",
		"stig": [],
		"cis": ["6.2.3.6"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "wa",
		"paths": ["/etc/issue", "/etc/issue.net"],
	},
	"AU-12.64": {
		"title": "changes of the host name files are audited",
		"requirement": "a rule watches /etc/hosts and /etc/hostname for writes and attribute changes",
		"stig": [],
		"cis": ["6.2.3.7"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "wa",
		"paths": ["/etc/hosts", "/etc/hostname"],
	},
	"AU-12.65": {
		"title": "changes of the network configuration are audited",
		"requirement": "a rule watches /etc/sysconfig/network and /etc/NetworkManager/system-connections for writes and attribute changes",
		"stig": [],
		"cis": ["6.2.3.8"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "wa",
		"paths": ["/etc/sysconfig/network", "/etc/NetworkManager/system-connections"],
	},
	"AU-12.66": {
		"title": "changes of the NetworkManager directory are audited",
		"requirement": "a rule watches /etc/NetworkManager for writes and attribute changes",
		"stig": [],
		"cis": ["6.2.3.9"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "wa",
		"paths": ["/etc/NetworkManager"],
	},
	"AU-12.67": {
		"title": "changes of the name service switch are audited",
		"requirement": "a rule watches /etc/nsswitch.conf for writes and attribute changes",
		"stig": [],
		"cis": ["6.2.3.16"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "wa",
		"paths": ["/etc/nsswitch.conf"],
	},
	"AU-12.68": {
		"title": "changes of the PAM configuration are audited",
		"requirement": "a rule watches /etc/pam.conf and /etc/pam.d for writes and attribute changes",
		"stig": [],
		"cis": ["6.2.3.17"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "wa",
		"paths": ["/etc/pam.conf", "/etc/pam.d"],
	},
	"AU-12.69": {
		"title": "changes of the session records are audited",
		"requirement": "a rule watches /var/run/utmp and /var/log/wtmp and /var/log/btmp for writes and attribute changes",
		"stig": [],
		"cis": ["6.2.3.22"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "wa",
		"paths": ["/var/run/utmp", "/var/log/wtmp", "/var/log/btmp"],
	},
	"AU-12.70": {
		"title": "changes of the SELinux policy and configuration are audited",
		"requirement": "a rule watches /etc/selinux and /usr/share/selinux and /var/lib/selinux for writes and attribute changes",
		"stig": [],
		"cis": ["6.2.3.26"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["the loaded rules (audit_rules, auditd.active_rules)", "the rules on disk (audit_rules_d, auditd.rules)"],
		"rule": "path",
		"perm": "wa",
		"paths": ["/etc/selinux", "/usr/share/selinux", "/var/lib/selinux"],
	},
	"AU-12.71": {
		"title": "changes of the sudo log are audited",
		"requirement": "sudo writes a log file, and a rule watches it for writes and attribute changes",
		"stig": [],
		"cis": ["6.2.3.3"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["sudo.sudoers_content with the audit rules"],
		"rule": "sudo_log",
	},
	"AU-12.72": {
		"title": "one bad audit rule does not stop the others from loading",
		"requirement": "-c is in the rules on disk",
		"stig": [],
		"cis": ["6.2.3.34"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["auditd.rules", "audit_rules_d"],
	},
	"AU-12.73": {
		"title": "the rules in force are the rules on disk",
		"requirement": "augenrules --check reports no change",
		"stig": [],
		"cis": ["6.2.3.36"],
		"origin": "benchmark",
		"parameters": [],
		"facts": ["auditd.augenrules_check"],
	},
}

# STIG rules the spine puts on this control that no check covers, each with its reason
NOT_COVERED := {}

# a virtual machine with no USB device attached has nothing for USBGuard to report
not_applicable := {"AU-12.07"} if {
	input.virtual_machine == true
	input.usb_peripherals == []
}

else := set()

# ---- AU-12.01 to .07

readings contains r if some r in _package_readings("AU-12.01", "audit", true)

# the library package is asked for too, so the first package alone does not answer the check
readings contains _reading("AU-12.01", "packages.audit-libs", _libs_state(v), v) if {
	object.get(input, ["packages", "audit"], null) != null
	v := object.get(input, ["packages", "audit-libs"], null)
}

_libs_state(v) := "invalid" if v == null

_libs_state(v) := _bool_state(v, true) if v != null

readings contains r if some r in _unit_enabled_readings("AU-12.02", "auditd")

readings contains _reading("AU-12.03", "grub", _boot_state, {"kernel_args": _boot_args, "default_cmdline_linux": _boot_default}) if {
	some v in [_boot_args, _boot_default]
	v != null
}

_boot_args := object.get(input, ["grub", "kernel_args"], null)

_boot_default := object.get(input, ["grub", "default_cmdline_linux"], null)

_boot_state := "invalid" if {
	not _boot_readable
} else := "met" if {
	_has_audit_1(_boot_default)
	every a in _boot_args { _has_audit_1(a) }
} else := "unmet"

_boot_readable if {
	is_string(_boot_default)
	is_array(_boot_args)
	count(_boot_args) > 0
	every a in _boot_args { is_string(a) }
}

_has_audit_1(s) if "audit=1" in regex.split(`[\s"]+`, s)

readings contains _reading("AU-12.03", "bootloader.grub_config", _grub_text_state(v), "GRUB_CMDLINE_LINUX") if {
	v := object.get(input, ["bootloader", "grub_config"], null)
	v != null
}

_grub_text_state(v) := "invalid" if {
	not _usable_text(v)
} else := "met" if {
	some l in _lines(v)
	startswith(l, "GRUB_CMDLINE_LINUX=")
	_has_audit_1(trim_prefix(l, "GRUB_CMDLINE_LINUX="))
} else := "unmet"

readings contains _reading("AU-12.04", "auditd_config.local_events", _is_text(v, "yes"), v) if {
	v := object.get(input, ["auditd_config", "local_events"], null)
	v != null
}

_is_text(v, _) := "invalid" if not is_string(v)

_is_text(v, want) := _state(lower(trim_space(v)) == want) if is_string(v)

readings contains _reading("AU-12.04", "auditd.config: local_events", _conf_is(v, "local_events", "yes"), "local_events") if {
	v := object.get(input, ["auditd", "config"], null)
	v != null
}

_conf_is(text, key, want) := "invalid" if {
	not _usable_text(text)
} else := _state(lower(_conf_last(text, key)) == want) if {
	_conf_last(text, key)
} else := "unset"

readings contains _reading("AU-12.05", "file_permissions.audit_config_files", _modes_state(modes), v) if {
	v := object.get(input, ["file_permissions", "audit_config_files"], null)
	v != null
	is_string(_p("audit_config_mode"))
	modes := [object.get(f, "mode", null) | some f in v]
}

readings contains _reading("AU-12.05", "auditd.config_permissions", _modes_state(modes), v) if {
	v := object.get(input, ["auditd", "config_permissions"], null)
	v != null
	is_string(_p("audit_config_mode"))
	modes := [object.get(f, ["stat", "mode"], null) | some f in v]
}

_modes_state(modes) := "invalid" if {
	count(modes) == 0
} else := "invalid" if {
	some m in modes
	not _octal(m)
} else := _state(count([m | some m in modes; not _mode_within(m, _p("audit_config_mode"))]) == 0)

# a file mode is read from a string of octal digits only: the JSON number 420 and the text "644" are the same file
_octal(s) := n if {
	is_string(s)
	regex.match(`^[0-7]{1,4}$`, trim_space(s))
	p := concat("", [substring("0000", 0, 4 - count(trim_space(s))), trim_space(s)])
	d := [to_number(substring(p, i, 1)) | some i in numbers.range(0, 3)]
	n := ((d[0] * 512) + (d[1] * 64)) + ((d[2] * 8) + d[3])
}

_mode_within(m, limit) if bits.and(_octal(m), bits.and(bits.negate(_octal(limit)), 4095)) == 0

readings contains _reading("AU-12.06", "audit_rules_file", _rule_list_state(v, _has_line(v, "--loginuid-immutable")), "active lines of audit.rules") if {
	v := object.get(input, ["audit_rules_file"], null)
	v != null
}

readings contains _reading("AU-12.07", "usbguard_daemon_conf.AuditBackend", _backend_state(v), v) if {
	v := object.get(input, ["usbguard_daemon_conf", "AuditBackend"], null)
	v != null
}

_backend_state(v) := "invalid" if not is_string(v)

_backend_state(v) := _state(trim_space(v) == "LinuxAudit") if is_string(v)

# ---- the audit rules: every list supplied is one source

_rule_lists[source] := v if {
	some source, path in {
		"audit_rules": ["audit_rules"],
		"audit_rules_d": ["audit_rules_d"],
		"auditd.active_rules": ["auditd", "active_rules"],
		"auditd.rules": ["auditd", "rules"],
	}
	v := object.get(input, path, null)
	v != null
}

_loaded := {"audit_rules", "auditd.active_rules"}

_on_disk := {"audit_rules_d", "auditd.rules"}

# the rules in force and the rules on disk are two facts: with one of them alone a rule check has no answer
readings contains _reading(id, concat(" or ", sort(side)), "invalid", "not collected") if {
	some id, c in CHECKS
	c.rule
	count(_rule_lists) > 0
	some side in [_loaded, _on_disk]
	count(side & object.keys(_rule_lists)) == 0
}

_readable_list(v) if {
	is_array(v)
	count(v) > 0
	every l in v { is_string(l) }
}

_rule_list_state(v, _) := "invalid" if not _readable_list(v)

_rule_list_state(v, ok) := _state(ok) if _readable_list(v)

_has_line(v, want) := count([l | some l in v; is_string(l); trim_space(l) == want]) > 0

# each rule once, as its tokens; the fields are the values after -F and -C
_rules[source] contains {"tokens": toks, "fields": {f | some i, t in toks; t in {"-F", "-C"}; f := toks[i + 1]}} if {
	some source, v in _rule_lists
	_readable_list(v)
	some l in v
	not startswith(trim_space(l), "#")
	toks := regex.split(`\s+`, trim_space(l))
}

_audits(r) if {
	r.tokens[0] == "-a"
	r.tokens[1] in {"always,exit", "exit,always"}
}

_unset := {"auid!=-1", "auid!=4294967295", "auid!=unset"}

# what a system-call rule must carry: one field of every set, and no other field that narrows it
_field_sets := {
	"any": [[]],
	"auid": [[{"auid>=1000"}, _unset]],
	"refused": [
		[{"exit=-EPERM"}, {"auid>=1000"}, _unset],
		[{"exit=-EACCES"}, {"auid>=1000"}, _unset],
	],
	"cron": [
		[{"subj_type=crond_t"}, {"euid=0"}],
		[{"subj_type=crond_t"}, {"auid>=1000"}, _unset],
	],
}

_syscalls_of(r) := {s | some i, t in r.tokens; t == "-S"; some s in split(r.tokens[i + 1], ",")}

# [system call, architecture, name of the field sets, index of the set list] a list of rules audits, worked out once
_covered[source] contains [syscall, arch, fields, i] if {
	some source, rs in _rules
	some r in rs
	_audits(r)
	some arch in ["b32", "b64"]
	concat("=", ["arch", arch]) in r.fields
	some fields, alternatives in _field_sets
	some i, sets in alternatives
	_carries(r, sets)
	some syscall in _syscalls_of(r)
}

_carries(r, sets) if {
	every set in sets { count(set & r.fields) > 0 }
	allowed := {f | some set in sets; some f in set}
	every f in r.fields { _plain_field(f, allowed) }
}

_plain_field(f, _) if startswith(f, "arch=")

_plain_field(f, _) if startswith(f, "key=")

_plain_field(f, allowed) if f in allowed

# the system calls a list of rules does not audit in full, as "<call> <arch>"
_uncovered(source, calls, arches, fields) := {sprintf("%s %s", [s, a]) |
	some s in calls
	some a in arches
	some i, _ in _field_sets[fields]
	not [s, a, fields, i] in object.get(_covered, source, set())
}

_calls_state(source, _) := "invalid" if not _readable_list(_rule_lists[source])

_calls_state(source, missing) := _state(count(missing) == 0) if _readable_list(_rule_lists[source])

readings contains _reading(id, source, _calls_state(source, missing), {"not audited": missing}) if {
	some id, c in CHECKS
	c.rule in {"any", "auid", "refused"}
	some source, _ in _rule_lists
	missing := _uncovered(source, _p(c.parameters[0]), ["b32", "b64"], c.rule)
}

# [rule, system calls, architectures, fields]
_fixed_calls := {
	["umount", ["umount"], ["b32"], "auid"],
	["umount2", ["umount2"], ["b32", "b64"], "auid"],
	["cron", ["execve"], ["b32", "b64"], "cron"],
}

readings contains _reading(id, source, _calls_state(source, missing), {"not audited": missing}) if {
	some id, c in CHECKS
	some [rule, calls, arches, fields] in _fixed_calls
	c.rule == rule
	some source, _ in _rule_lists
	missing := _uncovered(source, calls, arches, fields)
}

# ---- files and programs: `-w <path> -p <perm>`, or an always,exit rule with path= or dir= and perm=

# [path, permission letter]
_watched[source] contains [trim_suffix(r.tokens[i + 1], "/"), letter] if {
	some source, rs in _rules
	some r in rs
	some i, t in r.tokens
	t == "-w"
	some letter in split(_watch_perm(r.tokens), "")
}

_watched[source] contains [trim_suffix(regex.replace(f, `^(path|dir)=`, ""), "/"), letter] if {
	some source, rs in _rules
	some r in rs
	_audits(r)
	some f in r.fields
	regex.match(`^(path|dir)=`, f)
	every g in r.fields { _path_field(g) }
	some q in r.fields
	startswith(q, "perm=")
	some letter in split(substring(q, 5, -1), "")
}

# no -p means every permission (auditctl(8))
_watch_perm(toks) := toks[i + 1] if {
	some i, t in toks
	t == "-p"
}

_watch_perm(toks) := "rwxa" if not "-p" in toks

_path_field(f) if regex.match(`^(path|dir|perm|arch|key)=`, f)

_path_field(f) if f in (_unset | {"auid>=1000"})

_unwatched(source, paths, perm) := {p | some p in paths; not _is_watched(source, p, perm)}

_is_watched(source, p, perm) if {
	every letter in split(perm, "") { [trim_suffix(p, "/"), letter] in object.get(_watched, source, set()) }
}

readings contains _reading(id, source, _calls_state(source, missing), {"not audited": missing}) if {
	some id, c in CHECKS
	c.rule == "path"
	some source, _ in _rule_lists
	missing := _unwatched(source, c.paths, c.perm)
}

# ---- lists that differ from host to host

_privileged := object.get(input, ["auditd", "privileged_commands"], null)

readings contains _reading("AU-12.52", source, _privileged_state(source, missing), {"not audited": missing}) if {
	_privileged != null
	some source, _ in _rule_lists
	missing := _missing_commands(source)
}

_missing_commands(source) := _unwatched(source, _privileged, "x") if _readable_list(_privileged)

_missing_commands(_) := set() if not _readable_list(_privileged)

_privileged_state(source, missing) := _calls_state(source, missing) if _readable_list(_privileged)

_privileged_state(_, _) := "invalid" if not _readable_list(_privileged)

_sudoers := object.get(input, ["sudo", "sudoers_content"], null)

_sudo_logs := {trim(m[1], "\"'") |
	some l in _lines(_sudoers)
	regex.match(`^Defaults\b`, l)
	some m in regex.find_all_string_submatch_n(`logfile\s*=\s*("[^"]+"|'[^']+'|[^,\s]+)`, l, -1)
}

readings contains _reading("AU-12.71", "sudo.sudoers_content", "invalid", type_name(_sudoers)) if {
	_sudoers != null
	not _usable_text(_sudoers)
}

readings contains _reading("AU-12.71", "sudo.sudoers_content", "unmet", "no logfile") if {
	_usable_text(_sudoers)
	count(_sudo_logs) == 0
}

readings contains _reading("AU-12.71", source, _calls_state(source, missing), {"not audited": missing}) if {
	_usable_text(_sudoers)
	count(_sudo_logs) > 0
	some source, _ in _rule_lists
	missing := _unwatched(source, _sudo_logs, "wa")
}

readings contains _reading("AU-12.72", source, _rule_list_state(v, _has_line(v, "-c")), "rules on disk") if {
	some source in _on_disk
	v := _rule_lists[source]
}

readings contains _reading("AU-12.73", "auditd.augenrules_check", _augen_state(v), v) if {
	v := object.get(input, ["auditd", "augenrules_check"], null)
	v != null
}

_augen_state(v) := "invalid" if not _usable_text(v)

_augen_state(v) := _state(regex.match(`(?i)^\s*(/usr)?/sbin/augenrules:\s*no change\s*$`, v)) if _usable_text(v)

# BEGIN golden block: core (stamped by scripts/gen_golden_index.py; edit golden/blocks/core.rego.tmpl)

# How a verdict is reached. The module above states CHECKS (what is checked) and `readings` (what the facts say).
# A reading is {check, source, state, observed}; `source` is the input path it came from, and `state` is
#   met      the fact was read and satisfies the check
#   unmet    the fact was read and does not
#   unset    the file was read and does not set the option
#   invalid  the fact was sent and cannot be read (wrong type, unreadable text, or unable to decide)
# When one setting is collected in two shapes, each gives a reading. Any unmet reading fails the check, then any
# invalid one leaves it without evidence, then one met reading passes it; unset counts when nothing else was read,
# because another source may see a drop-in file the first does not. No reading at all is evidence_missing.

CONTROL_STATUSES := ["pass", "fail", "evidence_missing", "not_attested", "not_applicable"]

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

# (the underscores keep the library's check counter from reading this object as a table of checks)
_reading(_id, _path, _verdict, _seen) := {"check": _id, "source": _path, "state": _verdict, "observed": _seen}

# the state of a yes/no comparison made on a readable fact
_state(true) := "met"

_state(false) := "unmet"

# a boolean fact that must hold the wanted value; anything that is not a boolean is not read
_bool_state(v, want) := _state(v == want) if is_boolean(v)

_bool_state(v, _) := "invalid" if not is_boolean(v)

# a field of a row, null when the row lacks it. `not is_string(row.x)` is undefined, not true, when x is missing, and a
# row would drop out of the check without a word: test a field through _get before negating a test on it.
_get(row, key) := object.get(row, key, null) if {
	is_object(row)
} else := null

_whole(v) if {
	is_number(v)
	v == floor(v)
}

# ---- parameters: data.golden.parameters.rhel_9 holds the golden defaults, input.parameters.<name> replaces one

default _specs := {}

_specs := data.golden.parameters.rhel_9

_parameter_names := {p | some _, c in CHECKS; some p in c.parameters}

# {kind, golden, given, value, relation}: `value` is what the checks use. An override that is not a usable value is
# not applied: the golden default stays in force and the override is reported.
parameters[name] := row if {
	some name in _parameter_names
	spec := _specs[name]
	given := object.get(input, ["parameters", name], null)
	relation := _relation(spec, given)
	row := {
		"kind": spec.kind,
		"floor": object.get(spec, "floor", null),
		"golden": spec.default,
		"given": given,
		"value": _effective(spec, given, relation),
		"relation": relation,
	}
}

_effective(spec, _, relation) := spec.default if relation in {"default", "invalid"}

_effective(_, given, relation) := given if not relation in {"default", "invalid"}

_relation(spec, given) := "default" if {
	given == null
} else := _number_relation(spec, given) if {
	spec.kind in {"at_most", "at_least", "zero_or_at_least"}
} else := _list_relation(spec, given) if {
	spec.kind in {"allowed", "required"}
} else := _text_relation(spec, given)

_number_relation(spec, given) := "invalid" if {
	not _usable_number(spec, given)
} else := "equal" if {
	given == spec.default
} else := "stricter" if {
	_stricter_number(spec, given)
} else := "looser"

_usable_number(spec, n) if {
	_whole(n)
	is_number(spec.floor)
	n >= spec.floor
}

_stricter_number(spec, n) if {
	spec.kind == "at_most"
	n < spec.default
}

_stricter_number(spec, n) if {
	spec.kind == "at_least"
	n > spec.default
}

_stricter_number(spec, n) if {
	spec.kind == "zero_or_at_least"
	n == 0
}

_stricter_number(spec, n) if {
	spec.kind == "zero_or_at_least"
	spec.default != 0
	n > spec.default
}

_list_relation(spec, given) := "invalid" if {
	not _usable_list(spec, given)
} else := "equal" if {
	{x | some x in given} == {x | some x in spec.default}
} else := "stricter" if {
	_stricter_list(spec, {x | some x in given}, {x | some x in spec.default})
} else := "looser"

# `closed`: each entry has a check of its own, so a name no check covers cannot be enforced and is refused
_usable_list(spec, given) if {
	is_array(given)
	count(given) > 0
	every x in given {
		is_string(x)
		trim_space(x) != ""
	}
	every x in given { _enforceable(spec, x) }
}

_enforceable(spec, _) if object.get(spec, "closed", false) == false

_enforceable(spec, x) if x in spec.default

# allowed: fewer permitted values is stricter; required: more required values is stricter. A list that neither
# contains nor is contained in the golden one is not shown to be as strict, and reads as looser.
_stricter_list(spec, given, golden) if {
	spec.kind == "allowed"
	count(given - golden) == 0
}

_stricter_list(spec, given, golden) if {
	spec.kind == "required"
	count(golden - given) == 0
}

# a text has no order: any other text replaces the golden one and is reported as replaced
_text_relation(spec, given) := "invalid" if {
	not _usable_text(given)
} else := "equal" if {
	given == spec.default
} else := "replaced"

_usable_text(v) if {
	is_string(v)
	trim_space(v) != ""
}

_p(name) := parameters[name].value

# a number against the parameter `name`; undefined when the parameters are not loaded
_num_state(name, v) := "invalid" if {
	not _whole(v)
} else := "met" if {
	_num_ok(parameters[name], v)
} else := "unmet" if {
	is_number(_p(name))
}

_num_ok(p, n) if {
	p.kind == "at_most"
	n >= p.floor
	n <= p.value
}

_num_ok(p, n) if {
	p.kind == "at_least"
	n >= p.value
}

_num_ok(p, n) if {
	p.kind == "zero_or_at_least"
	n == 0
}

_num_ok(p, n) if {
	p.kind == "zero_or_at_least"
	p.value != 0
	n >= p.value
}

# one value against an `allowed` list, letters case-insensitive; undefined when the parameters are not loaded
_allowed_state(name, v) := "invalid" if {
	not is_string(v)
} else := _state(lower(trim_space(v)) in {lower(x) | some x in _p(name)})

# every entry of a comma-separated value is in an `allowed` list, and there is at least one entry
_csv_state(name, v) := "invalid" if {
	not is_string(v)
} else := _state(count({x | some x in _csv(v)} - {lower(x) | some x in _p(name)}) == 0) if {
	count(_csv(v)) > 0
} else := "unmet"

_csv(v) := [x | some part in split(lower(v), ","); x := trim_space(part); x != ""]

# overrides that are not at least as strict as the golden default, or that could not be used
parameter_exceptions := [row |
	some name in sort(object.keys(parameters))
	p := parameters[name]
	p.relation in {"looser", "replaced", "invalid"}
	row := {
		"parameter": name,
		"control": CONTROL,
		"relation": p.relation,
		"golden": p.golden,
		"given": p.given,
		"in_force": p.value,
		"message": sprintf("%s parameter %s: %s", [CONTROL, name, _exception_text(p)]),
	}
]

_exception_text(p) := sprintf("override %s is looser than the golden default %s", [_show(p.given), _show(p.golden)]) if p.relation == "looser"

_exception_text(p) := "override replaces the golden text; it has no order to compare" if p.relation == "replaced"

_exception_text(p) := sprintf("override %s is not a usable value and was not applied; the golden default %s is in force", [_show(p.given), _show(p.golden)]) if p.relation == "invalid"

# ---- status, one row per check

_states[r.check] contains r.state if some r in readings

_parameters_missing(id) if {
	some p in CHECKS[id].parameters
	not p in object.keys(parameters)
}

_status(id) := "evidence_missing" if {
	not _facts_supplied
} else := "evidence_missing" if {
	_parameters_missing(id)
} else := "not_applicable" if {
	id in not_applicable
} else := "fail" if {
	"unmet" in _states[id]
} else := "evidence_missing" if {
	"invalid" in _states[id]
} else := "pass" if {
	"met" in _states[id]
} else := "fail" if {
	"unset" in _states[id]
} else := "evidence_missing"

_show(v) := s if {
	s := json.marshal(v)
	count(s) <= 200
} else := concat("", [substring(json.marshal(v), 0, 200), "..."])

_observed(id, state) := concat("; ", sort([concat(" = ", [r.source, _show(r.observed)]) | some r in readings; r.check == id; r.state == state]))

_sources(id, state) := concat(", ", sort([r.source | some r in readings; r.check == id; r.state == state]))

_plain(v) := concat(", ", v) if is_array(v)

_plain(v) := v if is_string(v)

_plain(v) := format_int(v, 10) if is_number(v)

_required(id) := strings.replace_n({sprintf("{%s}", [n]): _plain(p.value) | some n, p in parameters}, CHECKS[id].requirement)

_cites(c) := concat(", ", array.concat(
	array.concat([concat(" ", ["STIG", s]) | some s in c.stig], [concat(" ", ["CIS", s]) | some s in c.cis]),
	[concat(" ", ["AAC, ATT&CK", s]) | some s in object.get(c, "attack", [])],
))

_detail(id, "evidence_missing") := "evidence missing — no facts supplied" if {
	not _facts_supplied
} else := "evidence missing — golden parameters not loaded (data.golden.parameters.rhel_9)" if {
	_parameters_missing(id)
} else := sprintf("evidence invalid — %s cannot be read; required: %s", [_observed(id, "invalid"), _required(id)]) if {
	"invalid" in _states[id]
} else := sprintf("evidence missing — none of %s collected; required: %s", [concat(", ", CHECKS[id].facts), _required(id)])

_detail(id, "fail") := sprintf("observed %s; required: %s", [_observed(id, "unmet"), _required(id)]) if {
	"unmet" in _states[id]
} else := sprintf("not set in %s; required: %s", [_sources(id, "unset"), _required(id)])

_message(id, status) := sprintf("%s (golden %s; %s): %s — %s", [CONTROL, id, _cites(CHECKS[id]), CHECKS[id].title, _detail(id, status)])

_row_findings(id, status) := [_message(id, status)] if status in {"fail", "evidence_missing"}

_row_findings(_, status) := [] if not status in {"fail", "evidence_missing"}

control_results := [row |
	some id in sort(object.keys(CHECKS))
	c := CHECKS[id]
	status := _status(id)
	row := {
		"id": id,
		"control": CONTROL,
		"title": c.title,
		"status": status,
		"basis": "evidence",
		"in_scope": status != "not_applicable",
		"profile": [],
		"origin": c.origin,
		"stig": c.stig,
		"cis": c.cis,
		"parameters": c.parameters,
		"findings": _row_findings(id, status),
	}
]

control_result_counts := {s: n |
	some s in CONTROL_STATUSES
	n := count([r | some r in control_results; r.status == s])
}

violations := [f | some r in control_results; some f in r.findings]

default compliant := false

compliant if {
	_facts_supplied
	count(control_results) > 0
	every r in control_results { r.status in {"pass", "not_applicable"} }
}

compliance_report := {
	"control": CONTROL,
	"platform": "rhel_9",
	"compliant": compliant,
	"facts_supplied": _facts_supplied,
	"total_controls": count(control_results),
	"passed_controls": control_result_counts.pass,
	"failed_controls": count(violations),
	"not_applicable_controls": control_result_counts.not_applicable,
	"violations": violations,
	"violation_count": count(violations),
	"control_results": control_results,
	"control_result_counts": control_result_counts,
	"parameters": parameters,
	"parameter_exceptions": parameter_exceptions,
}

# END golden block: core

# BEGIN golden block: conf (stamped by scripts/gen_golden_index.py; edit golden/blocks/conf.rego.tmpl)

# Configuration text as collected: comment and blank lines are dropped, "key = value" and "key value" are both read,
# and the last occurrence of a key wins.

_lines(text) := [l |
	some raw in split(text, "\n")
	l := trim_space(raw)
	l != ""
	not startswith(l, "#")
]

_conf_values(text, key) := [trim(m[1], "\"' ") |
	some l in _lines(text)
	some m in regex.find_all_string_submatch_n(sprintf(`(?i)^%s(?:\s*=\s*|\s+)(.*?)\s*$`, [key]), l, 1)
]

_conf_last(text, key) := vs[count(vs) - 1] if {
	vs := _conf_values(text, key)
	count(vs) > 0
}

# a bare option line such as `even_deny_root`
_conf_flag(text, option) if {
	some l in _lines(text)
	regex.match(sprintf(`(?i)^%s(\s|=|$)`, [option]), l)
}

# {state, observed} of a numeric key in configuration text, against the parameter `name`
_conf_num(name, text, key) := {"state": "invalid", "observed": type_name(text)} if {
	not _usable_text(text)
} else := {"state": "unset", "observed": null} if {
	not _conf_last(text, key)
} else := {"state": _num_state(name, _decimal(_conf_last(text, key))), "observed": _conf_last(text, key)} if {
	_is_decimal(_conf_last(text, key))
} else := {"state": "unmet", "observed": _conf_last(text, key)}

_conf_flag_state(text, _) := "invalid" if not _usable_text(text)

_conf_flag_state(text, option) := "met" if {
	_usable_text(text)
	_conf_flag(text, option)
}

_conf_flag_state(text, option) := "unset" if {
	_usable_text(text)
	not _conf_flag(text, option)
}

_is_decimal(s) if regex.match(`^\s*-?[0-9]+\s*$`, s)

_decimal(s) := to_number(regex.replace(trim_space(s), `^(-?)0+([0-9])`, "$1$2"))

# a number the collector reports as its own field, in a shape where an Ansible template may give "365" for 365:
# the CIS modules of this library read both, so the golden modules do
_field_num(v) := to_number(v) if {
	is_string(v)
	regex.match(`^-?(0|[1-9][0-9]*)$`, v)
} else := v

# END golden block: conf

# BEGIN golden block: host (stamped by scripts/gen_golden_index.py; edit golden/blocks/host.rego.tmpl)

# Packages, units and the desktop. input.packages.<name> is a boolean in both shapes. input.services holds two
# shapes: services.<name> is the text of `systemctl is-active` (STIG shape) and services["<name>.service"] is
# {status, state} (CIS shape), where "in use" means enabled and running.

_package_readings(check, name, want) := {_reading(check, sprintf("packages.%s", [name]), _bool_state(v, want), v) |
	v := object.get(input, ["packages", name], null)
	v != null
}

_unit_in_use_readings(check, name) := (_is_active_readings(check, name) | _unit_entry_readings(check, name)) | _unit_absent_readings(check, name)

# a unit that has to come back after a restart as well. `systemctl is-active` says nothing about that, so its text can
# fail the check and cannot pass it: without the unit's entry the check has no answer.
_unit_enabled_readings(check, name) := (_unit_entry_readings(check, name) | _unit_absent_readings(check, name)) | _is_active_only_readings(check, name)

_is_active_only_readings(check, name) := {r | some r in _is_active_readings(check, name); r.state != "met"} | {_reading(check, sprintf("services[%s.service]", [name]), "invalid", "active, and whether it is enabled was not collected") |
	some r in _is_active_readings(check, name)
	r.state == "met"
	unit := concat("", [name, ".service"])
	object.get(input, ["services", unit], null) == null
}

_is_active_readings(check, name) := {_reading(check, sprintf("services.%s", [name]), _is_active_state(v), v) |
	v := object.get(input, ["services", name], null)
	v != null
}

_is_active_state(v) := _state(lower(trim_space(v)) == "active") if is_string(v)

_is_active_state(v) := "invalid" if not is_string(v)

_unit_entry_readings(check, name) := {_reading(check, sprintf("services[%s.service]", [name]), _unit_in_use_state(v), v) |
	unit := concat("", [name, ".service"])
	v := object.get(input, ["services", unit], null)
	v != null
}

_unit_readable(v) if {
	_usable_text(v.status)
	_usable_text(v.state)
}

_unit_in_use_state(v) := "invalid" if {
	not _unit_readable(v)
} else := "met" if {
	v.status == "enabled"
	lower(v.state) in {"running", "active"}
} else := "unmet"

# the unit inventory was collected and does not list the unit
_unit_absent_readings(check, name) := {_reading(check, sprintf("services[%s.service]", [name]), "unset", null) |
	unit := concat("", [name, ".service"])
	is_object(input.services)
	object.get(input.services, unit, null) == null
	some u, _ in input.services
	endswith(u, ".service")
}

# A host without a graphical login has nothing for the GNOME checks to read: input.gui_installed (STIG shape) or
# input.initial_setup.gdm_installed (CIS shape) is false. When both are sent, both must be.
default _no_gui := false

_no_gui if {
	flags := [v |
		some path in [["gui_installed"], ["initial_setup", "gdm_installed"]]
		v := object.get(input, path, null)
		v != null
	]
	count(flags) > 0
	every v in flags { v == false }
}

# `gsettings get` / `gsettings writable` output, or a JSON boolean
_gs_bool_state(v, want) := _state(v == want) if is_boolean(v)

_gs_bool_state(v, want) := _state((lower(trim_space(v)) == "true") == want) if {
	is_string(v)
	lower(trim_space(v)) in {"true", "false"}
} else := "invalid" if not is_boolean(v)

_gs_readings(check, path, want) := {_reading(check, concat(".", path), _gs_bool_state(v, want), v) |
	v := object.get(input, path, null)
	v != null
}

# a GNOME unsigned value: a JSON number or the text gsettings prints ("uint32 600")
_gs_number(v) := to_number(regex.find_all_string_submatch_n(`^\s*uint32\s+([0-9]+)\s*$`, v, 1)[0][1]) if {
	is_string(v)
	regex.match(`^\s*uint32\s+[0-9]+\s*$`, v)
} else := v

# END golden block: host
