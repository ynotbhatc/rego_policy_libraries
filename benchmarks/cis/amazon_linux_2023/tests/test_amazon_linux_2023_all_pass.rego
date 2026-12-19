package cis_amazon_linux_2023.all_pass_fixture_test

import rego.v1

# One complete, compliant host for the CIS benchmark of amazon linux 2023: every fact the policy set reads, set to a value
# the benchmark accepts, with the profile selected (Level 2 - Server, the widest set of recommendations).
# The facts are the passing inputs of the per-recommendation tests of this directory, merged into one document;
# where two of them are alternatives (one time daemon or the other, one firewall) one alternative is kept.
# scripts/check_bad_input_fails.py finds this object by evaluation and mutates it fact by fact;
# schemas/input/ takes its types from it.

fixture_compliant := {
	"packages": {
		"audit": true,
		"systemd-journal-remote": true,
		"nftables": true,
		"firewalld": false,
		"xorg-x11-server-common": false,
		"avahi": false,
		"cups": false,
		"dhcp-server": false,
		"bind": false,
		"vsftpd": false,
		"tftp-server": false,
		"httpd": false,
		"nginx": false,
		"dovecot": false,
		"cyrus-imapd": false,
		"samba": false,
		"squid": false,
		"net-snmp": true,
		"telnet-server": false,
		"dnsmasq": false,
		"nfs-utils": true,
		"rpcbind": true,
		"rsync-daemon": true,
		"telnet": false,
		"openldap-clients": false,
		"ftp": false,
	},
	"boot_security": {
		"kernel_args": [
			"ro audit=1 audit_backlog_limit=8192",
		],
		"aide_installed": true,
		"aide_cron_configured": false,
		"aide_timer_configured": true,
		"aide_audit_tool_options": {
			"auditctl": "p+i+n+u+g+s+b+acl+xattrs+sha512",
			"auditd": "p+i+n+u+g+s+b+acl+xattrs+sha512",
			"ausearch": "p+i+n+u+g+s+b+acl+xattrs+sha512",
			"aureport": "p+i+n+u+g+s+b+acl+xattrs+sha512",
			"autrace": "p+i+n+u+g+s+b+acl+xattrs+sha512",
			"augenrules": "p+i+n+u+g+s+b+acl+xattrs+sha512",
		},
		"grub_cfg_mode": "0600",
		"grub_cfg_owner": "root",
		"grub_cfg_group": "root",
		"grub_files": [
			{
				"path": "/boot/grub2/grub.cfg",
				"mode": "0600",
				"owner": "root",
				"group": "root",
			},
			{
				"path": "/boot/grub2/grubenv",
				"mode": "0600",
				"owner": "root",
				"group": "root",
			},
		],
		"systemd_coredump_storage": "none",
		"systemd_coredump_process_size_max": "0",
	},
	"services": {
		"sshd.service": {
			"state": "running",
			"status": "enabled",
		},
		"auditd.service": {
			"state": "running",
			"status": "enabled",
		},
		"systemd-journal-remote.socket": {
			"state": "inactive",
			"status": "masked",
		},
		"systemd-journald.service": {
			"state": "running",
			"status": "static",
		},
		"nftables.service": {
			"state": "running",
			"status": "enabled",
		},
		"snmpd.service": {
			"state": "inactive",
			"status": "masked",
		},
		"nfs-server.service": {
			"state": "inactive",
			"status": "masked",
		},
		"rpcbind.service": {
			"state": "inactive",
			"status": "masked",
		},
		"rpcbind.socket": {
			"state": "inactive",
			"status": "masked",
		},
		"rsyncd.service": {
			"state": "inactive",
			"status": "masked",
		},
	},
	"auditd": {
		"config": "max_log_file = 8\nmax_log_file_action = keep_logs\nspace_left_action = email\naction_mail_acct = root\nadmin_space_left_action = single\nlog_group = root",
		"rules": [
			"-a always,exit -S all -F path=/etc/sudoers -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/sudoers.d -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S execve -C euid!=uid -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S execve -C euid!=uid -F auid!=unset -F key=k",
			"-a always,exit -S all -F path=/var/log/sudo.log -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/localtime -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -F key=k",
			"-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -F key=k",
			"-a always,exit -S all -F path=/etc/issue -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/issue.net -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/hosts -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/sysconfig/network -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/sysconfig/network-scripts -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S sethostname,setdomainname -F key=k",
			"-a always,exit -F arch=b32 -S sethostname,setdomainname -F key=k",
			"-a always,exit -S all -F path=/usr/bin/su -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -S all -F path=/etc/group -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/passwd -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/gshadow -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/shadow -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/security/opasswd -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -S all -F path=/var/run/utmp -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/var/log/wtmp -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/var/log/btmp -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/var/log/lastlog -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/var/run/faillock -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -S all -F path=/etc/selinux -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/usr/share/selinux -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/usr/bin/chcon -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -S all -F path=/usr/bin/setfacl -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -S all -F path=/usr/bin/chacl -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -S all -F path=/usr/sbin/usermod -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -S all -F path=/usr/bin/kmod -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S init_module,finit_module,delete_module,create_module,query_module -F auid>=1000 -F auid!=unset -F key=k",
			"-D",
			"-c",
			"-e 2",
		],
		"active_rules": [
			"-a always,exit -S all -F path=/etc/sudoers -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/sudoers.d -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S execve -C euid!=uid -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S execve -C euid!=uid -F auid!=unset -F key=k",
			"-a always,exit -S all -F path=/var/log/sudo.log -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/localtime -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -F key=k",
			"-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -F key=k",
			"-a always,exit -S all -F path=/etc/issue -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/issue.net -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/hosts -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/sysconfig/network -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/sysconfig/network-scripts -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S sethostname,setdomainname -F key=k",
			"-a always,exit -F arch=b32 -S sethostname,setdomainname -F key=k",
			"-a always,exit -S all -F path=/usr/bin/su -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -S all -F path=/etc/group -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/passwd -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/gshadow -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/shadow -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/etc/security/opasswd -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -S all -F path=/var/run/utmp -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/var/log/wtmp -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/var/log/btmp -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/var/log/lastlog -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/var/run/faillock -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -S all -F path=/etc/selinux -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/usr/share/selinux -F perm=wa -F key=k",
			"-a always,exit -S all -F path=/usr/bin/chcon -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -S all -F path=/usr/bin/setfacl -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -S all -F path=/usr/bin/chacl -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -S all -F path=/usr/sbin/usermod -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -S all -F path=/usr/bin/kmod -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S init_module,finit_module,delete_module,create_module,query_module -F auid>=1000 -F auid!=unset -F key=k",
		],
		"privileged_commands": [
			"/usr/bin/su",
		],
		"log_permissions": {
			"mode": "0600",
			"pw_name": "root",
			"gr_name": "root",
		},
		"log_dir_permissions": {
			"mode": "0750",
		},
		"config_permissions": [
			{
				"stat": {
					"path": "/etc/audit/auditd.conf",
					"mode": "0640",
					"pw_name": "root",
					"gr_name": "root",
				},
			},
		],
		"tools_permissions": [
			{
				"stat": {
					"path": "/usr/sbin/auditctl",
					"mode": "0755",
					"pw_name": "root",
					"gr_name": "root",
				},
			},
		],
	},
	"sudo": {
		"sudoers_content": "Defaults logfile=\"/var/log/sudo.log\"\nDefaults use_pty\nroot ALL=(ALL) ALL\nDefaults timestamp_timeout=15",
		"installed": true,
	},
	"attest": {
		"audit_rules_running_match_disk": true,
		"system_file_permissions_reviewed": true,
		"suid_sgid_files_reviewed": true,
		"gpg_keys_reviewed": true,
		"repositories_reviewed": true,
		"repo_gpgcheck_reviewed": true,
		"updates_installed": true,
		"rsyslog_installed_if_used": true,
		"rsyslog_enabled_if_used": true,
		"journald_forwards_to_rsyslog_if_used": true,
		"rsyslog_logging_rules_reviewed": true,
		"rsyslog_remote_host_configured": true,
		"journal_remote_installed_if_used": true,
		"journal_remote_configured": true,
		"journal_upload_enabled": true,
		"journald_not_forwarding_if_journald_used": true,
		"journald_rotation_reviewed": true,
		"journald_file_access_reviewed": true,
		"logrotate_reviewed": true,
		"ipv6_status_identified": true,
		"firewalld_services_ports_reviewed": true,
		"nftables_established_connections_reviewed": true,
		"custom_authselect_profile_used": true,
		"root_password_set": true,
		"no_unconfined_services": true,
		"listening_services_approved": true,
	},
	"sysctl_parameters": {
		"analysis": [
			{
				"parameter": "kernel.randomize_va_space",
				"current_value": "2",
			},
			{
				"parameter": "kernel.yama.ptrace_scope",
				"current_value": "1",
			},
			{
				"parameter": "net.ipv4.ip_forward",
				"current_value": "0",
			},
			{
				"parameter": "net.ipv6.conf.all.forwarding",
				"current_value": "0",
			},
			{
				"parameter": "net.ipv4.conf.all.send_redirects",
				"current_value": "0",
			},
			{
				"parameter": "net.ipv4.conf.default.send_redirects",
				"current_value": "0",
			},
			{
				"parameter": "net.ipv4.conf.all.accept_source_route",
				"current_value": "0",
			},
			{
				"parameter": "net.ipv4.conf.default.accept_source_route",
				"current_value": "0",
			},
			{
				"parameter": "net.ipv6.conf.all.accept_source_route",
				"current_value": "0",
			},
			{
				"parameter": "net.ipv6.conf.default.accept_source_route",
				"current_value": "0",
			},
			{
				"parameter": "net.ipv4.conf.all.accept_redirects",
				"current_value": "0",
			},
			{
				"parameter": "net.ipv4.conf.default.accept_redirects",
				"current_value": "0",
			},
			{
				"parameter": "net.ipv6.conf.all.accept_redirects",
				"current_value": "0",
			},
			{
				"parameter": "net.ipv6.conf.default.accept_redirects",
				"current_value": "0",
			},
			{
				"parameter": "net.ipv4.conf.all.secure_redirects",
				"current_value": "0",
			},
			{
				"parameter": "net.ipv4.conf.default.secure_redirects",
				"current_value": "0",
			},
			{
				"parameter": "net.ipv4.conf.all.log_martians",
				"current_value": "1",
			},
			{
				"parameter": "net.ipv4.conf.default.log_martians",
				"current_value": "1",
			},
			{
				"parameter": "net.ipv4.icmp_echo_ignore_broadcasts",
				"current_value": "1",
			},
			{
				"parameter": "net.ipv4.icmp_ignore_bogus_error_responses",
				"current_value": "1",
			},
			{
				"parameter": "net.ipv4.conf.all.rp_filter",
				"current_value": "1",
			},
			{
				"parameter": "net.ipv4.conf.default.rp_filter",
				"current_value": "1",
			},
			{
				"parameter": "net.ipv4.tcp_syncookies",
				"current_value": "1",
			},
			{
				"parameter": "net.ipv6.conf.all.accept_ra",
				"current_value": "0",
			},
			{
				"parameter": "net.ipv6.conf.default.accept_ra",
				"current_value": "0",
			},
		],
		"persisted": {
			"kernel.randomize_va_space": "2",
			"kernel.yama.ptrace_scope": "1",
			"net.ipv4.ip_forward": "0",
			"net.ipv6.conf.all.forwarding": "0",
			"net.ipv4.conf.all.send_redirects": "0",
			"net.ipv4.conf.default.send_redirects": "0",
			"net.ipv4.conf.all.accept_source_route": "0",
			"net.ipv4.conf.default.accept_source_route": "0",
			"net.ipv6.conf.all.accept_source_route": "0",
			"net.ipv6.conf.default.accept_source_route": "0",
			"net.ipv4.conf.all.accept_redirects": "0",
			"net.ipv4.conf.default.accept_redirects": "0",
			"net.ipv6.conf.all.accept_redirects": "0",
			"net.ipv6.conf.default.accept_redirects": "0",
			"net.ipv4.conf.all.secure_redirects": "0",
			"net.ipv4.conf.default.secure_redirects": "0",
			"net.ipv4.conf.all.log_martians": "1",
			"net.ipv4.conf.default.log_martians": "1",
			"net.ipv4.icmp_echo_ignore_broadcasts": "1",
			"net.ipv4.icmp_ignore_bogus_error_responses": "1",
			"net.ipv4.conf.all.rp_filter": "1",
			"net.ipv4.conf.default.rp_filter": "1",
			"net.ipv4.tcp_syncookies": "1",
			"net.ipv6.conf.all.accept_ra": "0",
			"net.ipv6.conf.default.accept_ra": "0",
		},
	},
	"cron": {
		"crond_enabled": true,
		"crontab_mode": "0700",
		"crontab_owner": "root",
		"crontab_group": "root",
		"cron_hourly_mode": "0700",
		"cron_hourly_owner": "root",
		"cron_hourly_group": "root",
		"cron_daily_mode": "0700",
		"cron_daily_owner": "root",
		"cron_daily_group": "root",
		"cron_weekly_mode": "0700",
		"cron_weekly_owner": "root",
		"cron_weekly_group": "root",
		"cron_monthly_mode": "0700",
		"cron_monthly_owner": "root",
		"cron_monthly_group": "root",
		"cron_d_mode": "0700",
		"cron_d_owner": "root",
		"cron_d_group": "root",
		"cron_allow_exists": true,
		"cron_allow_mode": "0600",
		"cron_allow_owner": "root",
		"cron_allow_group": "root",
		"cron_deny_exists": false,
		"at_allow_exists": true,
		"at_allow_mode": "0600",
		"at_allow_owner": "root",
		"at_allow_group": "root",
		"at_deny_exists": false,
	},
	"critical_files": {
		"analysis": [
			{
				"file": "/etc/other",
				"exists": true,
				"actual_mode": "0644",
				"actual_owner": "root",
				"actual_group": "root",
			},
			{
				"file": "/etc/passwd",
				"exists": true,
				"actual_mode": "0644",
				"actual_owner": "root",
				"actual_group": "root",
			},
			{
				"file": "/etc/passwd-",
				"exists": true,
				"actual_mode": "0644",
				"actual_owner": "root",
				"actual_group": "root",
			},
			{
				"file": "/etc/group",
				"exists": true,
				"actual_mode": "0644",
				"actual_owner": "root",
				"actual_group": "root",
			},
			{
				"file": "/etc/group-",
				"exists": true,
				"actual_mode": "0644",
				"actual_owner": "root",
				"actual_group": "root",
			},
			{
				"file": "/etc/shadow",
				"exists": true,
				"actual_mode": "0000",
				"actual_owner": "root",
				"actual_group": "root",
			},
			{
				"file": "/etc/shadow-",
				"exists": true,
				"actual_mode": "0000",
				"actual_owner": "root",
				"actual_group": "root",
			},
			{
				"file": "/etc/gshadow",
				"exists": true,
				"actual_mode": "0000",
				"actual_owner": "root",
				"actual_group": "root",
			},
			{
				"file": "/etc/gshadow-",
				"exists": true,
				"actual_mode": "0000",
				"actual_owner": "root",
				"actual_group": "root",
			},
		],
	},
	"world_writable": {
		"files": [],
		"count": 0,
	},
	"sticky_bit": {
		"world_writable_without_sticky": [],
	},
	"unowned_files": {
		"files": [],
		"count": 0,
	},
	"ungrouped_files": {
		"files": [],
		"count": 0,
	},
	"disabled_filesystem_modules": {
		"modules": [
			{
				"module": "squashfs",
				"disabled": true,
				"loaded": false,
			},
			{
				"module": "udf",
				"disabled": true,
				"loaded": false,
			},
			{
				"module": "cramfs",
				"disabled": true,
				"loaded": false,
			},
			{
				"module": "freevxfs",
				"disabled": true,
				"loaded": false,
			},
			{
				"module": "jffs2",
				"disabled": true,
				"loaded": false,
			},
			{
				"module": "hfs",
				"disabled": true,
				"loaded": false,
			},
			{
				"module": "hfsplus",
				"disabled": true,
				"loaded": false,
			},
			{
				"module": "usb-storage",
				"disabled": true,
				"loaded": false,
			},
		],
	},
	"mount_options": {
		"tmp": {
			"exists": true,
			"has_nodev": true,
			"has_nosuid": true,
			"has_noexec": true,
		},
		"dev_shm": {
			"exists": true,
			"has_nodev": true,
			"has_nosuid": true,
			"has_noexec": true,
		},
	},
	"ansible_facts": {
		"ansible_mounts": [
			{
				"mount": "/",
				"fstype": "xfs",
				"options": "rw",
			},
			{
				"mount": "/var",
				"fstype": "tmpfs",
				"options": "rw,nodev,nosuid,noexec",
			},
			{
				"mount": "/var",
				"fstype": "xfs",
				"options": "rw,nodev,nosuid,noexec",
			},
			{
				"mount": "/var/tmp",
				"fstype": "tmpfs",
				"options": "rw,nodev,nosuid,noexec",
			},
			{
				"mount": "/var/tmp",
				"fstype": "xfs",
				"options": "rw,nodev,nosuid,noexec",
			},
			{
				"mount": "/var/log",
				"fstype": "tmpfs",
				"options": "rw,nodev,nosuid,noexec",
			},
			{
				"mount": "/var/log",
				"fstype": "xfs",
				"options": "rw,nodev,nosuid,noexec",
			},
			{
				"mount": "/var/log/audit",
				"fstype": "tmpfs",
				"options": "rw,nodev,nosuid,noexec",
			},
			{
				"mount": "/var/log/audit",
				"fstype": "xfs",
				"options": "rw,nodev,nosuid,noexec",
			},
			{
				"mount": "/home",
				"fstype": "tmpfs",
				"options": "rw,nodev,nosuid,noexec",
			},
			{
				"mount": "/home",
				"fstype": "xfs",
				"options": "rw,nodev,nosuid,noexec",
			},
		],
	},
	"initial_setup": {
		"global_gpgcheck_enabled": true,
		"repos_without_gpgcheck": [],
		"enabled_repos": [
			"baseos",
		],
		"motd_exists": true,
		"motd_contains_sensitive_info": false,
		"issue_exists": true,
		"issue_contains_sensitive_info": false,
		"issue_net_exists": true,
		"issue_net_contains_sensitive_info": false,
		"motd_mode": "0644",
		"motd_owner": "root",
		"motd_group": "root",
		"issue_mode": "0644",
		"issue_owner": "root",
		"issue_group": "root",
		"issue_net_mode": "0644",
		"issue_net_owner": "root",
		"issue_net_group": "root",
		"crypto_policy": "DEFAULT",
	},
	"rsyslog": {
		"installed": true,
		"file_create_mode": "0640",
		"config_raw": "*.* /var/log/messages",
	},
	"journald": {
		"compress_enabled": "yes",
		"storage_mode": "persistent",
	},
	"log_file_permissions": {
		"analysis": [
			{
				"file": "/var/log/messages",
				"actual_mode": "0600",
				"actual_owner": "root",
				"actual_group": "root",
			},
			{
				"file": "/var/log/wtmp",
				"actual_mode": "0664",
				"actual_owner": "root",
				"actual_group": "utmp",
			},
		],
	},
	"disabled_network_modules": {
		"modules": [
			{
				"module": "dccp",
				"disabled": true,
				"loaded": false,
			},
			{
				"module": "sctp",
				"disabled": true,
				"loaded": false,
			},
			{
				"module": "rds",
				"disabled": true,
				"loaded": false,
			},
			{
				"module": "tipc",
				"disabled": true,
				"loaded": false,
			},
		],
	},
	"firewall": {
		"nft_ruleset_raw": "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tiif \"lo\" accept\n\t\tip saddr 127.0.0.0/8 counter packets 0 bytes 0 drop\n\t\tip6 saddr ::1 counter packets 0 bytes 0 drop\n\t\tct state established,related accept\n\t}\n\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n\tchain output {\n\t\ttype filter hook output priority filter; policy accept;\n\t}\n}",
	},
	"ipv6": {
		"disabled": false,
	},
	"pam": {
		"system_auth": "auth        required      pam_faillock.so preauth silent\nauth        sufficient    pam_unix.so\nauth        required      pam_faillock.so authfail\naccount     required      pam_faillock.so\naccount     required      pam_unix.so\npassword    requisite     pam_pwquality.so local_users_only\npassword    required      pam_pwhistory.so use_authtok\npassword    sufficient    pam_unix.so sha512 shadow use_authtok\nsession     required      pam_unix.so\npassword    required      pam_pwhistory.so use_authtok remember=5",
		"password_auth": "auth        required      pam_faillock.so preauth silent\nauth        sufficient    pam_unix.so\nauth        required      pam_faillock.so authfail\naccount     required      pam_faillock.so\naccount     required      pam_unix.so\npassword    requisite     pam_pwquality.so local_users_only\npassword    required      pam_pwhistory.so use_authtok\npassword    sufficient    pam_unix.so sha512 shadow use_authtok\nsession     required      pam_unix.so",
		"pwquality_conf_raw": "minlen = 14",
		"faillock_conf_raw": "deny = 5\nunlock_time = 900",
		"libuser_conf_raw": "[defaults]\ncrypt_style = sha512",
		"encrypt_method": "SHA512",
		"pass_max_days": 365,
		"pass_min_days": 1,
		"pass_warn_age": 7,
		"inactive_days": 30,
		"system_accounts_with_login_shell": [],
		"tmout": 900,
		"tmout_readonly_exported": true,
		"root_gid": 0,
		"default_umask": "027",
		"su_config_raw": "auth required pam_wheel.so use_uid group=sugroup",
	},
	"user_group": {
		"shadow_entries": [
			{
				"user": "alice",
				"has_password": true,
				"max_days": 365,
				"min_days": 1,
				"warn_days": 7,
				"inactive": 30,
				"last_change": 19000,
			},
		],
		"unlocked_accounts_without_shell": [],
		"group_members": {
			"sugroup": [],
		},
		"users_without_shadow": [],
		"users_with_empty_password": [],
		"passwd_groups_not_in_group_file": [],
		"duplicate_uids": {},
		"duplicate_gids": {},
		"duplicate_usernames": {},
		"duplicate_groupnames": {},
		"root_path": "/usr/sbin:/usr/bin",
		"root_path_nonexistent_dirs": [],
		"root_path_writable_dirs": [],
		"root_path_entries": [
			{
				"path": "/usr/bin",
				"owner": "root",
				"mode": "0755",
			},
		],
		"uid_zero_accounts": [
			"root",
		],
		"users_without_home_directory": [],
		"users_not_owning_home": [],
		"home_dirs_too_permissive": [],
		"home_dotfiles": [
			{
				"user": "alice",
				"primary_group": "alice",
				"path": "/home/alice/.bashrc",
				"mode": "0644",
				"owner": "alice",
				"group": "alice",
			},
			{
				"user": "alice",
				"primary_group": "alice",
				"path": "/home/alice/.netrc",
				"mode": "0600",
				"owner": "alice",
				"group": "alice",
			},
		],
	},
	"selinux": {
		"installed": true,
		"grub_cmdline": "GRUB_CMDLINE_LINUX=\"quiet audit=1\"",
		"policy": "targeted",
		"mode": "enforcing",
		"config_mode": "enforcing",
		"setroubleshoot_installed": false,
		"mcstrans_installed": false,
	},
	"chronyd": {
		"installed": true,
		"servers_configured": 0,
		"pools_configured": 1,
	},
	"mta": {
		"has_mta": true,
		"non_loopback_listeners": [],
		"inet_interfaces": "loopback-only",
	},
	"ssh": {
		"config_permissions": {
			"mode": "0600",
			"pw_name": "root",
			"gr_name": "root",
		},
		"private_key_permissions": [
			{
				"stat": {
					"path": "/etc/ssh/ssh_host_ed25519_key",
					"mode": "0600",
					"pw_name": "root",
					"gr_name": "root",
				},
			},
			{
				"stat": {
					"path": "/etc/ssh/ssh_host_rsa_key",
					"mode": "0640",
					"pw_name": "root",
					"gr_name": "ssh_keys",
				},
			},
		],
		"public_key_permissions": [
			{
				"path": "/etc/ssh/ssh_host_ed25519_key.pub",
				"mode": "0644",
				"pw_name": "root",
				"gr_name": "root",
			},
		],
		"sshd_config_raw": "port 22\nallowgroups sshusers\nloglevel VERBOSE\nusepam yes\npermitrootlogin no\nhostbasedauthentication no\npermitemptypasswords no\npermituserenvironment no\nignorerhosts yes\nx11forwarding no\nallowtcpforwarding no\nbanner /etc/issue.net\nmaxauthtries 4\nmaxstartups 10:30:60\nmaxsessions 10\nlogingracetime 60\nclientaliveinterval 15\nclientalivecountmax 3",
		"crypto_policy_override_raw": "OPTIONS=\"-u0\"",
	},
	"profile": "level2_server",
}

test_cis_amazon_linux_2023_all_pass_fixture_is_compliant if {
	r := data.cis_amazon_linux_2023.main.compliance_report with input as fixture_compliant
	r.compliant == true
	count(r.violations) == 0
	r.total_controls > 0
	r.compliance_percentage == 100
	r.failed_controls == 0
}

# a wrong value (/boot_security/grub_cfg_mode) is reported against recommendation 1.4.1
test_cis_amazon_linux_2023_wrong_value_is_not_compliant if {
	r := data.cis_amazon_linux_2023.main.compliance_report with input as json.patch(fixture_compliant, [{"op": "replace", "path": "/boot_security/grub_cfg_mode", "value": "0777"}])
	r.compliant == false
	some v in r.violations
	startswith(v, "1.4.1: ")
}

# a value of the wrong type (/packages/audit) is reported against recommendation 5.2.1.1
test_cis_amazon_linux_2023_wrong_type_is_not_compliant if {
	r := data.cis_amazon_linux_2023.main.compliance_report with input as json.patch(fixture_compliant, [{"op": "replace", "path": "/packages/audit", "value": "true"}])
	r.compliant == false
	some v in r.violations
	startswith(v, "5.2.1.1: ")
}

# a password warning period of "0" sent as text (/user_group/shadow_entries/0/warn_days) is reported against recommendation 4.6.1.3
test_cis_amazon_linux_2023_warn_days_text_is_not_compliant if {
	r := data.cis_amazon_linux_2023.main.compliance_report with input as json.patch(fixture_compliant, [{"op": "replace", "path": "/user_group/shadow_entries/0/warn_days", "value": "0"}])
	r.compliant == false
	some v in r.violations
	startswith(v, "4.6.1.3: ")
}

# a missing section (/packages) is reported against recommendation 2.2.10
test_cis_amazon_linux_2023_missing_is_not_compliant if {
	r := data.cis_amazon_linux_2023.main.compliance_report with input as json.remove(fixture_compliant, ["/packages"])
	r.compliant == false
	some v in r.violations
	startswith(v, "2.2.10: ")
}

# a Defaults logfile= line that names no path sets nothing: 4.3.3 is not met
test_cis_amazon_linux_2023_sudo_logfile_without_a_path_fails if {
	r := data.cis_amazon_linux_2023.main.compliance_report with input as json.patch(fixture_compliant, [{"op": "replace", "path": "/sudo/sudoers_content", "value": "Defaults logfile=\nDefaults use_pty\nroot ALL=(ALL) ALL\nDefaults timestamp_timeout=15"}])
	r.compliant == false
	some v in r.violations
	startswith(v, "4.3.3: ")
}

# mta.has_mta sent as the string "false" is unreadable evidence for 2.2.15, not a statement that no MTA is installed
test_cis_amazon_linux_2023_mta_flag_of_the_wrong_type_does_not_pass if {
	r := data.cis_amazon_linux_2023.main.compliance_report with input as json.patch(fixture_compliant, [{"op": "replace", "path": "/mta/has_mta", "value": "false"}])
	r.compliant == false
	some v in r.violations
	startswith(v, "2.2.15: ")
}
