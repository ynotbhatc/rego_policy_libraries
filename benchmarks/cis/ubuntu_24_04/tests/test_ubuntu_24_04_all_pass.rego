package cis_ubuntu_24_04.all_pass_fixture_test

import rego.v1

# One complete, compliant host for the CIS benchmark of ubuntu 24 04: every fact the policy set reads, set to a value
# the benchmark accepts, with the profile selected (Level 2 - Server, the widest set of recommendations).
# The facts are the passing inputs of the per-recommendation tests of this directory, merged into one document;
# where two of them are alternatives (one time daemon or the other, one firewall) one alternative is kept.
# scripts/check_bad_input_fails.py finds this object by evaluation and mutates it fact by fact;
# schemas/input/ takes its types from it.

# the same host keeping time with systemd-timesyncd instead of chrony (2.3.1.1 allows exactly one of the two)
fixture_compliant_timesyncd := json.patch(fixture_compliant, [{"op": "add", "path": "/services/chrony.service", "value": {"state": "inactive", "status": "masked"}}, {"op": "add", "path": "/services/systemd-timesyncd.service", "value": {"state": "running", "status": "enabled"}}])

fixture_compliant := {
	"pam": {
		"pass_max_days": 365,
		"pass_warn_age": 7,
		"encrypt_method": "YESCRYPT",
		"inactive_days": 45,
		"tmout": 900,
		"tmout_readonly": true,
		"tmout_exported": true,
		"profile_d_raw": "umask 027",
		"default_umask": "027",
		"common_auth": "auth requisite pam_faillock.so preauth\nauth [success=2 default=ignore] pam_unix.so try_first_pass\nauth [default=die] pam_faillock.so authfail",
		"common_account": "account [success=1 new_authtok_reqd=done default=ignore] pam_unix.so\naccount required pam_faillock.so",
		"common_password": "password requisite pam_pwquality.so retry=3\npassword requisite pam_pwhistory.so remember=24 enforce_for_root use_authtok\npassword [success=1 default=ignore] pam_unix.so obscure use_authtok try_first_pass yescrypt",
		"common_session": "session required pam_unix.so",
		"common_session_noninteractive": "session required pam_unix.so",
		"faillock_conf_raw": "deny = 5\nunlock_time = 900\ndeny = 3\neven_deny_root\nroot_unlock_time = 60",
		"pwquality_conf_raw": "difok = 2\nminlen = 14\nmaxrepeat = 3\nmaxsequence = 3\nenforce_for_root",
		"pwhistory_conf_raw": "enforce_for_root",
		"su": "auth required pam_wheel.so use_uid group=sugroup",
	},
	"user_group": {
		"shadow_entries": [
			{
				"user": "alice",
				"has_password": true,
				"max_days": 365,
				"warn_days": 7,
				"inactive": 30,
				"last_change": 19000,
			},
			{
				"user": "bin",
				"locked": true,
				"last_change": 19000,
			},
			{
				"user": "root",
				"password_empty": false,
				"last_change": 19000,
			},
		],
		"passwd_content": "root:x:0:0:root:/root:/bin/bash\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nalice:x:1000:1000::/home/alice:/bin/bash",
		"group_content": "root:x:0:\nbin:x:2:\nshadow:x:42:\nalice:x:1000:\nsugroup:x:1001:",
		"root_password_status": "L",
		"root_path": "/usr/sbin:/usr/bin",
		"root_path_entries": [
			{
				"path": "/usr/bin",
				"is_dir": true,
				"owner": "root",
				"mode": "0755",
			},
		],
		"root_shell_init_raw": "umask 0027",
		"shells_content": "/bin/bash\n/bin/sh",
		"uid_min": 1000,
		"interactive_homes": [
			{
				"user": "alice",
				"home": "/home/alice",
				"exists": true,
				"owner": "alice",
				"mode": "0750",
			},
		],
		"dotfiles": [
			{
				"user": "alice",
				"path": "/home/alice/.bashrc",
				"mode": "0644",
				"owner": "alice",
				"group": "alice",
				"primary_group": "alice",
			},
			{
				"user": "alice",
				"path": "/home/alice/.bash_history",
				"mode": "0600",
				"owner": "alice",
				"group": "alice",
				"primary_group": "alice",
			},
		],
	},
	"attest": {
		"minimum_password_days_reviewed": true,
		"audit_running_and_disk_rules_match": true,
		"suid_sgid_files_reviewed": true,
		"unused_filesystem_modules_reviewed": true,
		"journald_file_access_reviewed": true,
		"journald_rotation_reviewed": true,
		"rsyslog_logging_reviewed": true,
		"rsyslog_remote_host_configured": true,
		"logrotate_reviewed": true,
		"rsyslog_ca_certificates_configured": true,
		"ipv6_status_identified": true,
		"apt_sources_signed_by_reviewed": true,
		"updates_installed": true,
		"password_complexity_reviewed": true,
		"listening_services_approved": true,
	},
	"packages": {
		"apparmor": true,
		"apparmor-utils": true,
		"auditd": true,
		"audispd-plugins": true,
		"ufw": true,
		"aide": true,
		"aide-common": true,
		"systemd-journal-remote": false,
		"rsyslog-gnutls": true,
		"bluez": false,
		"libpam-runtime": true,
		"libpam-modules": true,
		"libpam-pwquality": true,
		"cracklib-runtime": true,
		"prelink": false,
		"apport": true,
		"autofs": false,
		"avahi-daemon": false,
		"kea": false,
		"apache2": false,
		"nginx": false,
		"bind9": false,
		"vsftpd": false,
		"dnsmasq": false,
		"slapd": false,
		"dovecot-imapd": false,
		"dovecot-pop3d": false,
		"nfs-kernel-server": false,
		"ypserv": false,
		"cups": false,
		"rpcbind": false,
		"rsync": false,
		"samba": false,
		"snmpd": false,
		"telnetd": false,
		"telnetd-ssl": false,
		"tftpd-hpa": false,
		"squid": false,
		"xinetd": false,
		"xserver-common": false,
		"nis": false,
		"rsh-client": false,
		"talk": false,
		"telnet": false,
		"inetutils-telnet": false,
		"ldap-utils": false,
		"ftp": false,
		"tnftp": false,
		"sudo": true,
		"sudo-ldap": false,
	},
	"boot_security": {
		"grub_cfg_linux_lines": [
			"linux /boot/vmlinuz root=/dev/mapper/root ro quiet splash audit=1 audit_backlog_limit=8192",
		],
		"grub_password_set": true,
		"grub_password_hashed": true,
		"grub_cfg_mode": "0600",
		"grub_cfg_owner": "root",
		"grub_cfg_group": "root",
		"systemd_coredump_process_size_max": "0",
		"systemd_coredump_storage": "none",
	},
	"apparmor": {
		"profiles": {
			"loaded": 34,
			"enforce": 34,
			"complain": 0,
		},
		"processes": {
			"unconfined": 0,
		},
	},
	"sysctl": {
		"kernel.apparmor_restrict_unprivileged_unconfined": "1",
		"net.ipv4.ip_forward": "0",
		"net.ipv4.conf.all.forwarding": "0",
		"net.ipv4.conf.default.forwarding": "0",
		"net.ipv4.conf.all.send_redirects": "0",
		"net.ipv4.conf.default.send_redirects": "0",
		"net.ipv4.icmp_ignore_bogus_error_responses": "1",
		"net.ipv4.icmp_echo_ignore_broadcasts": "1",
		"net.ipv4.conf.all.accept_redirects": "0",
		"net.ipv4.conf.default.accept_redirects": "0",
		"net.ipv4.conf.all.secure_redirects": "0",
		"net.ipv4.conf.default.secure_redirects": "0",
		"net.ipv4.conf.all.rp_filter": "1",
		"net.ipv4.conf.default.rp_filter": "1",
		"net.ipv4.conf.all.accept_source_route": "0",
		"net.ipv4.conf.default.accept_source_route": "0",
		"net.ipv4.conf.all.log_martians": "1",
		"net.ipv4.conf.default.log_martians": "1",
		"net.ipv4.tcp_syncookies": "1",
		"net.ipv6.conf.all.forwarding": "0",
		"net.ipv6.conf.default.forwarding": "0",
		"net.ipv6.conf.all.accept_redirects": "0",
		"net.ipv6.conf.default.accept_redirects": "0",
		"net.ipv6.conf.all.accept_source_route": "0",
		"net.ipv6.conf.default.accept_source_route": "0",
		"net.ipv6.conf.all.accept_ra": "0",
		"net.ipv6.conf.default.accept_ra": "0",
		"fs.protected_hardlinks": "1",
		"fs.protected_symlinks": "1",
		"kernel.yama.ptrace_scope": "1",
		"fs.suid_dumpable": "0",
		"kernel.dmesg_restrict": "1",
		"kernel.kptr_restrict": "1",
		"kernel.randomize_va_space": "2",
	},
	"sysctl_persisted": {
		"kernel.apparmor_restrict_unprivileged_unconfined": "1",
		"net.ipv4.ip_forward": "0",
		"net.ipv4.conf.all.forwarding": "0",
		"net.ipv4.conf.default.forwarding": "0",
		"net.ipv4.conf.all.send_redirects": "0",
		"net.ipv4.conf.default.send_redirects": "0",
		"net.ipv4.icmp_ignore_bogus_error_responses": "1",
		"net.ipv4.icmp_echo_ignore_broadcasts": "1",
		"net.ipv4.conf.all.accept_redirects": "0",
		"net.ipv4.conf.default.accept_redirects": "0",
		"net.ipv4.conf.all.secure_redirects": "0",
		"net.ipv4.conf.default.secure_redirects": "0",
		"net.ipv4.conf.all.rp_filter": "1",
		"net.ipv4.conf.default.rp_filter": "1",
		"net.ipv4.conf.all.accept_source_route": "0",
		"net.ipv4.conf.default.accept_source_route": "0",
		"net.ipv4.conf.all.log_martians": "1",
		"net.ipv4.conf.default.log_martians": "1",
		"net.ipv4.tcp_syncookies": "1",
		"net.ipv6.conf.all.forwarding": "0",
		"net.ipv6.conf.default.forwarding": "0",
		"net.ipv6.conf.all.accept_redirects": "0",
		"net.ipv6.conf.default.accept_redirects": "0",
		"net.ipv6.conf.all.accept_source_route": "0",
		"net.ipv6.conf.default.accept_source_route": "0",
		"net.ipv6.conf.all.accept_ra": "0",
		"net.ipv6.conf.default.accept_ra": "0",
		"fs.protected_hardlinks": "1",
		"fs.protected_symlinks": "1",
		"kernel.yama.ptrace_scope": "1",
		"fs.suid_dumpable": "0",
		"kernel.dmesg_restrict": "1",
		"kernel.kptr_restrict": "1",
		"kernel.randomize_va_space": "2",
	},
	"services": {
		"ssh.service": {
			"state": "running",
			"status": "enabled",
		},
		"auditd.service": {
			"state": "running",
			"status": "enabled",
		},
		"ufw.service": {
			"state": "running",
			"status": "enabled",
		},
		"cron.service": {
			"state": "running",
			"status": "enabled",
		},
		"apport.service": {
			"state": "stopped",
			"status": "disabled",
		},
		"systemd-timesyncd.service": {
			"state": "inactive",
			"status": "masked",
		},
		"chrony.service": {
			"state": "running",
			"status": "enabled",
		},
	},
	"auditd": {
		"config": "max_log_file = 8\nmax_log_file_action = keep_logs\ndisk_full_action = halt\ndisk_error_action = syslog\nspace_left_action = email\nadmin_space_left_action = single\nlog_group = adm",
		"rules": [
			"-a always,exit -F arch=b64 -F path=/etc/sudoers -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/sudoers.d -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S execve -C euid!=uid -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S execve -C euid!=uid -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/log/sudo.log -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/localtime -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -F key=k",
			"-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -F key=k",
			"-a always,exit -F arch=b64 -S sethostname,setdomainname -F key=k",
			"-a always,exit -F arch=b32 -S sethostname,setdomainname -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/issue -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/issue.net -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/hosts -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/hostname -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/networks -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/network -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/netplan -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/usr/bin/su -F perm=x -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/group -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/passwd -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/gshadow -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/shadow -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/security/opasswd -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/nsswitch.conf -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/pam.conf -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/pam.d -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat,chown,fchown,lchown,fchownat,setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat,chown,fchown,lchown,fchownat,setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/run/utmp -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/log/wtmp -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/log/btmp -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/log/lastlog -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/run/faillock -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat,renameat2 -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S unlink,unlinkat,rename,renameat,renameat2 -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/apparmor -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/apparmor.d -F perm=wa -F key=k",
			"-a always,exit -F path=/usr/bin/chcon -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F path=/usr/bin/setfacl -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F path=/usr/bin/chacl -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F path=/usr/sbin/usermod -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S init_module,finit_module,delete_module -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F path=/usr/bin/kmod -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-D",
			"-c",
			"-e 2",
			"-w /etc/networks -p wa -k system-locale",
			"-w /etc/network -p wa -k system-locale",
		],
		"active_rules": [
			"-a always,exit -F arch=b64 -F path=/etc/sudoers -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/sudoers.d -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S execve -C euid!=uid -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S execve -C euid!=uid -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/log/sudo.log -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/localtime -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -F key=k",
			"-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -F key=k",
			"-a always,exit -F arch=b64 -S sethostname,setdomainname -F key=k",
			"-a always,exit -F arch=b32 -S sethostname,setdomainname -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/issue -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/issue.net -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/hosts -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/hostname -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/networks -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/network -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/netplan -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/usr/bin/su -F perm=x -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/group -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/passwd -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/gshadow -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/shadow -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/security/opasswd -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/nsswitch.conf -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/pam.conf -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/pam.d -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat,chown,fchown,lchown,fchownat,setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat,chown,fchown,lchown,fchownat,setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S mount -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/run/utmp -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/log/wtmp -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/log/btmp -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/log/lastlog -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/run/faillock -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat,renameat2 -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S unlink,unlinkat,rename,renameat,renameat2 -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/apparmor -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/apparmor.d -F perm=wa -F key=k",
			"-a always,exit -F path=/usr/bin/chcon -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F path=/usr/bin/setfacl -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F path=/usr/bin/chacl -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F path=/usr/sbin/usermod -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b32 -S init_module,finit_module,delete_module -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F path=/usr/bin/kmod -F perm=x -F auid>=1000 -F auid!=unset -F key=k",
			"-w /etc/networks -p wa -k system-locale",
			"-w /etc/network -p wa -k system-locale",
		],
		"privileged_commands": [
			"/usr/bin/su",
		],
		"log_dir_permissions": {
			"mode": "0750",
		},
		"log_files": [
			{
				"path": "/var/log/audit/audit.log",
				"mode": "0600",
				"owner": "root",
				"group": "adm",
			},
		],
		"config_files": [
			{
				"path": "/etc/audit/auditd.conf",
				"mode": "0640",
				"owner": "root",
				"group": "root",
			},
		],
		"tools": [
			{
				"mode": "0755",
				"owner": "root",
				"group": "root",
				"path": "/usr/sbin/auditctl",
			},
			{
				"mode": "0755",
				"owner": "root",
				"group": "root",
				"path": "/usr/sbin/aureport",
			},
			{
				"mode": "0755",
				"owner": "root",
				"group": "root",
				"path": "/usr/sbin/ausearch",
			},
			{
				"mode": "0755",
				"owner": "root",
				"group": "root",
				"path": "/usr/sbin/autrace",
			},
			{
				"mode": "0755",
				"owner": "root",
				"group": "root",
				"path": "/usr/sbin/auditd",
			},
			{
				"mode": "0755",
				"owner": "root",
				"group": "root",
				"path": "/usr/sbin/augenrules",
			},
		],
	},
	"sudo": {
		"sudoers_content": "Defaults logfile=\"/var/log/sudo.log\"\nDefaults use_pty\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\nDefaults env_reset, timestamp_timeout=15",
	},
	"initial_setup": {
		"motd_exists": true,
		"motd_content": "Authorized uses only. All activity may be monitored.",
		"motd_extra_files": [
			{
				"path": "/etc/motd.d/10-site",
				"content": "Authorized uses only.",
			},
		],
		"issue_exists": true,
		"issue_content": "Authorized uses only. All activity may be monitored.",
		"issue_net_exists": true,
		"issue_net_content": "Authorized uses only. All activity may be monitored.",
		"pam_motd_files": [
			{
				"path": "/run/motd.dynamic",
				"content": "Authorized uses only.",
			},
		],
		"motd_mode": "0644",
		"motd_owner": "root",
		"motd_group": "root",
		"issue_mode": "0644",
		"issue_owner": "root",
		"issue_group": "root",
		"issue_net_mode": "0644",
		"issue_net_owner": "root",
		"issue_net_group": "root",
		"pam_motd_file_permissions": [
			{
				"path": "/etc/motd",
				"mode": "0644",
				"owner": "root",
				"group": "root",
			},
		],
		"gdm_banner_configured": true,
		"gdm_banner_override_allowed": false,
		"gdm_installed": true,
		"gdm_disable_user_list": true,
		"gdm_disable_user_list_override_allowed": false,
		"gdm_idle_delay": 900,
		"gdm_lock_delay": 5,
		"gdm_lock_override_allowed": false,
		"gdm_automount_disabled": true,
		"gdm_automount_open_disabled": true,
		"gdm_automount_override_allowed": false,
		"gdm_autorun_never_enabled": true,
		"gdm_autorun_override_allowed": false,
		"gdm_xdmcp_enabled": false,
		"gdm_wayland_enabled": false,
	},
	"ssh": {
		"sshd_config_raw": "banner /etc/issue.net\nport 22\nallowgroups sshusers\nciphers aes256-gcm@openssh.com,aes256-ctr\nclientaliveinterval 15\nclientalivecountmax 3\ndisableforwarding yes\ngssapiauthentication no\nhostbasedauthentication no\nignorerhosts yes\nlogingracetime 60\nloglevel VERBOSE\nmacs hmac-sha2-512-etm@openssh.com,hmac-sha2-256\nmaxauthtries 4\nmaxstartups 10:30:60\nmaxsessions 10\npermitemptypasswords no\npermitrootlogin no\npermituserenvironment no\nusepam yes\nlistenaddress 192.168.1.14:22\nkexalgorithms curve25519-sha256,sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256",
		"banner_content": "Authorized uses only.",
		"banner_permissions": {
			"mode": "0644",
			"pw_name": "root",
			"gr_name": "root",
		},
		"config_files": [
			{
				"path": "/etc/ssh/sshd_config",
				"mode": "0600",
				"pw_name": "root",
				"gr_name": "root",
			},
		],
		"private_key_permissions": [
			{
				"stat": {
					"path": "/etc/ssh/ssh_host_ed25519_key",
					"mode": "0600",
					"pw_name": "root",
					"gr_name": "root",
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
		"openssh_version": "OpenSSH_9.2p1",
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
				"actual_mode": "0640",
				"actual_owner": "root",
				"actual_group": "root",
			},
			{
				"file": "/etc/shadow-",
				"exists": true,
				"actual_mode": "0640",
				"actual_owner": "root",
				"actual_group": "root",
			},
			{
				"file": "/etc/gshadow",
				"exists": true,
				"actual_mode": "0640",
				"actual_owner": "root",
				"actual_group": "root",
			},
			{
				"file": "/etc/gshadow-",
				"exists": true,
				"actual_mode": "0640",
				"actual_owner": "root",
				"actual_group": "root",
			},
			{
				"file": "/etc/shells",
				"exists": true,
				"actual_mode": "0644",
				"actual_owner": "root",
				"actual_group": "root",
			},
			{
				"file": "/etc/security/opasswd",
				"exists": true,
				"actual_mode": "0600",
				"actual_owner": "root",
				"actual_group": "root",
			},
			{
				"file": "/etc/security/opasswd.old",
				"exists": false,
			},
		],
	},
	"world_writable": {
		"files": [],
	},
	"sticky_bit": {
		"world_writable_without_sticky": [],
	},
	"unowned_files": {
		"files": [],
	},
	"ungrouped_files": {
		"files": [],
	},
	"disabled_filesystem_modules": {
		"modules": [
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
				"module": "jffs2",
				"disabled": true,
				"loaded": false,
			},
			{
				"module": "overlay",
				"disabled": true,
				"loaded": false,
			},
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
				"module": "firewire-core",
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
	"ansible_facts": {
		"ansible_mounts": [
			{
				"mount": "/",
				"fstype": "xfs",
				"options": "rw",
			},
			{
				"mount": "/tmp",
				"fstype": "tmpfs",
				"options": "rw,nodev,nosuid,noexec",
			},
			{
				"mount": "/tmp",
				"fstype": "xfs",
				"options": "rw,nodev,nosuid,noexec",
			},
			{
				"mount": "/dev/shm",
				"fstype": "tmpfs",
				"options": "rw,nodev,nosuid,noexec",
			},
			{
				"mount": "/dev/shm",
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
		],
	},
	"ufw": {
		"status_verbose": "Status: active\nLogging: on (low)\nDefault: deny (incoming), deny (outgoing), deny (routed)\nNew profiles: skip",
	},
	"aide": {
		"dailyaidecheck": {
			"timer_unit_file_state": "enabled",
			"timer_active_state": "active",
			"service_unit_file_state": "static",
		},
		"audit_tool_options": {
			"auditctl": "p+i+n+u+g+s+b+acl+xattrs+sha512",
			"auditd": "p+i+n+u+g+s+b+acl+xattrs+sha512",
			"ausearch": "p+i+n+u+g+s+b+acl+xattrs+sha512",
			"aureport": "p+i+n+u+g+s+b+acl+xattrs+sha512",
			"autrace": "p+i+n+u+g+s+b+acl+xattrs+sha512",
			"augenrules": "p+i+n+u+g+s+b+acl+xattrs+sha512",
		},
	},
	"cron": {
		"crontab_mode": "0600",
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
		"cron_yearly_mode": "0700",
		"cron_yearly_owner": "root",
		"cron_yearly_group": "root",
		"cron_d_mode": "0700",
		"cron_d_owner": "root",
		"cron_d_group": "root",
		"cron_allow_exists": true,
		"cron_allow_mode": "0640",
		"cron_allow_owner": "root",
		"cron_allow_group": "root",
		"cron_deny_exists": false,
		"at_allow_exists": true,
		"at_allow_mode": "0640",
		"at_allow_owner": "root",
		"at_allow_group": "root",
		"at_deny_exists": false,
	},
	"journald": {
		"service_active": true,
		"forward_to_syslog": "yes",
		"storage_mode": "persistent",
		"compress_enabled": "yes",
	},
	"rsyslog": {
		"service_active": true,
		"installed": true,
		"service_enabled": true,
		"file_create_mode": "0640",
		"config_raw": "*.* /var/log/syslog\n*.* action(type=\"omfwd\" target=\"loghost\" StreamDriver=\"gtls\" StreamDriverMode=\"1\")",
	},
	"log_file_permissions": {
		"analysis": [
			{
				"file": "/var/log/syslog",
				"actual_mode": "0640",
				"actual_owner": "syslog",
				"actual_group": "adm",
			},
			{
				"file": "/var/log/apt/history.log",
				"actual_mode": "0644",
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
	"wireless_interfaces": {
		"has_wireless": true,
		"modules": [
			{
				"module": "iwlwifi",
				"disabled": true,
				"loaded": false,
			},
		],
	},
	"disabled_network_modules": {
		"modules": [
			{
				"module": "atm",
				"disabled": true,
				"loaded": false,
			},
			{
				"module": "can",
				"disabled": true,
				"loaded": false,
			},
			{
				"module": "dccp",
				"disabled": true,
				"loaded": false,
			},
			{
				"module": "rds",
				"disabled": true,
				"loaded": false,
			},
			{
				"module": "sctp",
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
	"apt": {
		"config_dump": "APT::Install-Recommends \"0\";\nAPT::Install-Suggests \"0\";",
		"key_files": [
			{
				"path": "/usr/share/keyrings/ubuntu-archive-keyring.gpg",
				"mode": "0644",
				"owner": "root",
				"group": "root",
			},
		],
		"trusted_gpg_d": {
			"mode": "0755",
			"owner": "root",
			"group": "root",
		},
		"auth_conf_d": {
			"mode": "0755",
			"owner": "root",
			"group": "root",
		},
		"auth_conf_files": [
			{
				"path": "/etc/apt/auth.conf.d/x.conf",
				"mode": "0640",
				"owner": "root",
				"group": "root",
			},
		],
		"usr_share_keyrings": {
			"mode": "0755",
			"owner": "root",
			"group": "root",
		},
		"sources_list_d": {
			"mode": "0755",
			"owner": "root",
			"group": "root",
		},
		"sources_list_d_files": [
			{
				"path": "/etc/apt/sources.list.d/ubuntu.sources",
				"mode": "0644",
				"owner": "root",
				"group": "root",
			},
		],
	},
	"pending_updates": [
		"vim",
	],
	"apport": {
		"default_raw": "enabled=0",
	},
	"mta": {
		"non_loopback_listeners": [],
		"inet_interfaces": "loopback-only",
	},
	"timesyncd": {
		"config_raw": "[Time]\nNTP=time.example.com",
	},
	"chronyd": {
		"servers_configured": 0,
		"pools_configured": 2,
		"process_users": [
			"_chrony",
		],
	},
	"profile": "level2_server",
}

# the same host selected at level2_workstation
fixture_compliant_workstation := object.union(fixture_compliant, {"profile": "level2_workstation"})

test_cis_ubuntu_24_04_all_pass_fixture_is_compliant if {
	r := data.cis_ubuntu_24_04.main.compliance_report with input as fixture_compliant
	r.compliant == true
	count(r.violations) == 0
	r.total_controls > 0
	r.compliance_percentage == 100
	r.failed_controls == 0
}

test_cis_ubuntu_24_04_level2_workstation_all_pass_fixture_is_compliant if {
	r := data.cis_ubuntu_24_04.main.compliance_report with input as fixture_compliant_workstation
	r.compliant == true
	count(r.violations) == 0
	r.total_controls > 0
	r.compliance_percentage == 100
	r.failed_controls == 0
}

test_cis_ubuntu_2404_all_pass_fixture_is_compliant if {
	r := data.cis_ubuntu_2404.main.compliance_report with input as fixture_compliant
	r.compliant == true
	count(r.violations) == 0
	r.total_controls > 0
	r.compliance_percentage == 100
	r.failed_controls == 0
}

test_cis_ubuntu_2404_level2_workstation_all_pass_fixture_is_compliant if {
	r := data.cis_ubuntu_2404.main.compliance_report with input as fixture_compliant_workstation
	r.compliant == true
	count(r.violations) == 0
	r.total_controls > 0
	r.compliance_percentage == 100
	r.failed_controls == 0
}

test_cis_ubuntu_24_04_timesyncd_all_pass_fixture_is_compliant if {
	r := data.cis_ubuntu_24_04.main.compliance_report with input as fixture_compliant_timesyncd
	r.compliant == true
	count(r.violations) == 0
	r.total_controls > 0
	r.compliance_percentage == 100
	r.failed_controls == 0
}

test_cis_ubuntu_2404_timesyncd_all_pass_fixture_is_compliant if {
	r := data.cis_ubuntu_2404.main.compliance_report with input as fixture_compliant_timesyncd
	r.compliant == true
	count(r.violations) == 0
	r.total_controls > 0
	r.compliance_percentage == 100
	r.failed_controls == 0
}

# a wrong value (/user_group/root_path_entries/0/mode) is reported against recommendation 5.4.2.5
test_cis_ubuntu_24_04_wrong_value_is_not_compliant if {
	r := data.cis_ubuntu_24_04.main.compliance_report with input as json.patch(fixture_compliant, [{"op": "replace", "path": "/user_group/root_path_entries/0/mode", "value": "0777"}])
	r.compliant == false
	some v in r.violations
	startswith(v, "5.4.2.5: ")
}

# a value of the wrong type (/pam/tmout_readonly) is reported against recommendation 5.4.3.2
test_cis_ubuntu_24_04_wrong_type_is_not_compliant if {
	r := data.cis_ubuntu_24_04.main.compliance_report with input as json.patch(fixture_compliant, [{"op": "replace", "path": "/pam/tmout_readonly", "value": "true"}])
	r.compliant == false
	some v in r.violations
	startswith(v, "5.4.3.2: ")
}

# a password warning period of "0" sent as text (/user_group/shadow_entries/0/warn_days) is reported against recommendation 5.4.1.3
test_cis_ubuntu_24_04_warn_days_text_is_not_compliant if {
	r := data.cis_ubuntu_24_04.main.compliance_report with input as json.patch(fixture_compliant, [{"op": "replace", "path": "/user_group/shadow_entries/0/warn_days", "value": "0"}])
	r.compliant == false
	some v in r.violations
	startswith(v, "5.4.1.3: ")
}

# a missing section (/pam) is reported against recommendation 5.2.7
test_cis_ubuntu_24_04_missing_is_not_compliant if {
	r := data.cis_ubuntu_24_04.main.compliance_report with input as json.remove(fixture_compliant, ["/pam"])
	r.compliant == false
	some v in r.violations
	startswith(v, "5.2.7: ")
}
