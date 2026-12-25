package cis_suse16.all_pass_fixture_test

import rego.v1

# One complete, compliant host for the CIS benchmark of suse 16: every fact the policy set reads, set to a value
# the benchmark accepts, with the profile selected (Level 2 - Server, the widest set of recommendations).
# The facts are the passing inputs of the per-recommendation tests of this directory, merged into one document;
# where two of them are alternatives (one time daemon or the other, one firewall) one alternative is kept.
# scripts/check_bad_input_fails.py finds this object by evaluation and mutates it fact by fact;
# schemas/input/ takes its types from it.

fixture_compliant := {
	"pam": {
		"pass_max_days": 365,
		"pass_warn_age": 7,
		"encrypt_method": "SHA512",
		"inactive_days": 45,
		"tmout": 900,
		"default_umask": "027",
		"profile_d_raw": "umask 027",
		"pam_d_raw": "session optional pam_motd.so motd=/etc/motd\nauth include common-auth",
		"faillock_conf_raw": "deny = 3\nunlock_time = 900\neven_deny_root\nroot_unlock_time = 60",
		"pwquality_conf_raw": "dictcheck = 1\ndifok = 2\nminlen = 14\nminclass = 4\nmaxrepeat = 3\nmaxsequence = 3\nenforce_for_root",
		"system_auth": "password requisite pam_pwhistory.so remember=24 enforce_for_root use_authtok\nauth required pam_unix.so try_first_pass\npassword required pam_unix.so sha512 shadow try_first_pass use_authtok",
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
		"passwd_content": "root:x:0:0:root:/root:/bin/bash\nbin:x:1:1:bin:/bin:/usr/sbin/nologin\nalice:x:1000:100::/home/alice:/bin/bash",
		"group_content": "root:x:0:\nbin:x:1:\nusers:x:100:\nsugroup:x:1001:",
		"root_password_status": "P",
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
				"group": "users",
				"primary_group": "users",
			},
			{
				"user": "alice",
				"path": "/home/alice/.bash_history",
				"mode": "0600",
				"owner": "alice",
				"group": "users",
				"primary_group": "users",
			},
		],
	},
	"attest": {
		"minimum_password_days_reviewed": true,
		"audit_running_and_disk_rules_match": true,
		"suid_sgid_files_reviewed": true,
		"unused_filesystem_modules_reviewed": true,
		"firewalld_loopback_traffic_configured": true,
		"firewalld_loopback_source_traffic_configured": true,
		"firewalld_services_ports_reviewed": true,
		"firewall_default_drop_configured": true,
		"journald_rotation_reviewed": true,
		"journald_file_access_reviewed": true,
		"rsyslog_logging_reviewed": true,
		"rsyslog_remote_host_configured": true,
		"logrotate_reviewed": true,
		"rsyslog_ca_certificates_configured": true,
		"ipv6_status_identified": true,
		"gpg_keys_reviewed": true,
		"repo_gpgcheck_reviewed": true,
		"repositories_reviewed": true,
		"updates_installed": true,
		"no_unconfined_services": true,
		"listening_services_approved": true,
	},
	"packages": {
		"audit": true,
		"crypto-policies-scripts": true,
		"firewalld": true,
		"rsyslog-module-gtls": true,
		"bluez": false,
		"pam": true,
		"autofs": false,
		"avahi": false,
		"kea": false,
		"bind": false,
		"dnsmasq": false,
		"samba": false,
		"openldap2": false,
		"openldap2_6": false,
		"vsftpd": false,
		"dovecot": false,
		"cyrus-imapd": false,
		"nfs-kernel-server": false,
		"cups": false,
		"rpcbind": false,
		"rsync": false,
		"net-snmp": false,
		"telnet-server": false,
		"tftp-server": false,
		"squid": false,
		"apache2": false,
		"nginx": false,
		"xinetd": false,
		"xwayland": false,
		"ftp": false,
		"openldap2_6-client": false,
		"ypbind": false,
		"telnet": false,
		"tftp": false,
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
		"firewalld.service": {
			"state": "running",
			"status": "enabled",
		},
		"systemd-journal-remote.socket": {
			"state": "inactive",
			"status": "not-found",
		},
		"systemd-journal-remote.service": {
			"state": "inactive",
			"status": "not-found",
		},
	},
	"bootloader": {
		"grub_config": "GRUB_CMDLINE_LINUX=\"quiet audit=1\"\nGRUB_CMDLINE_LINUX=\"quiet audit=1 audit_backlog_limit=8192\"",
	},
	"auditd": {
		"config": "max_log_file = 8\nmax_log_file_action = keep_logs\ndisk_full_action = halt\ndisk_error_action = syslog\nspace_left_action = email\nadmin_space_left_action = single\nlog_group = root",
		"rules": [
			"-a always,exit -F arch=b64 -F path=/etc/sudoers -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/sudoers.d -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S execve -C euid!=uid -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/log/sudo.log -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/localtime -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -F key=k",
			"-a always,exit -F arch=b64 -S sethostname,setdomainname -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/issue -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/issue.net -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/hosts -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/hostname -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/NetworkManager -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/usr/bin/su -F perm=x -F key=k",
			"-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/group -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/passwd -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/gshadow -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/shadow -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/security/opasswd -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/pam.d -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat,fchmodat2 -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/run/utmp -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/log/wtmp -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/log/btmp -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/log/lastlog -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/run/faillock -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S unlink,unlinkat -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S rename,renameat,renameat2 -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/selinux -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/usr/share/selinux -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/lib/selinux -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/usr/bin/chcon -F perm=x -F key=k",
			"-a always,exit -F arch=b64 -F path=/usr/bin/setfacl -F perm=x -F key=k",
			"-a always,exit -F arch=b64 -F path=/usr/bin/chacl -F perm=x -F key=k",
			"-a always,exit -F arch=b64 -F path=/usr/sbin/usermod -F perm=x -F key=k",
			"-a always,exit -F arch=b64 -F path=/usr/bin/kmod -F perm=x -F key=k",
			"-a always,exit -F arch=b64 -S init_module,finit_module -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S delete_module -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S create_module,query_module -F auid>=1000 -F auid!=unset -F key=k",
			"-D",
			"-c",
			"-e 2",
			"-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -k mounts",
		],
		"active_rules": [
			"-a always,exit -F arch=b64 -F path=/etc/sudoers -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/sudoers.d -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S execve -C euid!=uid -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/log/sudo.log -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/localtime -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -F key=k",
			"-a always,exit -F arch=b64 -S sethostname,setdomainname -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/issue -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/issue.net -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/hosts -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/hostname -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/NetworkManager -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/usr/bin/su -F perm=x -F key=k",
			"-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/group -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/passwd -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/gshadow -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/shadow -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/security/opasswd -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/pam.d -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat,fchmodat2 -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/run/utmp -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/log/wtmp -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/log/btmp -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/log/lastlog -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/run/faillock -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -S unlink,unlinkat -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S rename,renameat,renameat2 -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -F path=/etc/selinux -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/usr/share/selinux -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/var/lib/selinux -F perm=wa -F key=k",
			"-a always,exit -F arch=b64 -F path=/usr/bin/chcon -F perm=x -F key=k",
			"-a always,exit -F arch=b64 -F path=/usr/bin/setfacl -F perm=x -F key=k",
			"-a always,exit -F arch=b64 -F path=/usr/bin/chacl -F perm=x -F key=k",
			"-a always,exit -F arch=b64 -F path=/usr/sbin/usermod -F perm=x -F key=k",
			"-a always,exit -F arch=b64 -F path=/usr/bin/kmod -F perm=x -F key=k",
			"-a always,exit -F arch=b64 -S init_module,finit_module -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S delete_module -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S create_module,query_module -F auid>=1000 -F auid!=unset -F key=k",
			"-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -k mounts",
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
				"group": "root",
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
				"path": "/etc/audit/auditd.conf",
				"mode": "0640",
				"owner": "root",
				"group": "root",
			},
		],
	},
	"sudo": {
		"sudoers_content": "Defaults logfile=\"/var/log/sudo.log\"\nDefaults use_pty\nroot ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL:ALL) ALL\nDefaults timestamp_timeout=15",
		"installed": true,
	},
	"initial_setup": {
		"motd_exists": true,
		"motd_content": "Authorized uses only. All activity may be monitored.",
		"issue_exists": true,
		"issue_content": "Authorized uses only. All activity may be monitored.",
		"issue_net_exists": true,
		"issue_net_content": "Authorized uses only. All activity may be monitored.",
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
		"global_gpgcheck_enabled": true,
		"repos_without_gpgcheck": [],
		"zypper_solver_only_requires": true,
	},
	"ssh": {
		"sshd_config_raw": "banner /etc/issue.net\nport 22\nallowgroups sshusers\nciphers aes256-gcm@openssh.com,aes256-ctr\nclientaliveinterval 15\nclientalivecountmax 3\ndisableforwarding yes\ngssapiauthentication no\nhostbasedauthentication no\nignorerhosts yes\nlogingracetime 60\nloglevel VERBOSE\nmacs hmac-sha2-512-etm@openssh.com,hmac-sha2-256\nmaxauthtries 4\nmaxstartups 10:30:60\nmaxsessions 10\npermitemptypasswords no\npermitrootlogin no\npermituserenvironment no\nusepam yes\nlistenaddress 192.0.2.10\nkexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256",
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
		"openssh_version": "9.9",
	},
	"boot_security": {
		"grub_password_set": true,
		"grub_password_hashed": true,
		"grub_cfg_mode": "0600",
		"grub_cfg_owner": "root",
		"grub_cfg_group": "root",
		"aide_installed": true,
		"aide_cron_configured": false,
		"aide_timer_configured": true,
		"systemd_coredump_process_size_max": "0",
		"systemd_coredump_storage": "none",
	},
	"crypto_policy": {
		"sysconfig_ssh_raw": "# CRYPTO_POLICY=\nSSHD_OPTS=",
		"current_pol_raw": "hash = SHA2-256 SHA2-384\nsign = RSA-PSS-SHA2-256\nsha1_in_certs = 0\nmac = HMAC-SHA2-256 HMAC-SHA2-512\ncipher = AES-256-GCM AES-256-CBC\ncipher@openssh = AES-256-GCM AES-128-GCM\ncipher = AES-256-GCM CHACHA20-POLY1305\ncipher@openssh = AES-256-GCM",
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
				"module": "firewire-core",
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
	"firewalld": {
		"backend": "nftables",
		"default_zone": "public", "zones": [
			{
				"name": "public",
				"interfaces": [
					"eth0",
				],
				"target": "default",
				"permanent_target": "default",
			},
			{
				"name": "trusted",
				"interfaces": [
					"lo",
				],
				"sources": [],
				"target": "ACCEPT",
				"permanent_target": "ACCEPT",
			},
		],
	},
	"aide": {
		"audit_tool_options": {
			"auditctl": "p+i+n+u+g+s+b+acl+xattrs+sha512",
			"auditd": "p+i+n+u+g+s+b+acl+xattrs+sha512",
			"ausearch": "p+i+n+u+g+s+b+acl+xattrs+sha512",
			"aureport": "p+i+n+u+g+s+b+acl+xattrs+sha512",
			"augenrules": "p+i+n+u+g+s+b+acl+xattrs+sha512",
		},
	},
	"cron": {
		"crond_enabled": true,
		"crond_running": true,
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
	"systemd": {
		"timer_unit_files": [
			{
				"path": "/etc/systemd/system/x.timer",
				"mode": "0644",
				"owner": "root",
				"group": "root",
			},
		],
		"service_unit_files": [
			{
				"path": "/etc/systemd/system/x.service",
				"mode": "0644",
				"owner": "root",
				"group": "root",
			},
		],
		"dropin_dirs": [
			{
				"path": "/etc/systemd/system/x.timer.d",
				"mode": "0750",
				"owner": "root",
				"group": "root",
			},
		],
		"lingering_users": [],
	},
	"journald": {
		"service_active": true,
		"compress_enabled": "yes",
		"storage_mode": "persistent",
		"forward_to_syslog": "yes",
	},
	"rsyslog": {
		"installed": true,
		"service_enabled": true,
		"service_active": true,
		"file_create_mode": "0640",
		"config_raw": "*.* /var/log/messages\n*.* action(type=\"omfwd\" target=\"loghost\" StreamDriver=\"gtls\" StreamDriverMode=\"1\")",
	},
	"log_file_permissions": {
		"analysis": [
			{
				"file": "/var/log/messages",
				"actual_mode": "0640",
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
				"module": "tipc",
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
		],
	},
	"sysctl": {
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
		"net.ipv4.conf.lo.route_localnet": "0",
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
		"fs.suid_dumpable": "0",
		"kernel.dmesg_restrict": "1",
		"kernel.kptr_restrict": "1",
		"kernel.randomize_va_space": "2",
		"kernel.yama.ptrace_scope": "1",
	},
	"sysctl_persisted": {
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
		"net.ipv4.conf.lo.route_localnet": "0",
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
		"fs.suid_dumpable": "0",
		"kernel.dmesg_restrict": "1",
		"kernel.kptr_restrict": "1",
		"kernel.randomize_va_space": "2",
		"kernel.yama.ptrace_scope": "1",
	},
	"pending_updates": [
		"vim",
	],
	"selinux": {
		"installed": true,
		"grub_cmdline": "GRUB_CMDLINE_LINUX=\"quiet security=selinux selinux=1\"",
		"policy": "targeted",
		"mcstrans_installed": false,
		"mode": "enforcing",
		"setroubleshoot_installed": false,
	},
	"mta": {
		"non_loopback_listeners": [],
		"inet_interfaces": "localhost",
	},
	"chronyd": {
		"servers_configured": 0,
		"pools_configured": 2,
		"service_enabled": true,
		"service_active": true,
	},
	"profile": "level2_server",
}

# the same host selected at level2_workstation
fixture_compliant_workstation := object.union(fixture_compliant, {"profile": "level2_workstation"})

test_cis_suse16_all_pass_fixture_is_compliant if {
	r := data.cis_suse16.main.compliance_report with input as fixture_compliant
	r.compliant == true
	count(r.violations) == 0
	r.total_controls > 0
	r.compliance_percentage == 100
	r.failed_controls == 0
}

test_cis_suse16_level2_workstation_all_pass_fixture_is_compliant if {
	r := data.cis_suse16.main.compliance_report with input as fixture_compliant_workstation
	r.compliant == true
	count(r.violations) == 0
	r.total_controls > 0
	r.compliance_percentage == 100
	r.failed_controls == 0
}

# a wrong value (/user_group/root_path_entries/0/mode) is reported against recommendation 5.4.2.5
test_cis_suse16_wrong_value_is_not_compliant if {
	r := data.cis_suse16.main.compliance_report with input as json.patch(fixture_compliant, [{"op": "replace", "path": "/user_group/root_path_entries/0/mode", "value": "0777"}])
	r.compliant == false
	some v in r.violations
	startswith(v, "5.4.2.5: ")
}

# a value of the wrong type (/user_group/shadow_entries/1/locked) is reported against recommendation 5.4.2.8
test_cis_suse16_wrong_type_is_not_compliant if {
	r := data.cis_suse16.main.compliance_report with input as json.patch(fixture_compliant, [{"op": "replace", "path": "/user_group/shadow_entries/1/locked", "value": "true"}])
	r.compliant == false
	some v in r.violations
	startswith(v, "5.4.2.8: ")
}

# a password warning period of "0" sent as text (/user_group/shadow_entries/0/warn_days) is reported against recommendation 5.4.1.3
test_cis_suse16_warn_days_text_is_not_compliant if {
	r := data.cis_suse16.main.compliance_report with input as json.patch(fixture_compliant, [{"op": "replace", "path": "/user_group/shadow_entries/0/warn_days", "value": "0"}])
	r.compliant == false
	some v in r.violations
	startswith(v, "5.4.1.3: ")
}

# a missing section (/pam) is reported against recommendation 1.7.4
test_cis_suse16_missing_is_not_compliant if {
	r := data.cis_suse16.main.compliance_report with input as json.remove(fixture_compliant, ["/pam"])
	r.compliant == false
	some v in r.violations
	startswith(v, "1.7.4: ")
}
