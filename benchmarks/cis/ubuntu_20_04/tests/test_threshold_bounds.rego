package cis_ubuntu_20_04.threshold_bounds_test

import rego.v1

# Bounds of the numeric and value checks, as read from the publisher's benchmark text (2026-12): for each
# setting a compliant value passes, the boundary passes, a value that switches the control off fails, a
# the plain text of a compliant number passes, any other text fails, and a missing fact fails.

has(msgs, prefix) if {
	some m in msgs
	startswith(m, prefix)
}

# ---------------------------------------------------------------- PAM
pam_good := data.cis_ubuntu_20_04.pam_test.good_pam

pam_v(over) := v if {
	v := data.cis_ubuntu_20_04.pam.violations with input as {"pam": object.union(pam_good, over)}
}

pam_without(key) := v if {
	v := data.cis_ubuntu_20_04.pam.violations with input as {"pam": object.remove(pam_good, [key])}
}

pam_ok(over) if count(pam_v(over)) == 0

test_thr_pam_fixture_passes if pam_ok({})

test_thr_faillock_deny_one_to_five if {
	every n in [1, 3, 5] {
		pam_ok({"faillock_deny": n})
	}
	every n in [0, -1, 6, 100] {
		has(pam_v({"faillock_deny": n}), "CIS 5.4.2: Account lockout threshold")
	}
	count(pam_v({"faillock_deny": "3"})) == 0
	has(pam_v({"faillock_deny": " 3"}), "CIS 5.4.2: evidence missing")
	has(pam_without("faillock_deny"), "CIS 5.4.2: evidence missing")
}

test_thr_faillock_unlock_time_zero_or_900_and_up if {
	every n in [0, 900, 1800] {
		pam_ok({"faillock_unlock_time": n})
	}
	every n in [1, 899, -1, -900] {
		has(pam_v({"faillock_unlock_time": n}), "CIS 5.4.2: Account unlock time")
	}
	count(pam_v({"faillock_unlock_time": "900"})) == 0
	has(pam_v({"faillock_unlock_time": " 900"}), "CIS 5.4.2: evidence missing")
	has(pam_without("faillock_unlock_time"), "CIS 5.4.2: evidence missing")
}

test_thr_password_history_24_or_more if {
	every n in [24, 30] {
		pam_ok({"remember_count": n})
	}
	every n in [23, 5, 0, -1] {
		has(pam_v({"remember_count": n}), "CIS 5.4.3: Password history remembers only")
	}
	count(pam_v({"remember_count": "24"})) == 0
	has(pam_v({"remember_count": " 24"}), "CIS 5.4.3: evidence missing")
	has(pam_without("remember_count"), "CIS 5.4.3: evidence missing")
}

test_thr_pass_max_days_one_to_365 if {
	every n in [1, 90, 365] {
		pam_ok({"pass_max_days": n})
	}
	every n in [0, -1, 366, 99999] {
		has(pam_v({"pass_max_days": n}), "CIS 5.5.2: PASS_MAX_DAYS is")
	}
	count(pam_v({"pass_max_days": "365"})) == 0
	has(pam_v({"pass_max_days": " 365"}), "CIS 5.5.2: evidence missing")
	has(pam_without("pass_max_days"), "CIS 5.5.2: evidence missing")
}

test_thr_pass_min_days_one_or_more if {
	every n in [1, 7] {
		pam_ok({"pass_min_days": n})
	}
	every n in [0, -1] {
		has(pam_v({"pass_min_days": n}), "CIS 5.5.1: PASS_MIN_DAYS is")
	}
	count(pam_v({"pass_min_days": "1"})) == 0
	has(pam_v({"pass_min_days": " 1"}), "CIS 5.5.1: evidence missing")
	has(pam_without("pass_min_days"), "CIS 5.5.1: evidence missing")
}

test_thr_pass_warn_age_seven_or_more if {
	every n in [7, 14] {
		pam_ok({"pass_warn_age": n})
	}
	every n in [6, 0, -1] {
		has(pam_v({"pass_warn_age": n}), "CIS 5.5.3: PASS_WARN_AGE is")
	}
	count(pam_v({"pass_warn_age": "7"})) == 0
	has(pam_v({"pass_warn_age": " 7"}), "CIS 5.5.3: evidence missing")
	has(pam_without("pass_warn_age"), "CIS 5.5.3: evidence missing")
}

test_thr_inactive_zero_to_45 if {
	every n in [0, 30, 45] {
		pam_ok({"inactive_days": n})
	}
	every n in [46, 90, -1] {
		has(pam_v({"inactive_days": n}), "CIS 5.5.4: INACTIVE is")
	}
	count(pam_v({"inactive_days": "30"})) == 0
	has(pam_v({"inactive_days": " 30"}), "CIS 5.5.4: evidence missing")
	has(pam_without("inactive_days"), "CIS 5.5.4: evidence missing")
}

test_thr_tmout_one_to_900 if {
	every n in [1, 600, 900] {
		pam_ok({"tmout_value": n})
	}
	every n in [0, -1, 901, 3600] {
		has(pam_v({"tmout_value": n}), "CIS 5.5.x: TMOUT is")
	}
	count(pam_v({"tmout_value": "900"})) == 0
	has(pam_v({"tmout_value": " 900"}), "CIS 5.5.x: evidence missing")
	has(pam_without("tmout_value"), "CIS 5.5.x: evidence missing")
}

test_thr_minlen_14_or_more if {
	every n in ["14", "20"] {
		pam_ok({"pwquality_conf_raw": sprintf("minlen = %s\nminclass = 4\n", [n])})
	}
	every n in ["13", "0", "-1", "long"] {
		has(pam_v({"pwquality_conf_raw": sprintf("minlen = %s\nminclass = 4\n", [n])}), "CIS 5.4.1.1:")
	}
	has(pam_v({"pwquality_conf_raw": "minclass = 4\n"}), "CIS 5.4.1.1:")
}

test_thr_complexity_must_require_something if {
	every c in ["minclass = 4", "minclass = 2", "dcredit = -1", "ocredit = -2", "dcredit = 0\nucredit = -1"] {
		pam_ok({"pwquality_conf_raw": sprintf("minlen = 14\n%s\n", [c])})
	}

	# set, but to a value that requires nothing
	every c in ["minclass = 0", "minclass = 1", "dcredit = 0", "# minclass = 4", ""] {
		has(pam_v({"pwquality_conf_raw": sprintf("minlen = 14\n%s\n", [c])}), "CIS 5.4.1.2: Password complexity not configured")
	}
}

test_thr_complexity_credit_above_zero_fails if {
	every name in ["dcredit", "ucredit", "lcredit", "ocredit"] {
		has(pam_v({"pwquality_conf_raw": sprintf("minlen = 14\nminclass = 4\n%s = 1\n", [name])}), sprintf("CIS 5.4.1.2: pwquality %s is 1", [name]))
	}
	pam_ok({"pwquality_conf_raw": "minlen = 14\nminclass = 4\ndcredit = 0\n"})
}

test_thr_complexity_text_value_fails if {
	has(pam_v({"pwquality_conf_raw": "minlen = 14\nminclass = four\n"}), "CIS 5.4.1.2: pwquality minclass is not a whole number")
	has(pam_v({"pwquality_conf_raw": "minlen = 14\nminclass = 4\ndcredit = yes\n"}), "CIS 5.4.1.2: pwquality dcredit is not a whole number")
}

# ---------------------------------------------------------------- SSH
ssh_good := {"ssh": data.cis_ubuntu_20_04.ssh_test.good_ssh}

ssh_conf := ssh_good.ssh.sshd_config_raw

# the fixture with one line replaced
ssh_v(old, new) := v if {
	v := data.cis_ubuntu_20_04.ssh.violations with input as object.union(ssh_good, {"ssh": {"sshd_config_raw": replace(ssh_conf, old, new)}})
}

# the fixture with one line put first (sshd takes the first occurrence)
ssh_first(line) := v if {
	v := data.cis_ubuntu_20_04.ssh.violations with input as object.union(ssh_good, {"ssh": {"sshd_config_raw": concat("\n", [line, ssh_conf])}})
}

test_thr_ssh_fixture_passes if count(ssh_v("no such line", "")) == 0

test_thr_ssh_maxstartups_10_30_60_or_tighter if {
	every v in ["10:30:60", "5:20:30", "1:1:1", "10"] {
		count(ssh_v("MaxStartups 10:30:60", sprintf("MaxStartups %s", [v]))) == 0
	}
	every v in ["10:30:100", "11:30:60", "10:31:60", "10:30:61", "100:100:200", "11"] {
		has(ssh_v("MaxStartups 10:30:60", sprintf("MaxStartups %s", [v])), "CIS 5.2.16: SSH MaxStartups is")
	}
	every v in ["many", "-1:30:60", "10:30", "10:30:60:90"] {
		has(ssh_v("MaxStartups 10:30:60", sprintf("MaxStartups %s", [v])), "CIS 5.2.16: SSH MaxStartups is")
	}
	has(ssh_v("MaxStartups 10:30:60", "#MaxStartups 10:30:60"), "CIS 5.2.16: SSH MaxStartups is not configured")
}

test_thr_ssh_client_alive_interval_above_zero if {
	every v in ["1", "300", "5m"] {
		count(ssh_v("ClientAliveInterval 300", sprintf("ClientAliveInterval %s", [v]))) == 0
	}
	every v in ["0", "-1", "often"] {
		has(ssh_v("ClientAliveInterval 300", sprintf("ClientAliveInterval %s", [v])), "CIS 5.2.19: SSH ClientAliveInterval is")
	}
	has(ssh_v("ClientAliveInterval 300", "#ClientAliveInterval 300"), "CIS 5.2.19: SSH ClientAliveInterval is not configured")
}

test_thr_ssh_client_alive_count_above_zero if {
	every v in ["1", "3"] {
		count(ssh_v("ClientAliveCountMax 3", sprintf("ClientAliveCountMax %s", [v]))) == 0
	}
	every v in ["0", "-1", "three"] {
		has(ssh_v("ClientAliveCountMax 3", sprintf("ClientAliveCountMax %s", [v])), "CIS 5.2.19: SSH ClientAliveCountMax is")
	}
	has(ssh_v("ClientAliveCountMax 3", "#ClientAliveCountMax 3"), "CIS 5.2.19: SSH ClientAliveCountMax is not configured")
}

test_thr_ssh_root_login_only_no_passes if {
	every v in ["yes", "prohibit-password", "without-password", "forced-commands-only"] {
		has(ssh_v("PermitRootLogin no", sprintf("PermitRootLogin %s", [v])), "CIS 5.2.7:")
	}
	has(ssh_v("PermitRootLogin no", "#PermitRootLogin no"), "CIS 5.2.7:")
}

test_thr_ssh_banner_must_be_a_path if {
	has(ssh_v("Banner /etc/issue.net", "Banner none"), "CIS 5.2.14:")
	has(ssh_v("Banner /etc/issue.net", "Banner issue.net"), "CIS 5.2.14: SSH Banner is issue.net")
	has(ssh_v("Banner /etc/issue.net", "#Banner /etc/issue.net"), "CIS 5.2.14:")
}

test_thr_ssh_login_grace_time_one_to_60 if {
	every v in ["1", "60", "1m"] {
		count(ssh_first(sprintf("LoginGraceTime %s", [v]))) == 0
	}
	every v in ["0", "61", "2m", "-1", "soon"] {
		has(ssh_first(sprintf("LoginGraceTime %s", [v])), "CIS 5.2.18:")
	}
}

test_thr_ssh_max_auth_tries_and_sessions if {
	every v in ["1", "4"] {
		count(ssh_first(sprintf("MaxAuthTries %s", [v]))) == 0
	}
	every v in ["5", "6", "-1", "few"] {
		has(ssh_first(sprintf("MaxAuthTries %s", [v])), "CIS 5.2.15:")
	}
	count(ssh_first("MaxSessions 10")) == 0
	every v in ["11", "-1", "many"] {
		has(ssh_first(sprintf("MaxSessions %s", [v])), "CIS 5.2.17:")
	}
}

test_thr_ssh_weak_mac_and_cipher_names if {
	every m in ["hmac-md5-etm@openssh.com", "hmac-sha1-96-etm@openssh.com", "umac-64-etm@openssh.com", "umac-128-etm@openssh.com"] {
		has(ssh_first(sprintf("MACs hmac-sha2-512,%s", [m])), "CIS 5.2.21:")
	}
	has(ssh_first("Ciphers aes256-ctr,rijndael-cbc@lysator.liu.se"), "CIS 5.2.20:")
	count(ssh_first("MACs hmac-sha2-512,hmac-sha2-256")) == 0
}

# ---------------------------------------------------------------- sudo
sudo_good := data.cis_ubuntu_20_04.sudo_test.good

sudo_v(t) := v if {
	v := data.cis_ubuntu_20_04.sudo.violations with input as object.union(sudo_good, {"sudo": {"timestamp_timeout": t}})
}

test_thr_sudo_timeout_zero_to_15 if {
	every t in [0, 0.5, 5, 15, "0", "15"] {
		count(sudo_v(t)) == 0
	}
	every t in [-1, -0.5, 15.5, 16, 60] {
		has(sudo_v(t), "CIS 5.3.6: sudo timestamp_timeout is")
	}
	every t in ["015", "15.0", " 5", "", null, true] {
		has(sudo_v(t), "CIS 5.3.6: evidence missing")
	}
}

# ---------------------------------------------------------------- GDM
gdm_good := object.union(data.cis_ubuntu_20_04.initial_setup_test.good, {"initial_setup": {
	"gdm_installed": true, "gui_required": true, "server_environment": false,
	"gdm_banner_configured": true, "gdm_screen_lock_enabled": true,
	"gdm_idle_delay": 900, "gdm_lock_delay": 5,
}})

gdm_v(over) := v if {
	v := data.cis_ubuntu_20_04.initial_setup.violations with input as object.union(gdm_good, {"initial_setup": over})
}

gdm_without(key) := v if {
	v := data.cis_ubuntu_20_04.initial_setup.violations with input as json.remove(gdm_good, [sprintf("/initial_setup/%s", [key])])
}

test_thr_gdm_fixture_passes if count(gdm_v({})) == 0

test_thr_gdm_idle_delay_one_to_900 if {
	every n in [1, 300, 900] {
		count(gdm_v({"gdm_idle_delay": n})) == 0
	}
	every n in [0, -1, 901, 3600] {
		has(gdm_v({"gdm_idle_delay": n}), "CIS 1.8.4: GDM idle delay is")
	}
	count(gdm_v({"gdm_idle_delay": "900"})) == 0
	has(gdm_v({"gdm_idle_delay": " 900"}), "CIS 1.8.4: evidence missing — initial_setup.gdm_idle_delay")
	has(gdm_without("gdm_idle_delay"), "CIS 1.8.4: evidence missing — initial_setup.gdm_idle_delay")
}

test_thr_gdm_lock_delay_zero_to_five if {
	every n in [0, 1, 5] {
		count(gdm_v({"gdm_lock_delay": n})) == 0
	}
	every n in [6, 60, -1] {
		has(gdm_v({"gdm_lock_delay": n}), "CIS 1.8.4: GDM lock delay is")
	}
	count(gdm_v({"gdm_lock_delay": "5"})) == 0
	every v in ["05", true] {
		has(gdm_v({"gdm_lock_delay": v}), "CIS 1.8.4: evidence missing — initial_setup.gdm_lock_delay is not a number")
	}
	has(gdm_v({"gdm_lock_delay": null}), "CIS 1.8.4: evidence missing — initial_setup.gdm_lock_delay not collected")
	has(gdm_without("gdm_lock_delay"), "CIS 1.8.4: evidence missing — initial_setup.gdm_lock_delay not collected")
}

# no desktop, no lock delay to read
test_thr_gdm_lock_delay_not_asked_without_gdm if {
	v := data.cis_ubuntu_20_04.initial_setup.violations with input as json.remove(
		object.union(gdm_good, {"initial_setup": {"gdm_installed": false, "gui_required": false}}),
		["/initial_setup/gdm_lock_delay"],
	)
	not has(v, "CIS 1.8.4:")
}

# ---------------------------------------------------------------- cron.allow and at.allow
cron_good := data.cis_ubuntu_20_04.cron_test.good

cron_v(over) := v if {
	v := data.cis_ubuntu_20_04.cron.violations with input as object.union(cron_good, {"cron": over})
}

cron_without(key) := v if {
	v := data.cis_ubuntu_20_04.cron.violations with input as json.remove(cron_good, [sprintf("/cron/%s", [key])])
}

test_thr_cron_allow_files_0640_or_tighter if {
	every key in ["cron_allow_mode", "at_allow_mode"] {
		every m in ["0640", "640", "0600", "0400", "0o640"] {
			count(cron_v({key: m})) == 0
		}
		every m in ["0644", "0660", "0641", "0750", "rw-r-----", true] {
			count(cron_v({key: m})) > 0
		}
		count(cron_without(key)) > 0
	}
}

# ---------------------------------------------------------------- auditd
aud_good := data.cis_ubuntu_20_04.auditd_test.good

aud_conf(text) := v if {
	v := data.cis_ubuntu_20_04.auditd.config_violations with input as object.union(aud_good, {"auditd": {"config": text}})
}

aud_grub(text) := v if {
	v := data.cis_ubuntu_20_04.auditd.config_violations with input as object.union(aud_good, {"bootloader": {"grub_config": text}})
}

aud_base := "max_log_file = 8\nmax_log_file_action = keep_logs\nspace_left_action = email\nadmin_space_left_action = halt\n"

test_thr_auditd_fixture_passes if {
	count(aud_conf(aud_base)) == 0
	count(aud_conf(replace(aud_base, " = ", "="))) == 0
}

test_thr_auditd_max_log_file_is_a_number if {
	count(aud_conf(replace(aud_base, "max_log_file = 8", "max_log_file = 32"))) == 0
	every v in ["big", "-1", "8MB"] {
		has(aud_conf(replace(aud_base, "max_log_file = 8", sprintf("max_log_file = %s", [v]))), "CIS 4.1.2.1: max_log_file is")
	}

	# max_log_file_action is another key: it does not answer for max_log_file
	has(aud_conf(replace(aud_base, "max_log_file = 8\n", "")), "CIS 4.1.2.1: max_log_file not configured")
	has(aud_conf(replace(aud_base, "max_log_file = 8", "# max_log_file = 8")), "CIS 4.1.2.1: max_log_file not configured")
}

test_thr_auditd_max_log_file_action_keep_logs_only if {
	count(aud_conf(replace(aud_base, "keep_logs", "KEEP_LOGS"))) == 0
	every v in ["rotate", "suspend", "syslog", "delete", "ignore"] {
		has(aud_conf(replace(aud_base, "keep_logs", v)), "CIS 4.1.2.2:")
		has(aud_conf(replace(aud_base, "max_log_file_action = keep_logs", sprintf("max_log_file_action=%s", [v]))), "CIS 4.1.2.2:")
	}
	has(aud_conf(replace(aud_base, "max_log_file_action = keep_logs\n", "")), "CIS 4.1.2.2: max_log_file_action not configured")
	has(aud_conf(replace(aud_base, "max_log_file_action = keep_logs", "# max_log_file_action = keep_logs")), "CIS 4.1.2.2: max_log_file_action not configured")
}

test_thr_auditd_space_left_actions if {
	every v in ["email", "exec", "single", "halt"] {
		count(aud_conf(replace(aud_base, "space_left_action = email", sprintf("space_left_action = %s", [v])))) == 0
	}
	every v in ["ignore", "syslog", "rotate", "suspend"] {
		has(aud_conf(replace(aud_base, "space_left_action = email", sprintf("space_left_action = %s", [v]))), "CIS 4.1.2.3: space_left_action")
	}
	has(aud_conf(replace(aud_base, "space_left_action = email", "# space_left_action = email")), "CIS 4.1.2.3: space_left_action")
	count(aud_conf(replace(aud_base, "admin_space_left_action = halt", "admin_space_left_action = single"))) == 0
	every v in ["email", "suspend", "ignore"] {
		has(aud_conf(replace(aud_base, "admin_space_left_action = halt", sprintf("admin_space_left_action = %s", [v]))), "CIS 4.1.2.3: admin_space_left_action")
	}
	has(aud_conf(replace(aud_base, "admin_space_left_action = halt", "# admin_space_left_action = halt")), "CIS 4.1.2.3: admin_space_left_action")
}

test_thr_auditd_boot_parameters if {
	every text in [
		"linux /vmlinuz audit=1 audit_backlog_limit=8192",
		"linux /vmlinuz ro audit_backlog_limit=16384 audit=1 quiet",
		"GRUB_CMDLINE_LINUX=\"audit=1 audit_backlog_limit=8192\"",
	] {
		count(aud_grub(text)) == 0
	}
	every text in [
		"linux /vmlinuz audit=0 audit_backlog_limit=8192",
		"linux /vmlinuz audit=10 audit_backlog_limit=8192",
		"linux /vmlinuz audit_backlog_limit=8192",
		"# audit=1\nlinux /vmlinuz audit_backlog_limit=8192",
	] {
		has(aud_grub(text), "CIS 4.1.1.3:")
	}
	every text in [
		"linux /vmlinuz audit=1 audit_backlog_limit=64",
		"linux /vmlinuz audit=1 audit_backlog_limit=0",
		"linux /vmlinuz audit=1 audit_backlog_limit=-1",
		"linux /vmlinuz audit=1 audit_backlog_limit=large",
		"linux /vmlinuz audit=1 audit_backlog_limit=",
		"linux /vmlinuz audit=1",
		"# audit_backlog_limit=8192\nlinux /vmlinuz audit=1",
	] {
		has(aud_grub(text), "CIS 4.1.1.4:")
	}
}
