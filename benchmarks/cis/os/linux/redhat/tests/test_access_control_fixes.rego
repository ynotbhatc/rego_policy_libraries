package cis.access_control_test

import rego.v1

# Regression tests for the 2026-10-17 validation pass.

ssh_good := [
	"AllowUsers admin",
	"LogLevel INFO",
	"X11Forwarding no",
	"MaxAuthTries 4",
	"IgnoreRhosts yes",
	"HostbasedAuthentication no",
	"PermitRootLogin no",
	"PermitEmptyPasswords no",
	"PermitUserEnvironment no",
	"ClientAliveInterval 300",
	"ClientAliveCountMax 3",
	"LoginGraceTime 60",
	"Banner /etc/issue.net",
	"UsePAM yes",
	"AllowTcpForwarding no",
	"MaxStartups 10:30:60",
	"MaxSessions 10",
]

fp(mode) := {"mode": mode, "owner": "root", "group": "root"}

good := {
	"services": {"cron": {"enabled": true}},
	"ssh_config": ssh_good,
	"ssh_private_keys": ["/etc/ssh/ssh_host_rsa_key"],
	"ssh_public_keys": ["/etc/ssh/ssh_host_rsa_key.pub"],
	"file_permissions": {
		"/etc/crontab": fp("0600"),
		"/etc/cron.hourly": fp("0700"),
		"/etc/cron.daily": fp("0700"),
		"/etc/cron.weekly": fp("0700"),
		"/etc/cron.monthly": fp("0700"),
		"/etc/ssh/sshd_config": fp("0600"),
		"/etc/ssh/ssh_host_rsa_key": fp("0600"),
		"/etc/ssh/ssh_host_rsa_key.pub": fp("0644"),
	},
}

test_access_control_array_input_compliant if {
	data.cis.access_control.access_control_compliant with input as good
}

test_access_control_string_input_compliant if {
	i := object.union(good, {"ssh_config": concat("\n", ssh_good)})
	data.cis.access_control.access_control_compliant with input as i
}

test_access_control_array_x11_and_loglevel_evaluated if {
	data.cis.access_control.ssh_x11_forwarding_disabled with input as good
	data.cis.access_control.ssh_loglevel_appropriate with input as good
	data.cis.access_control.ssh_pam_enabled with input as good
}

test_access_control_x11_yes_flagged if {
	i := object.union(good, {"ssh_config": ["X11Forwarding yes"]})
	not data.cis.access_control.ssh_x11_forwarding_disabled with input as i
}

test_access_control_crypto_policy_override_flagged if {
	i := object.union(good, {"ssh_config": array.concat(ssh_good, ["Include CRYPTO_POLICY override"])})
	not data.cis.access_control.ssh_crypto_policy_not_overridden with input as i
}

test_access_control_crypto_policy_no_evidence_fails if {
	not data.cis.access_control.ssh_crypto_policy_not_overridden with input as {}
}

test_access_control_empty_private_key_list_fails if {
	i := object.union(good, {"ssh_private_keys": []})
	not data.cis.access_control.ssh_private_key_permissions with input as i
}

test_access_control_max_startups_stub_replaced if {
	i := object.union(good, {"ssh_config": ["MaxStartups 100:100:100"]})
	not data.cis.access_control.ssh_max_startups_configured with input as i
}

test_access_control_max_startups_default_ok if {
	i := object.union(good, {"ssh_config": ["MaxStartups 10:30:60"]})
	data.cis.access_control.ssh_max_startups_configured with input as i
}

test_access_control_stricter_modes_ok if {
	i := object.union(good, {"file_permissions": {"/etc/crontab": fp("0400"), "/etc/ssh/sshd_config": fp("0400")}})
	data.cis.access_control.crontab_permissions with input as i
	data.cis.access_control.sshd_config_permissions with input as i
}

test_access_control_report_populated_on_empty_input if {
	r := data.cis.access_control.access_control_compliance with input as {}
	count(r) == 27
	r.overall_compliant == false
}

# Threshold review of 2026-12-04: values that turn a limit off, and the first-occurrence rule of sshd.
ssh_with(lines) := object.union(good, {"ssh_config": array.concat(lines, ssh_good)})

ssh_without(keyword) := [l | some l in ssh_good; not startswith(l, concat("", [keyword, " "]))]

ssh_set(keyword, value) := object.union(good, {"ssh_config": array.concat(ssh_without(keyword), [sprintf("%s %v", [keyword, value])])})

test_good_fixture_passes_the_ssh_limits if {
	data.cis.access_control.ssh_login_grace_time_limited with input as good
	data.cis.access_control.ssh_idle_timeout_configured with input as good
	data.cis.access_control.ssh_maxauthtries_limited with input as good
	data.cis.access_control.ssh_max_sessions_limited with input as good
	data.cis.access_control.ssh_max_startups_configured with input as good
}

# LoginGraceTime 0 is no limit and ClientAliveCountMax 0 never ends a session; both passed before
test_login_grace_time_zero_fails if {
	not data.cis.access_control.ssh_login_grace_time_limited with input as ssh_set("LoginGraceTime", 0)
	not data.cis.access_control.ssh_login_grace_time_limited with input as ssh_set("LoginGraceTime", 61)
	not data.cis.access_control.ssh_login_grace_time_limited with input as ssh_set("LoginGraceTime", "soon")
	data.cis.access_control.ssh_login_grace_time_limited with input as ssh_set("LoginGraceTime", 1)
	data.cis.access_control.ssh_login_grace_time_limited with input as ssh_set("LoginGraceTime", 60)
}

test_client_alive_count_max_zero_fails if {
	not data.cis.access_control.ssh_idle_timeout_configured with input as ssh_set("ClientAliveCountMax", 0)
	not data.cis.access_control.ssh_idle_timeout_configured with input as ssh_set("ClientAliveCountMax", 4)
	not data.cis.access_control.ssh_idle_timeout_configured with input as ssh_set("ClientAliveInterval", 0)
	data.cis.access_control.ssh_idle_timeout_configured with input as ssh_set("ClientAliveCountMax", 1)
	not data.cis.access_control.ssh_idle_timeout_configured with input as {"ssh_config": ssh_without("ClientAliveCountMax")}
}

# an earlier line decides; a later compliant line passed the rule before
test_first_occurrence_decides if {
	not data.cis.access_control.ssh_maxauthtries_limited with input as ssh_with(["MaxAuthTries 10"])
	not data.cis.access_control.ssh_login_grace_time_limited with input as ssh_with(["LoginGraceTime 0"])
	not data.cis.access_control.ssh_max_sessions_limited with input as ssh_with(["MaxSessions 99"])
	not data.cis.access_control.ssh_max_startups_configured with input as ssh_with(["MaxStartups 100:100:100"])
	not data.cis.access_control.ssh_idle_timeout_configured with input as ssh_with(["ClientAliveCountMax 0"])
	not data.cis.access_control.ssh_root_login_disabled with input as ssh_with(["PermitRootLogin yes"])
	not data.cis.access_control.ssh_x11_forwarding_disabled with input as ssh_with(["X11Forwarding yes"])
}

test_first_occurrence_compliant_passes if {
	i := object.union(good, {"ssh_config": array.concat(ssh_good, ["MaxAuthTries 10", "PermitRootLogin yes"])})
	data.cis.access_control.ssh_maxauthtries_limited with input as i
	data.cis.access_control.ssh_root_login_disabled with input as i
}

# Review of 2026-12-16 (defect 13): sshd reads keywords without regard to case and accepts "Keyword=value".
# A first line written "permitrootlogin yes" or "PermitRootLogin=yes" was not seen, so the later compliant
# line decided and the checks passed.
ssh_review_input := {"ssh_config": "permitrootlogin yes\nPermitRootLogin no\nmaxauthtries 100\nMaxAuthTries 4\nLOGINGRACETIME 0\nLoginGraceTime 60\nmaxstartups 100:100:100\nMaxStartups 10:30:60"}

test_first_occurrence_in_any_case_decides if {
	not data.cis.access_control.ssh_root_login_disabled with input as ssh_review_input
	not data.cis.access_control.ssh_maxauthtries_limited with input as ssh_review_input
	not data.cis.access_control.ssh_login_grace_time_limited with input as ssh_review_input
	not data.cis.access_control.ssh_max_startups_configured with input as ssh_review_input
}

test_first_occurrence_with_equals_decides if {
	not data.cis.access_control.ssh_root_login_disabled with input as {"ssh_config": "PermitRootLogin=yes\nPermitRootLogin no"}
	not data.cis.access_control.ssh_root_login_disabled with input as ssh_with(["PermitRootLogin = yes"])
	not data.cis.access_control.ssh_root_login_disabled with input as ssh_with(["PERMITROOTLOGIN\t=\tyes"])
	not data.cis.access_control.ssh_maxauthtries_limited with input as ssh_with(["MaxAuthTries=10"])
	not data.cis.access_control.ssh_max_startups_configured with input as ssh_with(["MAXSTARTUPS=100:100:100"])
	not data.cis.access_control.ssh_max_sessions_limited with input as ssh_with(["maxsessions = 99"])
	not data.cis.access_control.ssh_idle_timeout_configured with input as ssh_with(["clientalivecountmax=0"])
	not data.cis.access_control.ssh_x11_forwarding_disabled with input as ssh_with(["x11forwarding yes"])
	not data.cis.access_control.ssh_banner_configured with input as ssh_with(["banner=NONE"])
}

# the compliant settings pass in lower case, in upper case and with "="
ssh_good_other_forms := [
	"allowusers admin",
	"LOGLEVEL=INFO",
	"x11forwarding = no",
	"maxauthtries=4",
	"IGNORERHOSTS yes",
	"hostbasedauthentication\tno",
	"permitrootlogin=no",
	"PERMITEMPTYPASSWORDS no",
	"permituserenvironment no",
	"clientaliveinterval = 300",
	"CLIENTALIVECOUNTMAX=3",
	"logingracetime 60",
	"banner=/etc/issue.net",
	"usepam yes",
	"ALLOWTCPFORWARDING no",
	"maxstartups=10:30:60",
	"MAXSESSIONS 10",
]

test_compliant_settings_pass_in_any_case_and_with_equals if {
	i := object.union(good, {"ssh_config": ssh_good_other_forms})
	data.cis.access_control.access_control_compliant with input as i
	j := object.union(good, {"ssh_config": concat("\n", ssh_good_other_forms)})
	data.cis.access_control.access_control_compliant with input as j
}

# a value keeps its case: only the keyword is case-insensitive in this check
test_value_is_not_lower_cased if {
	not data.cis.access_control.ssh_root_login_disabled with input as ssh_set("PermitRootLogin", "NO")
	data.cis.access_control.ssh_root_login_disabled with input as ssh_set("PermitRootLogin", "no")
}

# the first Banner line decides: a later banner file does not undo "Banner none"
test_first_banner_line_decides if {
	not data.cis.access_control.ssh_banner_configured with input as ssh_with(["Banner none"])
	data.cis.access_control.ssh_banner_configured with input as good
}
