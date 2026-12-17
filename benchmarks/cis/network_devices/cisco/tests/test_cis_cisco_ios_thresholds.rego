package cis_cisco_ios_test

import rego.v1

# Issue #437: exec-timeout is read as `exec-timeout <minutes> [seconds]` and held to 10 minutes
# (CIS Cisco IOS XE 17.x v2.2.2 recommendations 1.2.7 console and 1.2.8 vty), and the rules that carry a
# v2.2.2 recommendation id apply that recommendation's value.

vty_msg := "1.2.8: vty exec-timeout must be 10 minutes or less on every vty line (no line, 'no exec-timeout' or '0 0' fails)"

con_msg := "1.2.7: console exec-timeout must be 10 minutes or less (no line, 'no exec-timeout' or '0 0' fails)"

thr_vty(lines) := _v(json.patch(good_input, [{"op": "replace", "path": "/vty_config", "value": array.concat(["transport input ssh", "logging synchronous", "access-class 10 in"], lines)}]))

thr_con(lines) := _v(json.patch(good_input, [{"op": "replace", "path": "/console_config", "value": array.concat(["logging synchronous"], lines)}]))

thr_line(i, line) := _v(json.patch(good_input, [{"op": "replace", "path": sprintf("/cisco_config/%d", [i]), "value": line}]))

thr_within := ["exec-timeout 10 0", "exec-timeout 10", "exec-timeout 9 59", "exec-timeout 5 0", "exec-timeout 0 1", "exec-timeout 0 30", " exec-timeout 10 0 "]

thr_over := [
	"exec-timeout 10 1",
	"exec-timeout 11 0",
	"exec-timeout 11",
	"exec-timeout 30 0",
	"exec-timeout 9 61",
	"exec-timeout 35791 0",
	"exec-timeout 0 0",
	"exec-timeout 0",
	"no exec-timeout",
	"exec-timeout",
	"exec-timeout ten 0",
	"exec-timeout true",
	"exec-timeout -5 0",
	"exec-timeout 5 0 0",
	"exec-timeout 5.5 0",
]

test_exec_timeout_at_or_under_ten_minutes_passes if {
	every l in thr_within {
		thr_vty([l]) == []
		thr_con([l]) == []
	}
}

test_exec_timeout_over_ten_minutes_never_or_unreadable_fails if {
	every l in thr_over {
		thr_vty([l]) == [vty_msg]
		thr_con([l]) == [con_msg]
	}
}

test_exec_timeout_missing_line_fails if {
	thr_vty([]) == [vty_msg]
	thr_con([]) == [con_msg]
}

test_exec_timeout_line_that_is_not_text_fails if {
	every bad in [true, null, 10, ["exec-timeout 10 0"], {"exec-timeout": "10 0"}] {
		thr_vty([bad]) == [vty_msg]
		thr_con([bad]) == [con_msg]
	}
}

# every vty block is held to the limit: one good line does not cover a bad one
test_exec_timeout_every_vty_line_must_comply if {
	thr_vty(["exec-timeout 10 0", "exec-timeout 5 0"]) == []
	thr_vty(["exec-timeout 10 0", "exec-timeout 30 0"]) == [vty_msg]
	thr_vty(["exec-timeout 10 0", "exec-timeout 0 0"]) == [vty_msg]
	thr_vty(["exec-timeout 10 0", "no exec-timeout"]) == [vty_msg]
}

test_exec_timeout_section_missing_or_wrong_type_fails if {
	vty_msg in _v(json.remove(good_input, ["/vty_config"]))
	con_msg in _v(json.remove(good_input, ["/console_config"]))
	every bad in ["exec-timeout 10 0", true, null, 10, {}] {
		vty_msg in _v(json.patch(good_input, [{"op": "replace", "path": "/vty_config", "value": bad}]))
		con_msg in _v(json.patch(good_input, [{"op": "replace", "path": "/console_config", "value": bad}]))
	}
}

# ── rules that now carry a v2.2.2 id apply that recommendation's value ──

test_aaa_accounting_commands_must_be_level_15 if {
	msg := "1.1.6: aaa accounting commands 15 must be explicitly configured"
	good_input.cisco_config[4] == "aaa accounting commands 15 default start-stop group tacacs+"
	thr_line(4, "aaa accounting commands 1 default start-stop group tacacs+") == [msg]
	thr_line(4, "aaa accounting commands 150 default start-stop group tacacs+") == [msg]
	thr_line(4, "aaa accounting commands true default start-stop group tacacs+") == [msg]
}

test_logging_trap_must_be_informational if {
	msg := "2.2.5: logging trap must be set to informational"
	good_input.cisco_config[19] == "logging trap informational"
	thr_line(19, "logging trap 6") == []
	every level in ["warnings", "notifications", "errors", "critical", "alerts", "emergencies", "debugging", "true", ""] {
		thr_line(19, sprintf("logging trap %s", [level])) == [msg]
	}
}

test_every_ntp_server_needs_a_key if {
	msg := "2.3.1.4: every ntp server must be configured with a key"
	good_input.cisco_config[25] == "ntp server 192.0.2.30 key 1"
	thr_line(25, "ntp server 192.0.2.30") == [msg]
	thr_line(25, "ntp server keyhost.example.com") == [msg]
	with_second := json.patch(good_input, [{"op": "add", "path": "/cisco_config/-", "value": "ntp server 192.0.2.31"}])
	_v(with_second) == [msg]
	with_keyed := json.patch(good_input, [{"op": "add", "path": "/cisco_config/-", "value": "ntp server 192.0.2.31 key 1 prefer"}])
	_v(with_keyed) == []
}

# ── labels: a v2.2.2 id only where v2.2.2 has a recommendation for the same setting ──

test_labels_on_an_empty_configuration if {
	v := _v({"cisco_config": [], "vty_config": [], "console_config": [], "access_lists": []})
	unmapped := {m | some m in v; startswith(m, "UNMAPPED-CISCO-")}
	count(unmapped) == 14
	ids := [split(m, ":")[0] | some m in v]
	count(ids) == count({i | some i in ids})
	every id in ["1.1.2", "1.1.6", "1.1.7", "1.1.8", "1.1.10", "1.2.2", "1.2.5", "1.2.7", "1.2.8", "1.3.1", "1.3.2", "1.3.3", "1.4.1", "1.4.2", "2.1.1.1.4", "2.1.1.1.5", "2.1.1.2", "2.1.2", "2.1.3", "2.1.4", "2.1.7", "2.2.2", "2.2.3", "2.2.4", "2.2.5", "2.2.6", "2.3.1.1", "2.3.1.2", "2.3.1.3", "2.3.1.4"] {
		id in ids
	}
}
