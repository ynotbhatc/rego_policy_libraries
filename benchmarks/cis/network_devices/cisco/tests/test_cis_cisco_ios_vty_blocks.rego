package cis_cisco_ios_test

import rego.v1

# Validation 2026-12-25: transport, logging synchronous and access-class are judged in every `line vty` block,
# the roll-up counts the 47 checks the module runs, and the enable secret must carry hash type 5, 8 or 9.

_transport_msg := "UNMAPPED-CISCO-1.13: every vty line must accept SSH only (transport input ssh)"

_logsync_msg := "UNMAPPED-CISCO-1.15: logging synchronous must be configured on every vty line"

_acl_msg := "UNMAPPED-CISCO-1.16: an inbound access-class must be configured on every vty line"

_vty_block_msgs := {_transport_msg, _logsync_msg, _acl_msg}

_vty(lines) := {v | some v in _v(json.patch(good_input, [{"op": "replace", "path": "/vty_config", "value": lines}]))}

_block := ["transport input ssh", "exec-timeout 10 0", "logging synchronous", "access-class 10 in"]

test_vty_every_block_with_the_settings_passes if {
	count(_vty(array.concat(array.concat(["line vty 0 4"], _block), array.concat(["line vty 5 15"], _block))) & _vty_block_msgs) == 0
	count(_vty(_block) & _vty_block_msgs) == 0
}

test_vty_telnet_in_one_block_fails_although_another_says_ssh if {
	lines := ["line vty 0 4", "transport input telnet", "exec-timeout 10 0", "logging synchronous", "access-class 10 in", "line vty 5 15", "transport input ssh", "exec-timeout 10 0", "logging synchronous", "access-class 10 in"]
	_vty(lines) & _vty_block_msgs == {_transport_msg}
}

test_vty_transport_that_allows_more_than_ssh_fails if {
	every t in ["transport input all", "transport input ssh telnet", "transport input telnet"] {
		_transport_msg in _vty(["transport input ssh", t, "exec-timeout 10 0", "logging synchronous", "access-class 10 in"])
	}
	_transport_msg in _vty(["exec-timeout 10 0", "logging synchronous", "access-class 10 in"])
}

test_vty_setting_missing_in_one_block_fails if {
	lines := array.concat(array.concat(["line vty 0 4"], _block), ["line vty 5 15", "transport input ssh", "exec-timeout 10 0"])
	_vty(lines) & _vty_block_msgs == {_logsync_msg, _acl_msg}
}

test_vty_outbound_access_class_does_not_count if {
	_acl_msg in _vty(["transport input ssh", "exec-timeout 10 0", "logging synchronous", "access-class 10 out"])
}

test_summary_counts_the_checks_the_module_runs if {
	r := data.cis_cisco_ios.compliance_summary with input as good_input
	r.total_controls == 47
	r.failing_controls == 0
	r.passing_controls == 47
}

test_summary_device_failing_every_check_is_not_partly_compliant if {
	r := data.cis_cisco_ios.compliance_summary with input as {"cisco_config": ["x"]}
	r.failing_controls == 47
	r.passing_controls == 0
	r.compliance_percentage == 0
	r.total_controls == (r.sections.management_plane.total + r.sections.control_plane.total) + r.sections.data_plane.total
}

test_summary_without_the_configuration_fails_every_check if {
	r := data.cis_cisco_ios.compliance_summary with input as {}
	r.failing_controls == r.total_controls
	r.passing_controls == 0
}

_secret_msg := "UNMAPPED-CISCO-1.8: an enable secret of hash type 5, 8 or 9 must be set"

_with_secret(line) := {v | some v in _v(json.patch(good_input, [{"op": "replace", "path": "/cisco_config", "value": array.concat([l | some l in good_input.cisco_config; not startswith(l, "enable secret")], [line])}]))}

test_enable_secret_with_a_strong_hash_type_passes if {
	every line in ["enable secret 9 $9$abc", "enable secret 8 $8$abc", "enable secret 5 $1$abc"] {
		not _secret_msg in _with_secret(line)
	}
}

test_enable_secret_in_clear_text_or_without_type_fails if {
	every line in ["enable secret 0 cleartext", "enable secret cleartext", "enable secret 7 0822455D0A16", "enable password cisco"] {
		_secret_msg in _with_secret(line)
	}
}
