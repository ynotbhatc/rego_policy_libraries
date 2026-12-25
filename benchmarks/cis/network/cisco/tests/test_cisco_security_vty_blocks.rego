package cis.network.cisco_vty_test

import rego.v1

# Validation 2026-12-25: the vty checks read every `line vty` block, and exec-timeout must be above zero and at
# most 10 minutes.

_c := data.cis.network.cisco

_good_block := ["transport input ssh", "exec-timeout 10 0", "access-class 10 in"]

_in(vty) := {"cisco_config": ["line vty 0 4"], "vty_config": vty}

test_vty_every_block_with_the_settings_passes if {
	vty := array.concat(array.concat(["line vty 0 4"], _good_block), array.concat(["line vty 5 15"], _good_block))
	_c.vty_transport_ssh_only with input as _in(vty)
	_c.vty_exec_timeout_configured with input as _in(vty)
	_c.vty_access_list_configured with input as _in(vty)
	_c.vty_transport_ssh_only with input as _in(_good_block)
}

test_vty_finding_example_fails if {
	vty := ["transport input telnet", "exec-timeout 1000 0", "transport input ssh"]
	not _c.vty_transport_ssh_only with input as _in(vty)
	not _c.vty_exec_timeout_configured with input as _in(vty)
}

test_vty_telnet_in_one_block_fails if {
	vty := ["line vty 0 4", "transport input telnet", "line vty 5 15", "transport input ssh"]
	not _c.vty_transport_ssh_only with input as _in(vty)
}

test_vty_exec_timeout_limits if {
	every ok in ["exec-timeout 10 0", "exec-timeout 9 59", "exec-timeout 0 30", "exec-timeout 5"] {
		_c.vty_exec_timeout_configured with input as _in([ok])
	}
	every bad in ["exec-timeout 0 0", "exec-timeout 10 1", "exec-timeout 1000 0", "no exec-timeout", "exec-timeout x"] {
		not _c.vty_exec_timeout_configured with input as _in([bad])
	}
	not _c.vty_exec_timeout_configured with input as _in(["transport input ssh"])
}

test_vty_access_class_in_every_block if {
	vty := ["line vty 0 4", "access-class 10 in", "line vty 5 15", "exec-timeout 5 0"]
	not _c.vty_access_list_configured with input as _in(vty)
	not _c.vty_access_list_configured with input as _in(["access-class 10 out"])
}

test_vty_unreadable_evidence_fails if {
	every bad in [[true], "transport input ssh", null] {
		not _c.vty_transport_ssh_only with input as _in(bad)
		not _c.vty_exec_timeout_configured with input as _in(bad)
	}
}
