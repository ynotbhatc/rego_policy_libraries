package stig.sles_15_test

import data.stig.sles_15
import data.stig.sles_15.core
import rego.v1

_status(id, inp) := s if {
	some f in core.findings with input as inp
	f.stig_id == id
	s := f.status
}

# 2026-12-25 validation fixes, each tested both ways against the green fixture

test_val_firewalld_enabled_active_ppsm_passes if {
	_status("SLES-15-010220", green_fixture) == "Not_a_Finding"
}

test_val_firewalld_inactive_is_open if {
	_status("SLES-15-010220", json.patch(green_fixture, [{"op": "replace", "path": "/services/firewalld/active", "value": false}])) == "Open"
}

test_val_firewalld_not_enabled_is_open if {
	_status("SLES-15-010220", json.patch(green_fixture, [{"op": "replace", "path": "/services/firewalld/enabled", "value": false}])) == "Open"
}

test_val_firewalld_ppsm_unattested_is_open if {
	_status("SLES-15-010220", json.patch(green_fixture, [{"op": "remove", "path": "/firewall"}])) == "Open"
}

test_val_client_alive_600_passes if {
	_status("SLES-15-010280", green_fixture) == "Not_a_Finding"
}

test_val_client_alive_900_is_open if {
	_status("SLES-15-010280", json.patch(green_fixture, [{"op": "replace", "path": "/sshd_config/ClientAliveInterval", "value": 900}])) == "Open"
}

test_val_permit_root_login_yes_is_open if {
	_status("SLES-15-020040", json.patch(green_fixture, [{"op": "replace", "path": "/sshd_config/PermitRootLogin", "value": "yes"}])) == "Open"
}

test_val_x11_forwarding_yes_is_open if {
	_status("SLES-15-040290", json.patch(green_fixture, [{"op": "replace", "path": "/sshd_config/X11Forwarding", "value": "yes"}])) == "Open"
}

test_val_permit_user_environment_yes_is_open if {
	_status("SLES-15-040440", json.patch(green_fixture, [{"op": "replace", "path": "/sshd_config/PermitUserEnvironment", "value": "yes"}])) == "Open"
}

test_val_permit_empty_and_environment_no_passes if {
	_status("SLES-15-040440", green_fixture) == "Not_a_Finding"
}

test_val_crypto_policy_sha1_is_open if {
	inp := json.patch(green_fixture, [{"op": "add", "path": "/crypto_policy_state/hash/-", "value": "SHA1"}])
	_status("SLES-15-010045", inp) == "Open"
}

test_val_crypto_policy_full_passes if {
	_status("SLES-15-010045", green_fixture) == "Not_a_Finding"
}

test_val_subset_pass_is_not_compliant if {
	r := data.stig.sles_15.main.compliance_report with input as green_fixture
	r.failed_controls == 0
	r.compliant == false
	r.standard_total == 220
}

test_val_telnet_server_with_arch_is_open if {
	_status("SLES-15-010180", json.patch(green_fixture, [{"op": "add", "path": "/packages/-", "value": "telnet-server:x86_64"}])) == "Open"
}
