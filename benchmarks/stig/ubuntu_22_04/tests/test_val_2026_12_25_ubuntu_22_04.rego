package stig.ubuntu_22_04_test

import data.stig.ubuntu_22_04
import data.stig.ubuntu_22_04.core
import rego.v1

# 2026-12-25 validation fixes, each tested both ways against the green fixture

_status(id, inp) := s if {
	some f in core.findings with input as inp
	f.stig_id == id
	s := f.status
}

test_val_telnetd_server_installed_is_open if {
	_status("UBTU-22-215035", json.patch(green_fixture, [{"op": "add", "path": "/packages/-", "value": "telnetd"}])) == "Open"
}

test_val_telnet_client_only_passes if {
	_status("UBTU-22-215035", json.patch(green_fixture, [{"op": "add", "path": "/packages/-", "value": "telnet"}])) == "Not_a_Finding"
}

test_val_ssh_enabled_and_active_passes if {
	_status("UBTU-22-255015", green_fixture) == "Not_a_Finding"
}

test_val_ssh_active_not_enabled_is_open if {
	_status("UBTU-22-255015", json.patch(green_fixture, [{"op": "replace", "path": "/services/ssh/enabled", "value": false}])) == "Open"
}

test_val_kdump_not_installed_passes if {
	inp := json.patch(green_fixture, [{"op": "remove", "path": "/services/kdump-tools"}])
	_status("UBTU-22-213015", inp) == "Not_a_Finding"
}

test_val_kdump_active_undocumented_is_open if {
	inp := json.patch(green_fixture, [
		{"op": "add", "path": "/packages/-", "value": "kdump-tools"},
		{"op": "replace", "path": "/services/kdump-tools", "value": {"active": true, "masked": false}},
	])
	_status("UBTU-22-213015", inp) == "Open"
}

test_val_kdump_active_documented_passes if {
	inp := json.patch(green_fixture, [
		{"op": "add", "path": "/packages/-", "value": "kdump-tools"},
		{"op": "replace", "path": "/services/kdump-tools", "value": {"active": true, "use_documented": true}},
	])
	_status("UBTU-22-213015", inp) == "Not_a_Finding"
}

test_val_ciphers_subset_passes if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/sshd_config/Ciphers", "value": "aes256-gcm@openssh.com,aes256-ctr"}])
	_status("UBTU-22-255050", inp) == "Not_a_Finding"
}

test_val_ciphers_other_is_open if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/sshd_config/Ciphers", "value": "aes256-ctr,aes192-ctr"}])
	_status("UBTU-22-255050", inp) == "Open"
}

test_val_ciphers_empty_is_open if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/sshd_config/Ciphers", "value": ""}])
	_status("UBTU-22-255050", inp) == "Open"
}

# decision 1: a pass on the implemented subset is not a STIG pass
test_val_subset_pass_is_not_compliant if {
	r := ubuntu_22_04.compliance_report with input as green_fixture
	r.failed_controls == 0
	r.assessed_controls < r.standard_total
	r.compliant == false
}

test_val_main_subset_pass_is_not_compliant if {
	r := data.stig.ubuntu_22_04.main.compliance_report with input as green_fixture
	r.compliant == false
	r.standard_total == 191
}

test_val_whole_standard_assessed_and_clean_is_compliant if {
	ubuntu_22_04.whole_standard_compliant with input as green_fixture
		with ubuntu_22_04.standard_total as count(core.findings)
}

test_val_telnet_server_providers_are_open if {
	every p in ["telnetd:amd64", "inetutils-telnetd", "telnetd-ssl", " telnetd "] {
		_status("UBTU-22-215035", json.patch(green_fixture, [{"op": "add", "path": "/packages/-", "value": p}])) == "Open"
	}
}

test_val_telnet_client_with_arch_passes if {
	_status("UBTU-22-215035", json.patch(green_fixture, [{"op": "add", "path": "/packages/-", "value": "telnet:amd64"}])) == "Not_a_Finding"
}
