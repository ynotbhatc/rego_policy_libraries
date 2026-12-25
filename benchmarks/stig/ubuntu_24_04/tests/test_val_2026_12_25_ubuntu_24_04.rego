package stig.ubuntu_24_04_test

import data.stig.ubuntu_24_04
import data.stig.ubuntu_24_04.core
import rego.v1

_status(id, inp) := s if {
	some f in core.findings with input as inp
	f.stig_id == id
	s := f.status
}

# 2026-12-25 validation fixes, each tested both ways against the green fixture

test_val_telnetd_server_installed_is_open if {
	_status("UBTU-24-100030", json.patch(green_fixture, [{"op": "add", "path": "/packages/-", "value": "telnetd"}])) == "Open"
}

test_val_telnet_client_only_passes if {
	_status("UBTU-24-100030", json.patch(green_fixture, [{"op": "add", "path": "/packages/-", "value": "telnet"}])) == "Not_a_Finding"
}

test_val_ssh_active_passes if {
	_status("UBTU-24-100810", green_fixture) == "Not_a_Finding"
}

test_val_ssh_inactive_is_open if {
	_status("UBTU-24-100810", json.patch(green_fixture, [{"op": "replace", "path": "/services/ssh/active", "value": false}])) == "Open"
}

test_val_kdump_inactive_passes if {
	inp := json.patch(green_fixture, [{"op": "add", "path": "/packages/-", "value": "kdump-tools"}])
	_status("UBTU-24-600070", inp) == "Not_a_Finding"
}

test_val_kdump_active_undocumented_is_open if {
	inp := json.patch(green_fixture, [
		{"op": "add", "path": "/packages/-", "value": "kdump-tools"},
		{"op": "replace", "path": "/services/kdump-tools", "value": {"active": true}},
	])
	_status("UBTU-24-600070", inp) == "Open"
}

test_val_ciphers_subset_passes if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/sshd_config/Ciphers", "value": "aes256-gcm@openssh.com"}])
	_status("UBTU-24-100820", inp) == "Not_a_Finding"
}

test_val_ciphers_other_is_open if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/sshd_config/Ciphers", "value": "aes256-gcm@openssh.com,3des-cbc"}])
	_status("UBTU-24-100820", inp) == "Open"
}

test_val_subset_pass_is_not_compliant if {
	r := data.stig.ubuntu_24_04.main.compliance_report with input as green_fixture
	r.failed_controls == 0
	r.assessed_controls < r.standard_total
	r.compliant == false
}

test_val_telnet_server_providers_are_open if {
	every p in ["telnetd:amd64", "inetutils-telnetd", "telnetd-ssl"] {
		_status("UBTU-24-100030", json.patch(green_fixture, [{"op": "add", "path": "/packages/-", "value": p}])) == "Open"
	}
}
