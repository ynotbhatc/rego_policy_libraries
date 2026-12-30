package stig.windows_server_2022.user_profiles_test

# WN22-UC-000010 is checked in every loaded user profile (input.registry_users), and in the one HKCU hive when that is sent.

import data.stig.windows_server_2022.registry_other
import rego.v1

_key := "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments"

_sid(n) := sprintf("S-1-5-21-1000000001-1000000002-1000000003-%d", [n])

_status(facts) := s if {
	s := registry_other.finding_r_wn22_uc_000010.status with input as facts
}

test_every_profile_complies if {
	every values in [{"SaveZoneInformation": 2}, {}, {"ScanWithAntiVirus": 3}] {
		_status({"registry_users": {_sid(1001): {_key: values}, _sid(1002): {_key: {"SaveZoneInformation": 2}}}}) == "Not_a_Finding"
	}
}

test_one_profile_that_does_not_comply_is_a_finding if {
	every values in [{"SaveZoneInformation": 1}, {"SaveZoneInformation": "2"}, {"SaveZoneInformation": null}, null, "not read"] {
		_status({"registry_users": {_sid(1001): {_key: values}, _sid(1002): {_key: {"SaveZoneInformation": 2}}}}) == "Open"
	}
}

test_a_profile_whose_key_was_not_read_is_a_finding if {
	_status({"registry_users": {_sid(1001): {"Software\\Other": {}}}}) == "Open"
	_status({"registry_users": {_sid(1001): {}, _sid(1002): {_key: {}}}}) == "Open"
}

test_no_user_profile_is_a_finding if {
	every users in [{}, null, {"S-1-5-18": {_key: {}}}, {".DEFAULT": {_key: {}}}] {
		_status({"registry_users": users}) == "Open"
	}
}

test_the_hkcu_hive_decides_when_it_is_sent if {
	users := {_sid(1001): {_key: {"SaveZoneInformation": 2}}}
	hkcu := "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\Attachments"
	_status({"registry_users": users, "registry": {hkcu: {"SaveZoneInformation": 1}}}) == "Open"
	_status({"registry_users": users, "registry": {hkcu: {}}}) == "Not_a_Finding"
}
