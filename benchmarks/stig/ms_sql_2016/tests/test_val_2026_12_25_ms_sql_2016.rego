package stig.ms_sql_2016_test

import rego.v1

# 2026-12-25 validation fixes, each tested both ways against the green fixture

_val_status(id, inp) := s if {
	some f in data.stig.ms_sql_2016.core.findings with input as inp
	f.stig_id == id
	s := f.status
}

test_val_subset_pass_is_not_compliant if {
	r := data.stig.ms_sql_2016.main.compliance_report with input as green_fixture
	r.failed_controls == 0
	r.assessed_controls < r.standard_total
	r.compliant == false
}

_tls10_server := "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server"

test_val_sa_disabled_passes if {
	_val_status("SQL6-D0-016200", green_fixture) == "Not_a_Finding"
}

test_val_sa_flag_as_boolean_is_open if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/sql/sa_login/is_disabled", "value": true}])
	_val_status("SQL6-D0-016200", inp) == "Open"
}

test_val_sa_enabled_is_open if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/sql/sa_login/is_disabled", "value": 0}])
	_val_status("SQL6-D0-016200", inp) == "Open"
}

test_val_schannel_as_required_passes if {
	_val_status("SQL6-D0-008300", green_fixture) == "Not_a_Finding"
}

test_val_tls10_server_enabled_is_open if {
	reg := object.union(green_fixture.registry, {_tls10_server: {"DisabledByDefault": 0, "Enabled": 1}})
	_val_status("SQL6-D0-008300", object.union(green_fixture, {"registry": reg})) == "Open"
}

test_val_tls10_server_key_missing_is_open if {
	reg := object.remove(green_fixture.registry, {_tls10_server})
	_val_status("SQL6-D0-008300", object.union(object.remove(green_fixture, {"registry"}), {"registry": reg})) == "Open"
}
