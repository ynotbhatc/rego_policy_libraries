package stig.postgresql_16_test

import rego.v1

# 2026-12-25 validation fixes, each tested both ways against the green fixture

_val_status(id, inp) := s if {
	some f in data.stig.postgresql_16.core.findings with input as inp
	f.stig_id == id
	s := f.status
}

test_val_subset_pass_is_not_compliant if {
	r := data.stig.postgresql_16.main.compliance_report with input as green_fixture
	r.failed_controls == 0
	r.assessed_controls < r.standard_total
	r.compliant == false
}

test_val_scram_and_no_legacy_password_passes if {
	_val_status("CD16-00-003800", green_fixture) == "Not_a_Finding"
}

test_val_md5_password_left_from_before_is_open if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/pg/non_scram_roles", "value": ["app_user"]}])
	_val_status("CD16-00-003800", inp) == "Open"
}

test_val_pg_shadow_query_not_sent_is_open if {
	inp := json.patch(green_fixture, [{"op": "remove", "path": "/pg/non_scram_roles"}])
	_val_status("CD16-00-003800", inp) == "Open"
}

test_val_fips_os_and_provider_passes if {
	_val_status("CD16-00-004400", green_fixture) == "Not_a_Finding"
}

test_val_fips_provider_inactive_is_open if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/openssl/fips_provider_active", "value": false}])
	_val_status("CD16-00-004400", inp) == "Open"
}
