package cis_postgresql.all_pass_fixture_test

import rego.v1

# The version-agnostic key cis_postgresql reports the latest CIS PostgreSQL benchmark the library carries (PostgreSQL 18,
# see cis_postgresql_main.rego), so its all-pass host is that benchmark's: the fixture of
# benchmarks/cis/postgresql_18/tests/test_cis_postgresql_18_controls.rego, referenced and not copied.
# scripts/check_bad_input_fails.py finds this object by evaluation and mutates it fact by fact;
# schemas/input/ takes its types from it.
fixture_compliant := data.cis.postgresql_18_test.green

test_cis_postgresql_all_pass_fixture_is_compliant if {
	r := data.cis_postgresql.main.compliance_report with input as fixture_compliant
	r.compliant == true
	count(r.violations) == 0
	r.total_controls > 0
	r.compliance_percentage == 100
	r.failed_controls == 0
}

# a wrong value (the extension directory mode) is reported against recommendation 2.2
test_cis_postgresql_wrong_value_is_not_compliant if {
	r := data.cis_postgresql.main.compliance_report with input as json.patch(fixture_compliant, [{"op": "replace", "path": "/postgresql/file_permissions/extension_directory/mode", "value": "0777"}])
	r.compliant == false
	some v in r.violations
	startswith(v, "2.2: ")
}

# a value of the wrong type (the service flag sent as text) is reported against recommendation 1.3
test_cis_postgresql_wrong_type_is_not_compliant if {
	r := data.cis_postgresql.main.compliance_report with input as json.patch(fixture_compliant, [{"op": "replace", "path": "/postgresql/service/enabled", "value": "true"}])
	r.compliant == false
	some v in r.violations
	startswith(v, "1.3: ")
}

# a missing section (the service facts) is reported against recommendation 1.3
test_cis_postgresql_missing_is_not_compliant if {
	r := data.cis_postgresql.main.compliance_report with input as json.remove(fixture_compliant, ["/postgresql/service"])
	r.compliant == false
	some v in r.violations
	startswith(v, "1.3: ")
}
