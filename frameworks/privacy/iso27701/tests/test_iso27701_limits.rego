package iso27701.limits_test

# Threshold review of 2026-12-04. The backup age (7 days) and TLS minimum (1.2) are this library's defaults,
# not values from ISO/IEC 27701: the organization can set its own under input.iso27701.org_defined. A negative
# backup age and a "TLS version" of 2 or more (3 would be SSL 3) passed the old comparisons.

import rego.v1

import data.iso27701.main_test._good as good

_patch(ops) := json.patch(good, ops)

_fact(path, v) := _patch([{"op": "replace", "path": concat("", ["/iso27701/evidence/", path]), "value": v}])

_odp(inp, name, v) := json.patch(inp, [{"op": "add", "path": "/iso27701/org_defined", "value": {name: v}}])

_status(inp, id) := s if {
	r := data.iso27701.main.compliance_report with input as inp
	some c in r.control_results
	c.id == id
	s := c.status
}

_compliant(inp) if {
	r := data.iso27701.main.compliance_report with input as inp
	r.compliant == true
}

test_fixture_passes if _compliant(good)

test_backup_age_default_is_7_days if {
	_status(_fact("backup/last_success_age_days", 7), "A.3.24") == "pass"
	_status(_fact("backup/last_success_age_days", 8), "A.3.24") == "fail"
}

test_negative_backup_age_fails if {
	_status(_fact("backup/last_success_age_days", -1), "A.3.24") == "fail"
	not _compliant(_fact("backup/last_success_age_days", -1))
}

test_backup_age_follows_the_organization_value if {
	_status(_odp(_fact("backup/last_success_age_days", 3), "backup_max_age_days", 1), "A.3.24") == "fail"
	_status(_odp(_fact("backup/last_success_age_days", 20), "backup_max_age_days", 30), "A.3.24") == "pass"
}

test_tls_version_of_two_or_more_is_not_a_tls_version if {
	every bad in [2, 3, 3.0, 10] {
		_status(_fact("transport/tls_min_version", bad), "A.1.4.10") == "fail"
		_status(_fact("transport/tls_min_version", bad), "A.2.4.4") == "fail"
	}
	_status(_fact("transport/tls_min_version", 1.2), "A.1.4.10") == "pass"
	_status(_fact("transport/tls_min_version", 1.3), "A.2.4.4") == "pass"
}

test_tls_minimum_follows_the_organization_value if {
	_status(_odp(_fact("transport/tls_min_version", 1.2), "tls_min_version", 1.3), "A.1.4.10") == "fail"
	_status(_odp(_fact("transport/tls_min_version", 1.3), "tls_min_version", 1.3), "A.1.4.10") == "pass"
}

test_bad_organization_value_fails_closed if {
	every bad in [0, -1, "7", true] {
		inp := _odp(good, "backup_max_age_days", bad)
		_status(inp, "A.3.24") == "fail"
		not _compliant(inp)
		t := _odp(good, "tls_min_version", bad)
		_status(t, "A.1.4.10") == "fail"
		not _compliant(t)
	}
}

test_finding_says_whose_value_it_is if {
	r := data.iso27701.main.compliance_report with input as _fact("backup/last_success_age_days", 9)
	text := json.marshal(r)
	contains(text, "from 0 to at most 7 (library default, not a value from ISO/IEC 27701; set input.iso27701.org_defined.backup_max_age_days)")
	o := data.iso27701.main.compliance_report with input as _odp(_fact("backup/last_success_age_days", 9), "backup_max_age_days", 5)
	contains(json.marshal(o), "from 0 to at most 5 (organization-defined, input.iso27701.org_defined.backup_max_age_days)")
}
