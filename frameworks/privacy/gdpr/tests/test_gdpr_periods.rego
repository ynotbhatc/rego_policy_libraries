package gdpr.periods_test

# Threshold review of 2026-12-04.
#   Art. 12(3) gives "one month", not 30 days: the fact is response_within_one_month; the earlier name is read
#   only when the new fact is absent.
#   The 24-month consent record retention is not in the GDPR or the ePrivacy Directive: it is the
#   organization's value (library default 24).

import rego.v1

import data.gdpr.compliance_test.full_input as full

_access(patch) := json.patch(full, patch)

test_fixture_with_the_earlier_fact_still_passes if {
	data.gdpr.compliance.right_of_access with input as full
}

test_one_month_fact_passes_without_the_earlier_name if {
	inp := _access([
		{"op": "remove", "path": "/gdpr/data_subject_rights/access/response_within_30_days"},
		{"op": "add", "path": "/gdpr/data_subject_rights/access/response_within_one_month", "value": true},
	])
	data.gdpr.compliance.right_of_access with input as inp
}

test_one_month_fact_decides_when_both_are_sent if {
	every bad in [false, "true", 1] {
		inp := _access([{"op": "add", "path": "/gdpr/data_subject_rights/access/response_within_one_month", "value": bad}])
		not data.gdpr.compliance.right_of_access with input as inp
	}
}

test_neither_fact_does_not_pass if {
	inp := _access([{"op": "remove", "path": "/gdpr/data_subject_rights/access/response_within_30_days"}])
	not data.gdpr.compliance.right_of_access with input as inp
	every bad in [false, "true", null] {
		not data.gdpr.compliance.right_of_access with input as _access([{"op": "replace", "path": "/gdpr/data_subject_rights/access/response_within_30_days", "value": bad}])
	}
}

_records(months) := {"cookies": {"consent": {"records": {"timestamp": {"stored": true}, "user_id_or_session": {"stored": true}, "choices_stored": true, "cmp_version": {"stored": true}, "retention_months": months}}}}

_with_odp(inp, v) := json.patch(inp, [{"op": "add", "path": "/cookies/org_defined", "value": {"consent_record_retention_months": v}}])

test_consent_record_retention_default_is_24 if {
	data.gdpr.cookies_tracking.consent_records with input as _records(24)
	not data.gdpr.cookies_tracking.consent_records with input as _records(23)
}

test_consent_record_retention_follows_the_organization_value if {
	data.gdpr.cookies_tracking.consent_records with input as _with_odp(_records(12), 12)
	not data.gdpr.cookies_tracking.consent_records with input as _with_odp(_records(24), 60)
}

test_bad_organization_retention_fails_closed if {
	every bad in [0, -1, "24", true] {
		not data.gdpr.cookies_tracking.consent_records with input as _with_odp(_records(600), bad)
	}
}

test_report_says_whose_value_was_applied if {
	r := data.gdpr.cookies_tracking.report with input as _records(24)
	r.organization_defined.consent_record_retention_months.applied == 24
	contains(r.organization_defined.consent_record_retention_months.basis, "library default, not a figure from the GDPR")
	o := data.gdpr.cookies_tracking.report with input as _with_odp(_records(24), 36)
	o.organization_defined.consent_record_retention_months.applied == 36
	contains(o.organization_defined.consent_record_retention_months.basis, "organization-defined")
	b := data.gdpr.cookies_tracking.report with input as _with_odp(_records(24), 0)
	b.organization_defined.consent_record_retention_months.applied == null
	contains(b.organization_defined.consent_record_retention_months.basis, "not usable")
}
