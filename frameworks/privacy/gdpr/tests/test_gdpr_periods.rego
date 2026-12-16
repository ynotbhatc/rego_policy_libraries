package gdpr.periods_test

# Threshold review of 2026-12-04.
#   Art. 12(3) gives "one month", not 30 days: the fact is response_within_one_month; the earlier name
#   response_within_30_days is not read, and sending it alone gets a finding that names the rename.
#   The 24-month consent record retention is not in the GDPR or the ePrivacy Directive: it is the
#   organization's value (library default 24).

import rego.v1

import data.gdpr.compliance_test.full_input as full

_access(patch) := json.patch(full, patch)

test_fixture_with_the_one_month_fact_passes if {
	data.gdpr.compliance.right_of_access with input as full
	data.gdpr.compliance.evidence_missing == [] with input as full
}

_only_old_name(v) := _access([
	{"op": "remove", "path": "/gdpr/data_subject_rights/access/response_within_one_month"},
	{"op": "add", "path": "/gdpr/data_subject_rights/access/response_within_30_days", "value": v},
])

# Clean break (2026-12-16): before, the earlier name passed the control when the new fact was absent.
test_earlier_name_alone_never_passes if {
	every v in [true, false, "true", 1, null] {
		not data.gdpr.compliance.right_of_access with input as _only_old_name(v)
		not data.gdpr.compliance.compliant with input as _only_old_name(v)
	}
}

test_earlier_name_alone_gets_the_rename_finding if {
	found := [f | some f in data.gdpr.compliance.evidence_missing with input as _only_old_name(true); f.control == "right_of_access"]
	count(found) == 1
	found[0].status == "evidence_missing"
	found[0].article == "Art. 12(3)"
	found[0].path == "input.gdpr.data_subject_rights.access.response_within_one_month"
	contains(found[0].title, "response_within_30_days was renamed to response_within_one_month")
	contains(found[0].title, "one month under Art. 12(3) is not 30 days")
	r := data.gdpr.compliance.report with input as _only_old_name(true)
	r.data_subject_rights.right_of_access == false
	found[0] in r.evidence_missing
}

test_rename_finding_reaches_the_framework_report if {
	some f in data.gdpr.main.evidence_missing with input as _only_old_name(true)
	f.control == "right_of_access"
	f.module == "core_gdpr"
}

test_one_month_fact_decides_when_both_are_sent if {
	both := _access([{"op": "add", "path": "/gdpr/data_subject_rights/access/response_within_30_days", "value": true}])
	data.gdpr.compliance.right_of_access with input as both
	data.gdpr.compliance.evidence_missing == [] with input as both
	every bad in [false, "true", 1] {
		inp := json.patch(both, [{"op": "replace", "path": "/gdpr/data_subject_rights/access/response_within_one_month", "value": bad}])
		not data.gdpr.compliance.right_of_access with input as inp
		data.gdpr.compliance.evidence_missing == [] with input as inp
	}
}

test_neither_fact_does_not_pass if {
	inp := _access([{"op": "remove", "path": "/gdpr/data_subject_rights/access/response_within_one_month"}])
	not data.gdpr.compliance.right_of_access with input as inp
	data.gdpr.compliance.evidence_missing == [] with input as inp
	every bad in [false, "true", null] {
		not data.gdpr.compliance.right_of_access with input as _access([{"op": "replace", "path": "/gdpr/data_subject_rights/access/response_within_one_month", "value": bad}])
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
