package gdpr.cookies_parameter_notices_test

# Review of 2026-12-16, item 15. input.cookies.org_defined.consent_record_retention_months is the
# organization's; a period shorter than this library's default of 24 months lets consent_records pass. The
# report now says so (parameter_notices) and lists the parameter applied (organization_parameters). A block
# that is present and is not an object is a finding and the module is not compliant. Verdicts are otherwise
# unchanged.

import rego.v1

_records(months) := {"cookies": {"consent": {"records": {"timestamp": {"stored": true}, "user_id_or_session": {"stored": true}, "choices_stored": true, "cmp_version": {"stored": true}, "retention_months": months}}}}

_block(inp, block) := json.patch(inp, [{"op": "add", "path": "/cookies/org_defined", "value": block}])

_name := "consent_record_retention_months"

_param(r) := p if {
	some p in r.organization_parameters
	p.name == _name
}

test_shorter_retention_keeps_the_verdict_and_gets_a_notice if {
	i := _block(_records(12), {_name: 12})

	# as before the change: 12 months meets the organization's 12 months
	data.gdpr.cookies_tracking.consent_records with input as i
	r := data.gdpr.cookies_tracking.report with input as i
	notice := "input.cookies.org_defined.consent_record_retention_months is 12, looser than this library's default of 24; the organization set it"
	r.parameter_notices == [notice]
	_param(r) == {
		"name": _name,
		"path": "input.cookies.org_defined.consent_record_retention_months",
		"value": 12,
		"library_default": 24,
		"source": "organization",
		"limit": "min",
		"looser_than_default": true,
		"notice": notice,
	}
	r.evidence_missing == data.gdpr.cookies_tracking.evidence_missing with input as _records(12)
}

test_longer_or_equal_retention_has_no_notice if {
	every v in [24, 60] {
		r := data.gdpr.cookies_tracking.report with input as _block(_records(60), {_name: v})
		r.parameter_notices == []
		_param(r).value == v
		_param(r).source == "organization"
		_param(r).looser_than_default == false
		not _param(r).notice
	}
}

test_without_a_block_the_default_is_listed if {
	every i in [{}, _records(12)] {
		not data.gdpr.cookies_tracking.consent_records with input as i
		r := data.gdpr.cookies_tracking.report with input as i
		r.organization_parameters == [{
			"name": _name,
			"path": "input.cookies.org_defined.consent_record_retention_months",
			"value": 24,
			"library_default": 24,
			"source": "library default",
			"limit": "min",
			"looser_than_default": false,
		}]
		r.parameter_notices == []
		every f in r.evidence_missing {
			f.control != "organization_parameters"
		}
	}
}

test_unusable_retention_is_listed_as_not_usable if {
	r := data.gdpr.cookies_tracking.report with input as _block(_records(600), {_name: "12"})
	_param(r).value == null
	_param(r).source == "not usable"
	r.parameter_notices == []
}

# Every other check is set to pass so that the block finding alone decides the verdict.
_verdict(i) := c if {
	c := data.gdpr.cookies_tracking.compliant with input as i
		with data.gdpr.cookies_tracking.cookie_consent_mechanism as true
		with data.gdpr.cookies_tracking.consent_quality as true
		with data.gdpr.cookies_tracking.strictly_necessary_exempt as true
		with data.gdpr.cookies_tracking.cookie_inventory as true
		with data.gdpr.cookies_tracking.cookie_categories_compliant as true
		with data.gdpr.cookies_tracking.cookie_notice as true
		with data.gdpr.cookies_tracking.cmp_implementation as true
		with data.gdpr.cookies_tracking.email_marketing_consent as true
		with data.gdpr.cookies_tracking.local_storage_compliant as true
		with data.gdpr.cookies_tracking.fingerprinting_controlled as true
		with data.gdpr.cookies_tracking.tracking_pixels_compliant as true
		with data.gdpr.cookies_tracking.automated_decision_making as true
		with data.gdpr.cookies_tracking.behavioural_advertising as true
		with data.gdpr.cookies_tracking.childrens_data as true
}

test_block_that_is_not_an_object_is_a_finding_and_the_default_applies if {
	_verdict(_records(24)) == true
	_verdict(_block(_records(12), {_name: 12})) == true
	every bad in ["x", [12], ["consent_record_retention_months"], 12, true, null] {
		_verdict(_block(_records(24), bad)) == false
		i := _block(_records(12), bad)
		r := data.gdpr.cookies_tracking.report with input as i
		r.compliant == false
		some f in r.evidence_missing
		f.control == "organization_parameters"
		f.status == "evidence_invalid"
		f.path == "input.cookies.org_defined"
		f.title == sprintf("GDPR Art. 7(1) (organization_parameters): evidence invalid, input.cookies.org_defined is not an object (got %s); this library's defaults apply", [type_name(bad)])

		# the default of 24 months still decides
		not data.gdpr.cookies_tracking.consent_records with input as i
		_param(r).value == 24
		_param(r).source == "library default"
		r.parameter_notices == []
	}
}

# The report is defined, and not compliant, when there is no input document or it is not an object.
test_cookies_report_is_defined_without_an_input_document if {
	r := data.gdpr.cookies_tracking.report
	r.compliant == false
	every inp in [null, [], "x"] {
		r2 := data.gdpr.cookies_tracking.report with input as inp
		r2.compliant == false
		r2.organization_defined.consent_record_retention_months.applied == 24
	}
}
