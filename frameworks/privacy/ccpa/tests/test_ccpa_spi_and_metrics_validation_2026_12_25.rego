package ccpa.spi_and_metrics_validation_test

import rego.v1

# Validation 2026-12-25: the duties for sensitive personal information are notice, the right to limit and its link
# (§1798.100(a)(2), §1798.121, §1798.135(a)(2), 11 CCR §7027); the per-category safeguards are library practices.
# 11 CCR §7102 metrics bind only a business at the 10,000,000-consumer threshold.

_spi(extra) := {"ccpa": {"sensitive_data": object.union(
	{
		"automated_decisions": {"logic_explanation_available": true, "opt_out_available": true},
		"collected": true,
		"notice_at_collection": {"spi_categories_and_purposes_listed": true},
		"right_to_limit": {"link_or_alternative_provided": true, "requests_honored": true},
		"use_limited_to_permitted_purposes": false,
	},
	extra,
)}}

test_spi_duties_met_without_library_practices_is_compliant if {
	r := data.ccpa.sensitive_data.compliance_report with input as _spi({})
	r.compliant == true
	r.library_practice_count == 13
}

test_spi_without_limit_link_is_a_finding if {
	r := data.ccpa.sensitive_data.compliance_report with input as json.patch(_spi({}), [{"op": "remove", "path": ["ccpa", "sensitive_data", "right_to_limit", "link_or_alternative_provided"]}])
	r.compliant == false
	some v in r.violations
	startswith(v, "CPRA §1798.135(a)(2)")
}

test_spi_used_only_for_permitted_purposes_needs_no_link if {
	inp := {"ccpa": {"sensitive_data": {
		"automated_decisions": {"logic_explanation_available": true, "opt_out_available": true},
		"collected": true,
		"notice_at_collection": {"spi_categories_and_purposes_listed": true},
		"use_limited_to_permitted_purposes": true,
	}}}
	data.ccpa.sensitive_data.compliant with input as inp
}

test_spi_not_collected_needs_no_notice if {
	inp := {"ccpa": {"sensitive_data": {"collected": false, "automated_decisions": {"logic_explanation_available": true, "opt_out_available": true}}}}
	data.ccpa.sensitive_data.compliant with input as inp
}

test_spi_collection_must_be_stated if {
	inp := {"ccpa": {"sensitive_data": {"automated_decisions": {"logic_explanation_available": true, "opt_out_available": true}}}}
	r := data.ccpa.sensitive_data.compliance_report with input as inp
	r.compliant == false
	some v in r.violations
	startswith(v, "CPRA §1798.121: applicability not determined")
}

test_library_practice_names_the_feet_radius if {
	r := data.ccpa.sensitive_data.compliance_report with input as _spi({})
	some p in r.library_practices
	contains(p, "1,850 feet")
}

test_metrics_not_required_below_threshold if {
	inp := json.patch(data.ccpa.evidence_rule_test.fixtures.business_obligations, [
		{"op": "replace", "path": ["ccpa", "business_obligations", "record_keeping", "ten_million_consumers_threshold_met"], "value": false},
		{"op": "remove", "path": ["ccpa", "business_obligations", "record_keeping", "annual_metrics_reported"]},
	])
	data.ccpa.business_obligations.compliant with input as inp
}

test_metrics_required_at_threshold if {
	inp := json.patch(data.ccpa.evidence_rule_test.fixtures.business_obligations, [{"op": "replace", "path": ["ccpa", "business_obligations", "record_keeping", "annual_metrics_reported"], "value": false}])
	v := data.ccpa.business_obligations.violations with input as inp
	some m in v
	startswith(m, "11 CCR §7102(a): request metrics")
}

test_metrics_threshold_must_be_stated if {
	inp := json.patch(data.ccpa.evidence_rule_test.fixtures.business_obligations, [{"op": "remove", "path": ["ccpa", "business_obligations", "record_keeping", "ten_million_consumers_threshold_met"]}])
	v := data.ccpa.business_obligations.violations with input as inp
	some m in v
	startswith(m, "11 CCR §7102(a): applicability not determined")
}
