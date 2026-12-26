package finops.tagging_fixes_test

import rego.v1

ft := data.finops.tagging

tags := {"team": "platform", "environment": "prod", "cost-center": "CC-1234", "owner": "a@example.com", "project": "p"}

res(id, extra) := {"id": id, "name": id, "type": "aws_instance", "tags": object.union(tags, extra)}

has_prefix_msg(vs, p) if {
	some v in vs
	contains(v, p)
}

test_calendar_invalid_date_flagged_invalid if {
	inp := {"resources": [res("web-1", {"expiry-date": "2025-13-45"})]}
	has_prefix_msg(ft.violations, "is invalid") with input as inp
}

test_valid_future_date_not_flagged if {
	inp := {"resources": [res("web-1", {"expiry-date": "9999-12-31"})]}
	not has_prefix_msg(ft.violations, "Expiry:") with input as inp
}

test_malformed_date_flagged_invalid if {
	inp := {"resources": [res("web-1", {"expiry-date": "12/31/2030"})]}
	has_prefix_msg(ft.violations, "is invalid") with input as inp
}

test_past_date_still_flagged if {
	inp := {"resources": [res("web-1", {"expiry-date": "2020-01-01"})]}
	has_prefix_msg(ft.violations, "is in the past") with input as inp
}

test_zero_budget_overspend_reported if {
	inp := {"resources": [res("web-1", {})], "budget_registry": {"CC-1234": 0}, "current_spend": {"CC-1234": 50}}
	has_prefix_msg(ft.violations, "no budget allocated") with input as inp
	not ft.compliant with input as inp
}

test_zero_budget_no_spend_ok if {
	inp := {"resources": [res("web-1", {})], "budget_registry": {"CC-1234": 0}, "current_spend": {"CC-1234": 0}}
	not has_prefix_msg(ft.violations, "Budget:") with input as inp
}

test_normal_overspend_still_reports_percentage if {
	inp := {"resources": [res("web-1", {})], "budget_registry": {"CC-1234": 100}, "current_spend": {"CC-1234": 150}}
	has_prefix_msg(ft.violations, "(50% over)") with input as inp
}

# A violation on web-10 must not mark web-1 as non-compliant.
test_resource_id_prefix_not_confused if {
	inp := {"resources": [res("web-1", {}), object.remove(res("web-10", {}), ["tags"])]}
	r := ft.compliance_report with input as inp
	r.total_resources == 2
	r.compliant_resources == 1
	r.tagging_score == 50
}

test_leap_day_valid if {
	inp := {"resources": [res("web-1", {"expiry-date": "2096-02-29"})]}
	not has_prefix_msg(ft.violations, "is invalid") with input as inp
}

test_non_leap_feb_29_invalid if {
	inp := {"resources": [res("web-1", {"expiry-date": "2095-02-29"})]}
	has_prefix_msg(ft.violations, "is invalid") with input as inp
}

test_april_31_invalid if {
	inp := {"resources": [res("web-1", {"expiry-date": "2100-04-31"})]}
	has_prefix_msg(ft.violations, "is invalid") with input as inp
}

test_month_zero_invalid if {
	inp := {"resources": [res("web-1", {"expiry-date": "2100-00-10"})]}
	has_prefix_msg(ft.violations, "is invalid") with input as inp
}

# A resource with no explicit `billable` field is billable by default.
test_missing_billable_field_still_requires_tags if {
	inp := {"resources": [{"id": "web-2", "name": "web-2", "type": "aws_instance", "tags": {"team": "platform"}}]}
	has_prefix_msg(ft.violations, "missing required tag") with input as inp
}

test_billable_false_exempt_from_required_tags if {
	inp := {"resources": [{"id": "web-3", "name": "web-3", "type": "aws_instance", "billable": false, "tags": {"team": "platform"}}]}
	not has_prefix_msg(ft.violations, "missing required tag") with input as inp
}

test_budget_message_is_not_garbled_for_integers if {
	inp := {"resources": [res("web-1", {})], "budget_registry": {"CC-1234": 100}, "current_spend": {"CC-1234": 150}}
	has_prefix_msg(ft.violations, "spend $150 exceeds budget $100 (50% over)") with input as inp
}

# A resource without a name used to drop out of both naming rules (`regex.match(p, resource.name)` is undefined).
test_resource_without_name_violates_naming if {
	r := object.remove(res("web-1", {}), ["name"])
	has_prefix_msg(ft.violations, "Naming: Resource '(no name)' of type 'aws_instance'") with input as {"resources": [r]}
}

test_resource_without_name_violates_env_in_name if {
	r := object.remove(res("web-1", {}), ["name"])
	has_prefix_msg(ft.violations, "does not include environment prefix/suffix") with input as {"policy": {"require_env_in_name": true}, "resources": [r]}
}

# input.current_spend missing: `object.get(input.current_spend, cc, 0)` was undefined and the budget rules vanished.
test_budget_not_a_number_is_reported_without_current_spend if {
	vs := ft.violations with input as {"budget_registry": {"CC-1": "lots"}}
	some v in vs
	startswith(v, "Budget: Cost center 'CC-1' budget lots")
}

test_budget_exceeded_is_reported_without_current_spend_key_for_other_centers if {
	vs := ft.violations with input as {"budget_registry": {"CC-1": 100}, "current_spend": {"CC-2": 1}}
	not has_prefix_msg(vs, "exceeds budget")
}

# Threshold review 2026-12-04, G12: spend between 100 and 110 percent of budget was not reported (the rule fired
# above budget * 1.1) while the message said "exceeds budget". Any spend over budget is reported; a tolerance is
# the organization's own setting and is named in the finding.
_budget(spend, policy) := {"resources": [res("web-1", {})], "budget_registry": {"CC-1234": 100}, "current_spend": {"CC-1234": spend}, "policy": policy}

test_g12_spend_105_percent_of_budget_is_reported if {
	has_prefix_msg(ft.violations, "spend $105 exceeds budget $100 (5% over)") with input as _budget(105, {})
}

test_g12_spend_at_budget_is_not_reported if {
	not has_prefix_msg(ft.violations, "exceeds budget") with input as _budget(100, {})
}

test_g12_tolerance_is_the_organizations_setting if {
	i := _budget(105, {"budget_overrun_tolerance_percent": 10})
	not has_prefix_msg(ft.violations, "exceeds budget") with input as i
	j := _budget(111, {"budget_overrun_tolerance_percent": 10})
	has_prefix_msg(ft.violations, "the organization's overrun tolerance is 10%") with input as j
}

test_g12_bad_tolerance_is_reported_and_not_applied if {
	every bad in ["10", null, -5, 500, true] {
		i := _budget(105, {"budget_overrun_tolerance_percent": bad})
		has_prefix_msg(ft.violations, "exceeds budget $100") with input as i
		has_prefix_msg(ft.violations, "policy.budget_overrun_tolerance_percent is") with input as i
	}
}

# Validation 2026-12-25: S3 bucket names may start with a digit; a Compute Engine name may not end with "-".
_naming_hits(type, name) := [v |
	some v in data.finops.tagging.violations with input as {"resources": [{"id": "r1", "type": type, "name": name}]}
	startswith(v, "Naming:")
	contains(v, "does not match naming convention")
]

test_s3_bucket_starting_with_a_digit_is_valid if count(_naming_hits("aws_s3_bucket", "1logs-archive")) == 0

test_s3_bucket_ending_with_a_dash_is_invalid if count(_naming_hits("aws_s3_bucket", "logs-")) == 1

test_gce_name_ending_with_a_dash_is_invalid if count(_naming_hits("google_compute_instance", "web-")) == 1

test_gce_single_letter_name_is_valid if count(_naming_hits("google_compute_instance", "w")) == 0
