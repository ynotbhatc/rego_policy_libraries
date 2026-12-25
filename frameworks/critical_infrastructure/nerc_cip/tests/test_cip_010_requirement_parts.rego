package nerc_cip.cip_010_parts_test

import rego.v1

import data.nerc_cip.cip_010 as c

# Audit 2026-11-28 (M5). One input that meets every CIP-010-4 requirement part the module
# evaluates, and, per part, inputs that break only that fact. The parity tests matched a
# sentence on empty input and could not see whether a part passes or fails on a given fact.

now := time.parse_rfc3339_ns("2026-11-29T12:00:00Z")

ns_per_day := 86400000000000

rep(doc) := r if {
	r := c.report with input as doc with time.now_ns as now
}

all_pass := {
	"bes_cyber_systems": [
		{"system_id": "S1", "impact_categorization": "high"},
		{"system_id": "S2", "impact_categorization": "low"},
	],
	"configuration_change_management": {
		"process_documented": true,
		"approval_process_defined": true,
		"testing_requirements_defined": true,
		"rollback_procedures_defined": true,
	},
	"baseline_configurations": {"S1": {
		"documented": true,
		"current": true,
		"authorized": true,
		"change_controlled": true,
		"includes_os_firmware": true,
		"includes_commercial_software": true,
		"includes_logical_ports": true,
		"includes_security_patches": true,
	}},
	"configuration_changes": [{
		"approval_required": true,
		"approval_documented": true,
		"testing_performed": true,
		"implementation_documented": true,
		"rollback_plan_defined": true,
		"post_implementation_baseline_update": true,
		"is_major_change": true,
		"post_change_vulnerability_assessment_performed": true,
	}],
	"configuration_monitoring": {"S1": {
		"enabled": true,
		"change_detection": true,
		"alerting_configured": true,
		"baseline_comparison": true,
		"last_review_date": "2026-11-15T00:00:00Z",
	}},
	"vulnerability_monitoring": {
		"ics_cert_monitoring": true,
		"vendor_advisories_monitored": true,
		"response_process_documented": true,
	},
	"software_integrity": {
		"verification_process_documented": true,
		"hash_verification": true,
		"vendor_verification": true,
	},
	"vulnerability_assessments": {"S1": {
		"completion_date": "2026-03-01T00:00:00Z",
		"documented": true,
		"remediation_plan_exists": true,
		"vulnerabilities_tracked": true,
		"remediation_status_documented": true,
		"risk_accepted_documented_if_not_remediated": true,
		"authenticated_scan_used": true,
	}},
	"transient_cyber_assets": {"config_management": {
		"policy_documented": true,
		"inventory_maintained": true,
		"security_controls_applied": true,
	}},
}

# JSON-patch one leaf; "remove" when value is the marker "<absent>"
set_leaf(doc, path, value) := json.patch(doc, [{"op": "remove", "path": path}]) if value == "<absent>"

else := json.patch(doc, [{"op": "replace", "path": path, "value": value}])

parts(r) := r.requirements

failed_parts(r) := {k | some k, v in parts(r); v != true}

labels(r) := {v.requirement | some v in r.violations}

label := {
	"R1_change_management_process": "R1",
	"R1_1_baselines_established": "R1.1",
	"R1_2_changes_authorized": "R1.2",
	"R1_4_post_change_assessment": "R1.4",
	"R1_6_software_integrity": "R1.6",
	"R2_1_unauthorized_change_monitoring": "R2.1",
	"R2_1_monitoring_timely": "R2.1",
	"R3_1_vulnerability_assessments": "R3.1",
	"R3_4_remediation_tracked": "R3.4",
	"R3_supporting_vulnerability_monitoring": "R3",
	"R3_advisory_authenticated_scanning": "R3",
	"R4_transient_asset_config": "R4",
}

bool_facts := {
	"R1_change_management_process": [
		"/configuration_change_management/process_documented",
		"/configuration_change_management/approval_process_defined",
		"/configuration_change_management/testing_requirements_defined",
		"/configuration_change_management/rollback_procedures_defined",
	],
	"R1_1_baselines_established": [
		"/baseline_configurations/S1/documented",
		"/baseline_configurations/S1/current",
		"/baseline_configurations/S1/authorized",
		"/baseline_configurations/S1/change_controlled",
		"/baseline_configurations/S1/includes_os_firmware",
		"/baseline_configurations/S1/includes_commercial_software",
		"/baseline_configurations/S1/includes_logical_ports",
		"/baseline_configurations/S1/includes_security_patches",
	],
	"R1_2_changes_authorized": [
		"/configuration_changes/0/approval_required",
		"/configuration_changes/0/approval_documented",
		"/configuration_changes/0/testing_performed",
		"/configuration_changes/0/implementation_documented",
		"/configuration_changes/0/rollback_plan_defined",
		"/configuration_changes/0/post_implementation_baseline_update",
	],
	"R1_4_post_change_assessment": ["/configuration_changes/0/post_change_vulnerability_assessment_performed"],
	"R1_6_software_integrity": [
		"/software_integrity/verification_process_documented",
		"/software_integrity/hash_verification",
		"/software_integrity/vendor_verification",
	],
	"R2_1_unauthorized_change_monitoring": [
		"/configuration_monitoring/S1/enabled",
		"/configuration_monitoring/S1/change_detection",
		"/configuration_monitoring/S1/alerting_configured",
		"/configuration_monitoring/S1/baseline_comparison",
	],
	"R3_1_vulnerability_assessments": [
		"/vulnerability_assessments/S1/documented",
		"/vulnerability_assessments/S1/remediation_plan_exists",
	],
	"R3_4_remediation_tracked": [
		"/vulnerability_assessments/S1/vulnerabilities_tracked",
		"/vulnerability_assessments/S1/remediation_status_documented",
		"/vulnerability_assessments/S1/risk_accepted_documented_if_not_remediated",
	],
	"R3_supporting_vulnerability_monitoring": [
		"/vulnerability_monitoring/ics_cert_monitoring",
		"/vulnerability_monitoring/vendor_advisories_monitored",
		"/vulnerability_monitoring/response_process_documented",
	],
	"R4_transient_asset_config": [
		"/transient_cyber_assets/config_management/policy_documented",
		"/transient_cyber_assets/config_management/inventory_maintained",
		"/transient_cyber_assets/config_management/security_controls_applied",
	],
}

co_flip := {}

date_facts := {
	"R2_1_monitoring_timely": {"/configuration_monitoring/S1/last_review_date": 35},
	"R3_1_vulnerability_assessments": {"/vulnerability_assessments/S1/completion_date": 455},
}

# R3_advisory_authenticated_scanning does not gate compliant; it has its own test below.
covered_by_named_tests := {"R3_advisory_authenticated_scanning"}

bool_bad := [false, "false", "true", 1, null, "<absent>"]

expected_failed(key, path) := {key} | object.get(co_flip, path, set())

# One breaking mutation is right when exactly the expected parts fail, the module is not
# compliant, and the findings carry exactly the labels of the failed parts.
mutation_wrong(key, path, value) if {
	r := rep(set_leaf(all_pass, path, value))
	not mutation_right(r, expected_failed(key, path))
}

mutation_right(r, expected) if {
	failed_parts(r) == expected
	r.compliant == false
	labels(r) == {label[k] | some k in expected}
}

bool_failures contains [key, path, value] if {
	some key, paths in bool_facts
	some path in paths
	some value in bool_bad
	mutation_wrong(key, path, value)
}

stale(days) := (now - (days * ns_per_day)) - 1

date_bad(days) := ["<absent>", null, "false", "not-a-date", true, stale(days), now + ns_per_day, time.format([now + ns_per_day, "UTC", "2006-01-02T15:04:05Z07:00"])]

date_failures contains [key, path, value] if {
	some key, facts in date_facts
	some path, days in facts
	some value in date_bad(days)
	mutation_wrong(key, path, value)
}

date_boundary_failures contains [key, path] if {
	some key, facts in date_facts
	some path, days in facts
	r := rep(set_leaf(all_pass, path, now - (days * ns_per_day)))
	not parts(r)[key] == true
}

test_all_pass_meets_every_part if {
	r := rep(all_pass)
	r.compliant == true
	every _, v in parts(r) {
		v == true
	}
	count(r.violations) == 0
}

test_every_evaluated_part_has_a_mutation if {
	r := rep(all_pass)
	object.keys(parts(r)) == object.keys(label)
	object.keys(parts(r)) == (object.keys(bool_facts) | object.keys(date_facts)) | covered_by_named_tests
}

# Each boolean fact broken alone (false, "false", "true", 1, null, absent) fails its part and
# only its part, the module is not compliant, and the finding names that part.
test_each_boolean_fact_fails_only_its_part if {
	count(bool_failures) == 0
}

# Each date absent, null, not a date, a boolean, older than the window, or in the future
# (epoch or RFC 3339) fails its part and only its part.
test_each_date_fact_fails_only_its_part if {
	count(date_failures) == 0
}

# A date exactly at the edge of the window still passes.
test_each_date_fact_passes_on_the_boundary if {
	count(date_boundary_failures) == 0
}

# Advisory (decisions 2026-10-19): authenticated scanning is "where possible", so it is reported
# but does not gate compliant and has no finding.
test_authenticated_scanning_is_advisory if {
	every value in [false, "false", "true", 1, null, "<absent>"] {
		r := rep(set_leaf(all_pass, "/vulnerability_assessments/S1/authenticated_scan_used", value))
		failed_parts(r) == {"R3_advisory_authenticated_scanning"}
		r.compliant == true
		count(r.violations) == 0
	}
}

# The change list is the evidence R1.2 and R1.4 read: absent or not a list is a finding for
# both, not a vacuous pass. [] states that there were no changes.
test_change_list_missing_fails_r1_2_and_r1_4 if {
	every value in ["<absent>", null, "false", true, 1, {}] {
		r := rep(set_leaf(all_pass, "/configuration_changes", value))
		mutation_right(r, {"R1_2_changes_authorized", "R1_4_post_change_assessment"})
	}
}

test_empty_change_list_declares_none if {
	rep(set_leaf(all_pass, "/configuration_changes", [])).compliant == true
}

# R1.4: only a change declared not major (is_major_change: false) skips the post-change
# assessment; an undeclared or wrong-typed flag is judged.
test_minor_change_needs_no_post_change_assessment if {
	doc := set_leaf(set_leaf(all_pass, "/configuration_changes/0/is_major_change", false), "/configuration_changes/0/post_change_vulnerability_assessment_performed", "<absent>")
	rep(doc).compliant == true
}

test_undeclared_major_flag_is_judged if {
	every value in ["false", "true", 1, null, "<absent>"] {
		doc := set_leaf(set_leaf(all_pass, "/configuration_changes/0/is_major_change", value), "/configuration_changes/0/post_change_vulnerability_assessment_performed", "<absent>")
		mutation_right(rep(doc), {"R1_4_post_change_assessment"})
	}
}

# The vulnerability assessments are the evidence R3.1 and R3.4 read.
test_assessments_missing_fail_r3_parts if {
	every value in ["<absent>", null, "false", []] {
		r := rep(set_leaf(all_pass, "/vulnerability_assessments", value))
		failed_parts(r) == {"R3_1_vulnerability_assessments", "R3_4_remediation_tracked", "R3_advisory_authenticated_scanning"}
		r.compliant == false
	}
}

# No BES Cyber System inventory fails every per-system part.
test_no_inventory_fails_every_per_system_part if {
	every value in ["<absent>", null, "false", {}, []] {
		r := rep(set_leaf(all_pass, "/bes_cyber_systems", value))
		failed_parts(r) == {
			"R1_1_baselines_established", "R2_1_unauthorized_change_monitoring", "R2_1_monitoring_timely",
			"R3_1_vulnerability_assessments", "R3_advisory_authenticated_scanning",
		}
		r.compliant == false
	}
}

# A high impact system with no records fails every per-system part, a medium impact one every part but R2 Part 2.1,
# which the standard limits to high impact (CIP-010-4 Table R2, Applicable Systems).
test_system_without_records_fails if {
	every rating, want in {
		"high": {
			"R1_1_baselines_established", "R2_1_unauthorized_change_monitoring", "R2_1_monitoring_timely",
			"R3_1_vulnerability_assessments", "R3_advisory_authenticated_scanning",
		},
		"medium": {"R1_1_baselines_established", "R3_1_vulnerability_assessments", "R3_advisory_authenticated_scanning"},
	} {
		doc := json.patch(all_pass, [{"op": "add", "path": "/bes_cyber_systems/-", "value": {"system_id": "S3", "impact_categorization": rating}}])
		failed_parts(rep(doc)) == want
	}
}

# A system or vendor nobody rated may be in scope, so it is judged: without evidence for it the report is not compliant.
test_system_with_undeclared_impact_is_judged if {
	doc := json.patch(all_pass, [{"op": "add", "path": "/bes_cyber_systems/-", "value": {"system_id": "S4"}}])
	rep(doc).compliant == false
}

# The same input with every date moved to keep its distance from today. The tests above pin the clock; the bad-input
# harness and the schema generator evaluate with the real one, and there `all_pass` stops passing once its dates are too old.
all_pass_dated_from_today := json.patch(all_pass, [{"op": "replace", "path": path, "value": moved} |
	[path, value] := walk(all_pass)
	is_string(value)
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$`, value)
	moved := time.format([time.parse_rfc3339_ns(value) + (time.now_ns() - now), "UTC", "2006-01-02T15:04:05Z07:00"])
])
