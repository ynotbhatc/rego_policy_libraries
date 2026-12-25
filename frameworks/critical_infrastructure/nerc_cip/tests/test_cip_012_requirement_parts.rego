package nerc_cip.cip_012_parts_test

import rego.v1

import data.nerc_cip.cip_012 as c

# Audit 2026-11-28 (M5). One input that meets every CIP-012-2 requirement part and supporting
# check the module evaluates, and, per part, inputs that break only that fact. The parity tests
# matched a sentence on empty input and could not see whether a part passes or fails.

# The evaluation clock is the wall clock, and the fixture dates an age limit applies to (log review 35 days,
# plan review and protection test 455 days) are written relative to it, as in test_cip_007_requirement_parts.rego.
# A fixed clock with fixed dates held in these tests, but `make check-bad-input` evaluates the fixtures at the real
# time: on 2026-12-15 the other all-pass CIP-012 input (cip_012_test.good, log review dated 2026-11-10) aged past 35
# days there, and this one (2026-11-20) would have followed on 2026-12-25.
now := time.now_ns()

days_ago(days) := time.format([now - (days * ns_per_day), "UTC", "2006-01-02T15:04:05Z07:00"])

ns_per_day := 86400000000000

rep(doc) := r if {
	r := c.report with input as doc
}

link := {
	"link_id": "L1",
	"data_types_identified": true,
	"real_time_assessment_data_flag": true,
	"real_time_monitoring_data_flag": true,
	"encryption_enabled": true,
	"authentication_implemented": true,
	"integrity_protection": true,
	"encryption": {"algorithm_documented": true, "key_management_documented": true, "minimum_strength_adequate": true},
	"authentication": {"method_documented": true, "bidirectional": true},
	"availability_protection": true,
	"other_entity_operated": true,
	"responsibilities_documented": true,
}

all_pass := {
	"control_center_communications": {
		"inventory_maintained": true,
		"criticality_assessed": true,
		"protection_requirements_defined": true,
		"links": [link],
		"last_review_date": days_ago(181),
		"last_test_date": days_ago(181),
		"test_documented": true,
	},
	"communication_monitoring": {
		"enabled": true,
		"logging_implemented": true,
		"anomaly_detection": true,
		"alerting_configured": true,
		"last_review_date": days_ago(9),
	},
	"communication_contingency": {
		"plans_documented": true,
		"backup_communications": true,
		"testing_performed": true,
		"recovery_procedures": true,
		"backup_links_exist": true,
		"backup_links": [{"same_protection_level": true, "encryption_enabled": true, "authentication_implemented": true}],
	},
}

# The same input for an entity that declares it has no backup links: `backup_links_exist: false` and none listed.
# all_pass lists a protected backup link, and a listed link is judged whatever the flag says, so on all_pass the
# flag decides nothing; on this input the flag is the evidence, and anything but boolean false fails R1.1.
all_pass_backup_links_none := json.patch(all_pass, [
	{"op": "replace", "path": "/communication_contingency/backup_links_exist", "value": false},
	{"op": "remove", "path": "/communication_contingency/backup_links"},
])

# JSON-patch one leaf; "remove" when value is the marker "<absent>"
set_leaf(doc, path, value) := json.patch(doc, [{"op": "remove", "path": path}]) if value == "<absent>"

else := json.patch(doc, [{"op": "replace", "path": path, "value": value}])

# CIP-012-2 has one requirement: the numbered parts are in `requirements`, the implementation
# evidence for the R1 plan is in `supporting`. Both gate compliant.
parts(r) := object.union(r.requirements, r.supporting)

failed_parts(r) := {k | some k, v in parts(r); v != true}

labels(r) := {v.requirement | some v in r.violations}

label := {
	"R1_data_classified": "R1",
	"R1_1_protection_implemented": "R1.1",
	"R1_1_encryption": "R1.1",
	"R1_1_authentication": "R1.1",
	"R1_1_backup_protected": "R1.1",
	"R1_2_contingency_plans": "R1.2",
	"R1_2_availability_protected": "R1.2",
	"R1_3_recovery_methods": "R1.3",
	"R1_4_communications_identified": "R1.4",
	"R1_5_responsibilities_identified": "R1.5",
	"R1_monitoring_enabled": "R1",
	"R1_log_review": "R1",
	"R1_plan_current": "R1",
	"R1_protection_tested": "R1",
}

bool_facts := {
	"R1_data_classified": [
		"/control_center_communications/links/0/data_types_identified",
		"/control_center_communications/links/0/real_time_assessment_data_flag",
		"/control_center_communications/links/0/real_time_monitoring_data_flag",
	],
	"R1_1_protection_implemented": [
		"/control_center_communications/links/0/encryption_enabled",
		"/control_center_communications/links/0/authentication_implemented",
		"/control_center_communications/links/0/integrity_protection",
	],
	"R1_1_encryption": [
		"/control_center_communications/links/0/encryption/algorithm_documented",
		"/control_center_communications/links/0/encryption/key_management_documented",
		"/control_center_communications/links/0/encryption/minimum_strength_adequate",
	],
	"R1_1_authentication": [
		"/control_center_communications/links/0/authentication/method_documented",
		"/control_center_communications/links/0/authentication/bidirectional",
	],
	"R1_1_backup_protected": [
		"/communication_contingency/backup_links/0/same_protection_level",
		"/communication_contingency/backup_links/0/encryption_enabled",
		"/communication_contingency/backup_links/0/authentication_implemented",
	],
	"R1_2_contingency_plans": [
		"/communication_contingency/plans_documented",
		"/communication_contingency/backup_communications",
		"/communication_contingency/testing_performed",
	],
	"R1_2_availability_protected": ["/control_center_communications/links/0/availability_protection"],
	"R1_3_recovery_methods": ["/communication_contingency/recovery_procedures"],
	"R1_4_communications_identified": [
		"/control_center_communications/inventory_maintained",
		"/control_center_communications/criticality_assessed",
		"/control_center_communications/protection_requirements_defined",
	],
	"R1_5_responsibilities_identified": ["/control_center_communications/links/0/responsibilities_documented"],
	"R1_monitoring_enabled": [
		"/communication_monitoring/enabled",
		"/communication_monitoring/logging_implemented",
		"/communication_monitoring/anomaly_detection",
		"/communication_monitoring/alerting_configured",
	],
	"R1_protection_tested": ["/control_center_communications/test_documented"],
}

co_flip := {}

date_facts := {
	"R1_log_review": {"/communication_monitoring/last_review_date": 35},
	"R1_plan_current": {"/control_center_communications/last_review_date": 455},
	"R1_protection_tested": {"/control_center_communications/last_test_date": 455},
}

# R1.5's other_entity_operated is tested by name below (false is a valid "same entity").
covered_by_named_tests := set()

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
	some k in expected
	k in object.keys(r.requirements)
	r.compliant == false
	labels(r) == {label[k] | some k in expected}
}

# A supporting check (not a CIP-012-2 part) fails on its own without deciding compliance; its finding is in
# supporting_findings (validation 2026-12-25).
mutation_right(r, expected) if {
	failed_parts(r) == expected
	every k in expected {
		k in object.keys(r.supporting)
	}
	r.compliant == true
	count(r.violations) == 0
	{v.requirement | some v in r.supporting_findings} == {label[k] | some k in expected}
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

link_parts := {
	"R1_data_classified", "R1_1_protection_implemented", "R1_1_encryption", "R1_1_authentication",
	"R1_2_availability_protected", "R1_4_communications_identified", "R1_5_responsibilities_identified",
}

# The link inventory is the evidence every per-link part reads: absent, not a list or empty is
# a finding for each, not a vacuous pass.
test_link_inventory_missing_fails_every_link_part if {
	every value in ["<absent>", null, "false", {}, []] {
		r := rep(set_leaf(all_pass, "/control_center_communications/links", value))
		failed_parts(r) == link_parts
		r.compliant == false
		labels(r) == {"R1", "R1.1", "R1.2", "R1.4", "R1.5"}
	}
}

# R1.5: a link operated by the same entity needs no documented split of responsibilities;
# an undeclared or wrong-typed statement is a finding.
test_r1_5_same_entity_link_passes if {
	doc := set_leaf(set_leaf(all_pass, "/control_center_communications/links/0/other_entity_operated", false), "/control_center_communications/links/0/responsibilities_documented", "<absent>")
	rep(doc).compliant == true
}

test_r1_5_undeclared_operator_fails_only_r1_5 if {
	every value in ["false", "true", 1, null, "<absent>"] {
		r := rep(set_leaf(all_pass, "/control_center_communications/links/0/other_entity_operated", value))
		failed_parts(r) == {"R1_5_responsibilities_identified"}
		labels(r) == {"R1.5"}
	}
}

# Backup links: an explicit `backup_links_exist: false` with none listed declares that there
# are none; anything else needs a listed, protected backup link.
test_no_backup_links_declared_passes if {
	rep(all_pass_backup_links_none).compliant == true
}

test_backup_links_not_declared_fails_only_backup_part if {
	every value in ["false", "true", 1, null, "<absent>"] {
		doc := set_leaf(set_leaf(all_pass, "/communication_contingency/backup_links_exist", value), "/communication_contingency/backup_links", "<absent>")
		r := rep(doc)
		failed_parts(r) == {"R1_1_backup_protected"}
		labels(r) == {"R1.1"}
	}
}

# A listed backup link is judged even when backup_links_exist says false.
test_listed_backup_link_is_judged_whatever_the_flag_says if {
	doc := set_leaf(set_leaf(all_pass, "/communication_contingency/backup_links_exist", false), "/communication_contingency/backup_links/0/encryption_enabled", false)
	failed_parts(rep(doc)) == {"R1_1_backup_protected"}
}

# A second link that breaks one fact fails the part even when the first link passes.
test_second_link_is_judged if {
	bad := object.union(link, {"link_id": "L2", "integrity_protection": false})
	doc := json.patch(all_pass, [{"op": "add", "path": "/control_center_communications/links/-", "value": bad}])
	failed_parts(rep(doc)) == {"R1_1_protection_implemented"}
}

# TODO(owner): R1_data_classified passes only when a link carries both Real-time Assessment and
# Real-time monitoring data (both flags true). A link that carries one data type only fails.
# Whether CIP-012-2 needs both on every link is a decision for the owner; the module keeps the
# current behaviour and now requires each flag to be a boolean.
test_link_with_one_data_type_fails_today if {
	r := rep(set_leaf(all_pass, "/control_center_communications/links/0/real_time_assessment_data_flag", false))
	failed_parts(r) == {"R1_data_classified"}
}
