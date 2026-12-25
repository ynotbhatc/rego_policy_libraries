package nerc_cip.cip_013_parts_test

import rego.v1

import data.nerc_cip.cip_013 as c

# Audit 2026-11-28 (M5). One input that meets every CIP-013-2 requirement part the module
# evaluates, and, per part, inputs that break only that fact. The parity tests matched a
# sentence on empty input and could not see whether a part passes or fails on a given fact.

now := time.parse_rfc3339_ns("2026-11-29T12:00:00Z")

ns_per_day := 86400000000000

rep(doc) := r if {
	r := c.report with input as doc with time.now_ns as now
}

all_pass := {
	"supply_chain_plan": {
		"documented": true,
		"approved": true,
		"current": true,
		"cip_senior_manager_approved": true,
		"vendor_requirements_defined": true,
		"last_review_date": "2026-06-01T00:00:00Z",
		"approval_date": "2026-06-01T00:00:00Z",
		"processes": {
			"vendor_vulnerability_notification": true,
			"notification_response_procedures": true,
			"vendor_incident_notification": true,
			"incident_escalation_procedures": true,
			"software_integrity_verification": true,
			"hash_or_signature_verification": true,
			"vendor_provided_verification_method": true,
			"vendor_incident_coordination": true,
			"information_sharing_agreements": true,
			"vendor_remote_access_policy": true,
			"vendor_remote_access_monitoring": true,
			"vendor_remote_access_logging": true,
			"vendor_remote_access_control": true,
		},
	},
	"vendors": [
		{"vendor_id": "V1", "criticality_level": "high"},
		{"vendor_id": "V2", "criticality_level": "low"},
	],
	"vendor_risk_assessments": {"V1": {
		"completed": true,
		"completion_date": "2025-01-01T00:00:00Z",
		"risks_identified": true,
		"mitigation_plan_exists": true,
		"covers": {
			"vulnerability_disclosure_capability": true,
			"incident_response_capability": true,
			"software_development_practices": true,
			"third_party_dependencies": true,
		},
	}},
	"vendor_contracts": {"V1": {
		"security_requirements_included": true,
		"vulnerability_notification_clause": true,
		"incident_notification_clause": true,
		"software_integrity_requirements": true,
		"right_to_audit_clause": true,
	}},
	"supply_chain_monitoring": {
		"enabled": true,
		"threat_intelligence": true,
		"vulnerability_tracking": true,
		"incident_detection": true,
		"vendor_bulletin_monitoring": true,
		"ics_cert_advisory_monitoring": true,
		"response_process_documented": true,
	},
	"supply_chain_incident_response": {
		"procedures_documented": true,
		"vendor_contacts_current": true,
		"information_sharing_agreements": true,
		"coordination_tested": true,
	},
}

# JSON-patch one leaf; "remove" when value is the marker "<absent>"
set_leaf(doc, path, value) := json.patch(doc, [{"op": "remove", "path": path}]) if value == "<absent>"

else := json.patch(doc, [{"op": "replace", "path": path, "value": value}])

# an "advisory" entry is reported and not scored (validation 2026-12-25): it is not a failed part
failed_parts(r) := {k | some k, v in r.requirements; v != true; not contains(k, "advisory")}

labels(r) := {v.requirement | some v in r.violations}

# requirement key -> violation label the part reports under
label := {
	"R1_plan_implemented": "R1",
	"R1_1_vendor_risk_assessments": "R1.1",
	"R1_1_vendor_assessments_comprehensive": "R1.1",
	"R1_1_advisory_reassessed_within_3_years": "R1.1",
	"R1_2_1_incident_notification": "R1.2.1",
	"R1_2_2_incident_coordination": "R1.2.2",
	"R1_2_2_ir_coordination": "R1.2.2",
	"R1_2_4_vuln_notification": "R1.2.4",
	"R1_2_5_software_authenticity": "R1.2.5",
	"R1_2_6_vendor_remote_access": "R1.2.6",
	"R2_vendor_contracts": "R2",
	"R2_supporting_supply_chain_monitoring": "R2",
	"R2_supporting_vendor_notification_monitoring": "R2",
	"R3_plan_review_current": "R3",
	"R3_senior_manager_approved": "R3",
}

plan := "/supply_chain_plan"

proc := "/supply_chain_plan/processes"

vra := "/vendor_risk_assessments/V1"

vc := "/vendor_contracts/V1"

mon := "/supply_chain_monitoring"

sir := "/supply_chain_incident_response"

# requirement key -> boolean facts that, broken alone, must fail it
bool_facts := {
	"R1_plan_implemented": [
		concat("/", [plan, "documented"]),
		concat("/", [plan, "approved"]),
		concat("/", [plan, "current"]),
		concat("/", [plan, "vendor_requirements_defined"]),
	],
	"R1_1_vendor_risk_assessments": [
		concat("/", [vra, "completed"]),
		concat("/", [vra, "risks_identified"]),
		concat("/", [vra, "mitigation_plan_exists"]),
	],
	"R1_1_vendor_assessments_comprehensive": [
		concat("/", [vra, "covers/vulnerability_disclosure_capability"]),
		concat("/", [vra, "covers/incident_response_capability"]),
		concat("/", [vra, "covers/software_development_practices"]),
		concat("/", [vra, "covers/third_party_dependencies"]),
	],
	"R1_2_1_incident_notification": [
		concat("/", [proc, "vendor_incident_notification"]),
		concat("/", [proc, "incident_escalation_procedures"]),
	],
	"R1_2_2_incident_coordination": [
		concat("/", [proc, "vendor_incident_coordination"]),
		concat("/", [proc, "information_sharing_agreements"]),
	],
	"R1_2_2_ir_coordination": [
		concat("/", [sir, "procedures_documented"]),
		concat("/", [sir, "vendor_contacts_current"]),
		concat("/", [sir, "information_sharing_agreements"]),
		concat("/", [sir, "coordination_tested"]),
	],
	"R1_2_4_vuln_notification": [
		concat("/", [proc, "vendor_vulnerability_notification"]),
		concat("/", [proc, "notification_response_procedures"]),
	],
	"R1_2_5_software_authenticity": [
		concat("/", [proc, "software_integrity_verification"]),
		concat("/", [proc, "hash_or_signature_verification"]),
		concat("/", [proc, "vendor_provided_verification_method"]),
	],
	"R1_2_6_vendor_remote_access": [
		concat("/", [proc, "vendor_remote_access_policy"]),
		concat("/", [proc, "vendor_remote_access_monitoring"]),
		concat("/", [proc, "vendor_remote_access_logging"]),
		concat("/", [proc, "vendor_remote_access_control"]),
	],
	"R2_vendor_contracts": [
		concat("/", [vc, "security_requirements_included"]),
		concat("/", [vc, "vulnerability_notification_clause"]),
		concat("/", [vc, "incident_notification_clause"]),
		concat("/", [vc, "software_integrity_requirements"]),
		concat("/", [vc, "right_to_audit_clause"]),
	],
	"R2_supporting_supply_chain_monitoring": [
		concat("/", [mon, "enabled"]),
		concat("/", [mon, "threat_intelligence"]),
		concat("/", [mon, "vulnerability_tracking"]),
		concat("/", [mon, "incident_detection"]),
	],
	"R2_supporting_vendor_notification_monitoring": [
		concat("/", [mon, "vendor_bulletin_monitoring"]),
		concat("/", [mon, "ics_cert_advisory_monitoring"]),
		concat("/", [mon, "response_process_documented"]),
	],
	"R3_senior_manager_approved": [concat("/", [plan, "cip_senior_manager_approved"])],
}

# a leaf read by more than one part: the other parts it also fails
co_flip := {concat("/", [plan, "cip_senior_manager_approved"]): {"R1_plan_implemented"}}

# requirement key -> dated facts and the age in days the part allows
date_facts := {
	"R3_plan_review_current": {concat("/", [plan, "last_review_date"]): 455},
	"R3_senior_manager_approved": {concat("/", [plan, "approval_date"]): 455},
}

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
	not r.requirements[key] == true
}

test_all_pass_meets_every_part if {
	r := rep(all_pass)
	r.compliant == true
	every _, v in r.requirements {
		v == true
	}
	count(r.violations) == 0
}

test_every_evaluated_part_has_a_mutation if {
	r := rep(all_pass)
	object.keys(r.requirements) == object.keys(label)
	object.keys(r.requirements) == (object.keys(bool_facts) | object.keys(date_facts)) | _named_parts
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

# The vendor inventory is the evidence every per-vendor part reads: no inventory, or one of
# the wrong type, is a finding for each, not a vacuous pass.
test_vendor_inventory_missing_fails_per_vendor_parts if {
	every value in ["<absent>", null, "false", {}] {
		r := rep(set_leaf(all_pass, "/vendors", value))
		failed_parts(r) == {"R1_1_vendor_risk_assessments", "R1_1_vendor_assessments_comprehensive", "R2_vendor_contracts"}
		r.compliant == false
		labels(r) == {"R1.1", "R2"}
	}
}

# An empty inventory states that there are no vendors: nothing per vendor to judge.
test_empty_vendor_inventory_passes_per_vendor_parts if {
	r := rep(set_leaf(all_pass, "/vendors", []))
	r.compliant == true
}

# A high or medium vendor with no assessment or no contract fails the parts that read it.
test_vendor_without_records_fails if {
	r := rep(set_leaf(all_pass, "/vendor_risk_assessments/V1", "<absent>"))
	failed_parts(r) == {"R1_1_vendor_risk_assessments", "R1_1_vendor_assessments_comprehensive"}
	r2 := rep(set_leaf(all_pass, "/vendor_contracts/V1", "<absent>"))
	failed_parts(r2) == {"R2_vendor_contracts"}
}

# A low criticality vendor is out of scope.
test_low_vendor_without_records_passes if {
	doc := json.patch(all_pass, [{"op": "add", "path": "/vendors/-", "value": {"vendor_id": "V3", "criticality_level": "low"}}])
	rep(doc).compliant == true
}

# A system or vendor nobody rated may be in scope, so it is judged: without evidence for it the report is not compliant.
test_vendor_with_undeclared_criticality_is_judged if {
	doc := json.patch(all_pass, [{"op": "add", "path": "/vendors/-", "value": {"vendor_id": "V4"}}])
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

# Tested by name below: the R1.1 completion date (no interval) and the advisory 3-year reassessment.
_named_parts := {"R1_1_vendor_risk_assessments", "R1_1_advisory_reassessed_within_3_years"}

_vra_date := concat("/", [vra, "completion_date"])

# Finding #20 (validation 2026-12-25): CIP-013-2 R1.1 sets no reassessment interval. An old assessment still meets
# R1.1; only the advisory 3-year check of this library reports it.
test_r1_1_old_assessment_is_advisory_only if {
	r := rep(set_leaf(all_pass, _vra_date, "2015-01-01T00:00:00Z"))
	r.requirements.R1_1_vendor_risk_assessments == true
	r.requirements.R1_1_advisory_reassessed_within_3_years == false
	r.compliant == true
	count(r.violations) == 0
}

test_r1_1_completion_date_must_be_a_past_date if {
	every value in ["<absent>", null, "false", "not-a-date", true, now + ns_per_day] {
		r := rep(set_leaf(all_pass, _vra_date, value))
		r.requirements.R1_1_vendor_risk_assessments == false
		r.compliant == false
	}
}
