package nerc_cip_cip015_test

import rego.v1

import data.nerc_cip_cip015 as c

# Validation 2026-10-17: scope filter, AND-ed sub-requirements, evidence required.

now_rfc := time.format([time.now_ns(), "UTC", "2006-01-02T15:04:05Z07:00"])

good_system := {
	"system_id": "S1",
	"esp_name": "ESP-1",
	"impact_categorization": "high",
	"has_external_routable_connectivity": true,
	"network_baseline": {"established": true, "documented": true},
	"anomaly_detection": {"implemented": true, "covers_esp": true},
	"malicious_comm_detection": {"capability_documented": true, "tools": ["ids"]},
	"response_process": {"documented": true, "includes_notification": true, "includes_investigation": true},
	"network_data_feeds": {"implemented": true, "risk_based_rationale_documented": true},
}

base := {"insm": {
	"systems": [good_system],
	"categorization_review_date": now_rfc,
	"documentation_review": {"documented": true, "reviewer": "r", "last_review_date": now_rfc},
	"data_retention": {"process_documented": true, "retains_anomalous_data_until_action_complete": true},
	"data_protection": {"process_documented": true, "mitigates_unauthorized_deletion_or_modification": true},
}}

test_good_inventory_compliant if {
	c.cip_015_compliant with input as base
	c.cip_015_score == 100 with input as base
}

test_low_impact_system_does_not_fail_r1 if {
	low := {"system_id": "L1", "impact_categorization": "low"}
	i := json.patch(base, [{"op": "add", "path": "/insm/systems/-", "value": low}])
	c.r1_systems_identified with input as i
	c.cip_015_compliant with input as i
}

test_no_erc_system_does_not_fail_r1 if {
	noerc := {"system_id": "N1", "impact_categorization": "medium", "has_external_routable_connectivity": false}
	i := json.patch(base, [{"op": "add", "path": "/insm/systems/-", "value": noerc}])
	c.r1_systems_identified with input as i
}

test_applicable_system_without_esp_name_fails_r1 if {
	i := json.remove(base, ["insm/systems/0/esp_name"])
	not c.r1_systems_identified with input as i
}

# Validation 2026-12-25: the network baseline is one example of R1.2 evidence (M1), not a requirement. It is
# reported as a supporting check and does not decide the verdict.
test_baseline_documented_but_not_established_is_supporting_only if {
	i := json.patch(base, [{"op": "replace", "path": "/insm/systems/0/network_baseline/established", "value": false}])
	not c.supporting_network_baseline with input as i
	c.cip_015_compliant with input as i
	count(c.cip_015_violations) == 0 with input as i
	some f in c.supporting_findings with input as i
	contains(f.description, "Network baseline")
}

test_established_but_not_documented_baseline_is_a_violation if {
	i := json.patch(base, [{"op": "replace", "path": "/insm/systems/0/network_baseline/documented", "value": false}])
	not c.supporting_network_baseline with input as i
	not c.supporting_r1_implementation_checks with input as i
	v := c.r2_violations with input as i
	count(v) == 1
}

test_anomaly_detection_must_cover_esp if {
	i := json.patch(base, [{"op": "replace", "path": "/insm/systems/0/anomaly_detection/covers_esp", "value": false}])
	not c.r2_2_compliant with input as i
	not c.supporting_r1_implementation_checks with input as i
}

test_malicious_comm_tools_supporting_only if {
	i := json.patch(base, [{"op": "replace", "path": "/insm/systems/0/malicious_comm_detection/tools", "value": []}])
	not c.supporting_malicious_comm_detection with input as i
	c.cip_015_compliant with input as i
}

test_response_process_needs_all_elements if {
	i := json.patch(base, [{"op": "replace", "path": "/insm/systems/0/response_process/includes_investigation", "value": false}])
	not c.r2_4_compliant with input as i
	not c.supporting_r1_implementation_checks with input as i
}

test_no_systems_r2_not_compliant if {
	not c.supporting_r1_implementation_checks with input as {}
	not c.supporting_r1_implementation_checks with input as {"insm": {"systems": []}}
}

# Audit 2026-11-28 (M5): the system id, ESP name and reviewer are non-empty strings, the tools
# a non-empty list and the systems a list; a bare reference or count() of a string passed.
test_typed_identifiers_required if {
	every path in [["insm", "systems", 0, "system_id"], ["insm", "systems", 0, "esp_name"], ["insm", "documentation_review", "reviewer"]] {
		every value in ["", 1, true, null] {
			i := json.patch(base, [{"op": "replace", "path": concat("/", ["", concat("/", [sprintf("%v", [p]) | some p in path])]), "value": value}])
			not c.cip_015_compliant with input as i
		}
	}
}

test_tools_must_be_a_non_empty_list if {
	every value in ["ids", {"a": 1}, [], null] {
		i := json.patch(base, [{"op": "replace", "path": "/insm/systems/0/malicious_comm_detection/tools", "value": value}])
		not c.supporting_malicious_comm_detection with input as i
	}
}

test_systems_must_be_a_list_and_report_stays_defined if {
	every value in ["false", null, 1, {}] {
		i := json.patch(base, [{"op": "replace", "path": "/insm/systems", "value": value}])
		not c.r1_systems_identified with input as i
		r := c.cip_015_compliance_report with input as i
		r.systems_assessed == 0
	}
}

# ---- Validation 2026-12-25: R1 Part 1.1, R2 and R3 decide the verdict ---------------

test_good_inventory_meets_r1_r2_r3 if {
	c.requirement_r1 with input as base
	c.requirement_r2 with input as base
	c.requirement_r3 with input as base
	r := c.cip_015_compliance_report with input as base
	r.not_implemented == []
	r.applicable == true
}

test_part_1_1_feeds_and_rationale_required if {
	every f in ["implemented", "risk_based_rationale_documented"] {
		every value in [false, null, "true"] {
			i := json.patch(base, [{"op": "replace", "path": sprintf("/insm/systems/0/network_data_feeds/%s", [f]), "value": value}])
			not c.part_1_1 with input as i
			not c.cip_015_compliant with input as i
			some v in c.cip_015_violations with input as i
			v.sub_requirement == "R1.1"
		}
	}
	i := json.remove(base, ["insm/systems/0/network_data_feeds"])
	not c.cip_015_compliant with input as i
}

test_r2_retention_required if {
	every f in ["process_documented", "retains_anomalous_data_until_action_complete"] {
		i := json.patch(base, [{"op": "replace", "path": sprintf("/insm/data_retention/%s", [f]), "value": false}])
		not c.requirement_r2 with input as i
		not c.cip_015_compliant with input as i
		some v in c.cip_015_violations with input as i
		v.requirement == "R2"
	}
	not c.cip_015_compliant with input as json.remove(base, ["insm/data_retention"])
}

test_r3_protection_required if {
	every f in ["process_documented", "mitigates_unauthorized_deletion_or_modification"] {
		i := json.patch(base, [{"op": "replace", "path": sprintf("/insm/data_protection/%s", [f]), "value": "yes"}])
		not c.requirement_r3 with input as i
		not c.cip_015_compliant with input as i
		some v in c.cip_015_violations with input as i
		v.requirement == "R3"
	}
	not c.cip_015_compliant with input as json.remove(base, ["insm/data_protection"])
}

test_review_intervals_are_supporting_only if {
	i := json.patch(base, [
		{"op": "replace", "path": "/insm/categorization_review_date", "value": "2000-01-01T00:00:00Z"},
		{"op": "replace", "path": "/insm/documentation_review/last_review_date", "value": "2000-01-01T00:00:00Z"},
	])
	not c.r1_annual_review_current with input as i
	not c.r3_review_current with input as i
	c.cip_015_compliant with input as i
	count(c.supporting_findings) == 2 with input as i
}

# ---- Section 4.2.3.6 exemption ------------------------------------------------------

test_exempt_when_every_system_low_or_medium_without_erc if {
	i := {"bes_cyber_systems": [
		{"system_id": "L1", "impact_level": "low"},
		{"system_id": "M1", "impact_categorization": "medium", "has_external_routable_connectivity": false},
	]}
	c.not_applicable with input as i
	c.cip_015_compliant with input as i
	c.cip_015_violations == [] with input as i
	r := c.cip_015_compliance_report with input as i
	r.applicable == false
}

test_not_exempt_with_high_medium_erc_or_unrated if {
	every row in [
		{"system_id": "H1", "impact_level": "high"},
		{"system_id": "M1", "impact_level": "medium", "has_external_routable_connectivity": true},
		{"system_id": "M2", "impact_level": "medium"},
		{"system_id": "M3", "impact_level": "medium", "has_external_routable_connectivity": "false"},
		{"system_id": "U1"},
		{"system_id": "U2", "impact_level": "unknown"},
	] {
		i := {"bes_cyber_systems": [{"system_id": "L1", "impact_level": "low"}, row]}
		not c.not_applicable with input as i
		not c.cip_015_compliant with input as i
	}
	not c.not_applicable with input as {}
	not c.not_applicable with input as {"bes_cyber_systems": []}
}

test_not_exempt_when_another_record_rates_a_system_in_scope if {
	i := {
		"bes_cyber_systems": [{"system_id": "L1", "impact_level": "low"}],
		"insm": {"systems": [{"system_id": "H9", "impact_categorization": "high", "has_external_routable_connectivity": true}]},
	}
	not c.not_applicable with input as i
	not c.cip_015_compliant with input as i
}
