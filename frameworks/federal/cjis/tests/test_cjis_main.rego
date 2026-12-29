# Tests for the FBI CJIS Security Policy v6.1 master orchestrator.
package cjis.main_test

import rego.v1

import data.cjis.main

_areas := {
	"information_exchange": data.cjis.information_exchange.requirements,
	"access_control": data.cjis.access_control.requirements,
	"security_awareness_training": data.cjis.security_awareness_training.requirements,
	"auditing_accountability": data.cjis.auditing_accountability.requirements,
	"assessment_authorization_monitoring": data.cjis.assessment_authorization_monitoring.requirements,
	"configuration_management": data.cjis.configuration_management.requirements,
	"identification_authentication": data.cjis.identification_authentication.requirements,
	"incident_response": data.cjis.incident_response.requirements,
	"media_protection": data.cjis.media_protection.requirements,
	"physical_protection": data.cjis.physical_protection.requirements,
	"personnel_security": data.cjis.personnel_security.requirements,
	"system_services_acquisition": data.cjis.system_services_acquisition.requirements,
	"systems_communications_protection": data.cjis.systems_communications_protection.requirements,
	"system_information_integrity": data.cjis.system_information_integrity.requirements,
	"mobile_devices": data.cjis.mobile_devices.requirements,
}

# Fully-attested input built from every area's own control set.
all_true := {"cjis": {area: {"controls": {id: true | some id, _ in reqs}} |
	some area, reqs in _areas
}}

test_empty_input_all_gaps if {
	r := main.compliance_report with input as {}
	r.policy_areas_evaluated == 15
	r.policy_areas_total == 20
	count(r.policy_areas) == 15
	r.total_requirements == 77
	r.violation_count == 77
	r.requirements_met == 0
	r.assessed_checks_compliant == false
	r.compliant == false
}

# Everything assessed is met, and the report still does not claim the whole policy.
test_fully_attested_is_partial_not_compliant if {
	r := main.compliance_report with input as all_true
	r.violation_count == 0
	r.failed_controls == 0
	r.requirements_met == r.total_requirements
	r.assessed_checks_compliant == true
	r.scope == "partial"
	r.assessed_controls < r.standard_total
	r.compliant == false
	every _, a in r.policy_areas {
		a.compliant == false
		a.assessed_checks_compliant == true
	}
}

# The verdict is a rule, not a constant: it is true when nothing is left unassessed.
test_compliant_needs_full_coverage if {
	main.compliant with input as all_true with main.not_assessed as set()
	not main.compliant with input as {} with main.not_assessed as set()
}

test_single_area_gap_propagates if {
	dropped := json.remove(all_true, ["/cjis/access_control/controls/AC-7"])
	r := main.compliance_report with input as dropped
	r.violation_count == 1
	r.failed_controls == 1
	r.assessed_checks_compliant == false
	r.policy_areas["Access Control"].gaps == 1
	r.policy_areas["Access Control"].assessed_checks_compliant == false
	r.policy_areas["Media Protection"].assessed_checks_compliant == true
}

# A non-object controls payload must not shrink total_requirements:
# every id stays counted (as unmet) and the report stays self-consistent.
test_malformed_attestation_keeps_totals if {
	every bad in ["all attested", [true], null, 1] {
		r := main.compliance_report with input as {"cjis": {"access_control": {"controls": bad}}}
		r.total_requirements == 77
		r.requirements_met == 0
		r.violation_count == 77
		r.compliant == false
	}
}

# Contract (#287, #324): the report carries a numeric total_controls, equal
# to the framework's own total, with and without input.
test_report_carries_numeric_total_controls if {
	r := main.compliance_report with input as {}
	is_number(r.total_controls)
	r.total_controls == r.total_requirements
}

test_report_names_the_edition if {
	r := main.compliance_report with input as {}
	r.standard == "CJIS Security Policy v6.1"
	contains(r.edition, "2026-06-25")
}

# A complete v5.9.x payload: the ids that mean something else in v6.1 must not pass anything.
_v59 := {"cjis": {
	"access_control": {"requirements": {sprintf("AC-%d", [i]): true | some i in numbers.range(1, 7)}},
	"identification_authentication": {"requirements": {sprintf("IA-%d", [i]): true | some i in numbers.range(1, 7)}},
	"configuration_management": {"requirements": {sprintf("CM-%d", [i]): true | some i in numbers.range(1, 7)}},
	"incident_response": {"requirements": {sprintf("IR-%d", [i]): true | some i in numbers.range(1, 8)}},
	"media_protection": {"requirements": {sprintf("MP-%d", [i]): true | some i in numbers.range(1, 7)}},
	"personnel_security": {"requirements": {sprintf("PS-%d", [i]): true | some i in numbers.range(1, 8)}},
	"systems_communications_protection": {"requirements": {sprintf("SC-%d", [i]): true | some i in numbers.range(1, 12)}},
	"formal_audits": {"requirements": {sprintf("FA-%d", [i]): true | some i in numbers.range(1, 6)}},
}}

test_v59_payload_passes_nothing if {
	r := main.compliance_report with input as _v59
	r.passed_controls == 0
	r.violation_count == 77
	r.compliant == false
	r.legacy_input_areas == object.keys(_v59.cjis)
}

test_no_legacy_areas_on_current_input if {
	r := main.compliance_report with input as all_true
	r.legacy_input_areas == set()
	e := main.compliance_report with input as {}
	e.legacy_input_areas == set()
}

# Every id is in one area only, and the assessed and unassessed units together are the policy.
test_index_is_consistent if {
	r := main.compliance_report with input as {}
	assessed := {id | some reqs in _areas; some id, _ in reqs}
	sum([count(reqs) | some reqs in _areas]) == count(assessed)
	assessed & r.not_assessed == set()
	count(assessed | r.not_assessed) == r.standard_total
	r.standard_total == 314
	count(r.not_assessed) == 237
}

# Units per control family, counted from the text of v6.1.
_family_sizes := {
	"AC": 40,
	"AT": 7,
	"AU": 17,
	"CA": 10,
	"CM": 24,
	"CP": 23,
	"IA": 25,
	"IR": 15,
	"MA": 9,
	"MP": 7,
	"PE": 19,
	"PL": 8,
	"PS": 9,
	"RA": 9,
	"SA": 18,
	"SC": 26,
	"SI": 21,
	"SR": 7,
}

test_family_sizes_match_the_policy if {
	every fam, n in _family_sizes {
		count({id | some id in main.standard_controls; startswith(id, concat("", [fam, "-"]))}) == n
	}
	sum([n | some n in _family_sizes]) == 294
	count({id | some id in main.standard_controls; startswith(id, "5.")}) == 20
}

# Listed in the policy's List of Priorities, but without text in the policy.
test_ids_without_text_are_not_counted if {
	main.standard_controls & {"RA-3(1)", "SR-3", "SR-6", "SR-11", "SR-11(1)", "SR-11(2)"} == set()
	"IA-0" in main.standard_controls
}

# Multi-factor authentication is IA-2(1) and IA-2(2); IA-2 is unique identification.
test_mfa_is_filed_under_the_enhancements if {
	r := main.compliance_report with input as json.remove(all_true, ["/cjis/identification_authentication/controls/IA-2(1)"])
	r.violation_count == 1
	some msg in r.violations
	contains(msg, "IA-2(1): Multi-factor authentication")
	not contains(data.cjis.identification_authentication.requirements["IA-2"].title, "ulti-factor")
}
