package nerc_cip.cip_002_003_014_bad_input_test

import rego.v1

import data.nerc_cip.cip_002
import data.nerc_cip.cip_003
import data.nerc_cip.cip_014

# Bad input never passes (issue #301). CIP-002 and CIP-014: the report is defined with no input document and
# with a null inventory, and an inventory attribute that is null, a boolean or empty does not identify a system.
# CIP-003: an inventory row without a valid impact categorization shows no impact class absent.

now_rfc := time.format([time.now_ns(), "UTC", "2006-01-02T15:04:05Z07:00"])

cip_002_pass := {
	"bes_cyber_systems": [{"system_id": "S1", "system_name": "EMS", "functional_obligations": ["x"], "cyber_assets": ["a"], "impact_categorization": "low"}],
	"categorization_documentation": {
		"criteria_defined": true,
		"methodology_documented": true,
		"rationale_provided": true,
		"attachment1_used": true,
		"last_review_date": now_rfc,
		"cip_senior_manager_approved": true,
		"approval_date": now_rfc,
	},
	"electronic_access_control_systems": [{"associated_bes_system_id": "S1", "impact_categorization": "low", "classification_rationale": "r"}],
	"physical_access_control_systems": [{"associated_bes_system_id": "S1", "impact_categorization": "low"}],
	"bes_environment_changes": false,
}

_r1_identified := "BES Cyber Systems not fully identified with required attributes"

_has(violations, requirement, description) if {
	some v in violations
	v.requirement == requirement
	v.description == description
}

test_cip_002_pass_fixture if {
	r := cip_002.report with input as cip_002_pass
	r.compliant == true
	r.violation_count == 0
	r.systems == {"total": 1, "high_impact": 0, "medium_impact": 0, "low_impact": 1}
}

# no `with input`: no input document at all
test_cip_002_report_defined_without_input_document if {
	cip_002.report.compliant == false
	cip_002.report.systems.total == 0
	_has(cip_002.report.violations, "R1", _r1_identified)
}

test_cip_002_report_defined_on_null_or_untyped_inventory if {
	every bad in [null, "S1", 3, {"system_id": "S1"}] {
		r := cip_002.report with input as json.patch(cip_002_pass, [{"op": "replace", "path": "/bes_cyber_systems", "value": bad}])
		r.compliant == false
		r.systems.total == 0
		_has(r.violations, "R1", _r1_identified)
	}
}

test_cip_002_report_defined_on_null_top_level_keys if {
	inp := {k: null | some k, _ in cip_002_pass}
	r := cip_002.report with input as inp
	r.compliant == false
	_has(r.violations, "R1", _r1_identified)
}

test_cip_002_system_attributes_must_hold_something if {
	every attr in ["system_id", "system_name", "functional_obligations", "cyber_assets"] {
		every bad in [null, false, true, "", "  ", [], {}] {
			inp := json.patch(cip_002_pass, [{"op": "replace", "path": sprintf("/bes_cyber_systems/0/%s", [attr]), "value": bad}])
			r := cip_002.report with input as inp
			r.compliant == false
			r.requirements.R1_identification == false
			_has(r.violations, "R1", _r1_identified)
		}
		absent := json.patch(cip_002_pass, [{"op": "remove", "path": sprintf("/bes_cyber_systems/0/%s", [attr])}])
		not cip_002.compliant with input as absent
	}
}

test_cip_002_eacms_and_pacs_attributes_must_hold_something if {
	every bad in [null, false, ""] {
		e := json.patch(cip_002_pass, [{"op": "replace", "path": "/electronic_access_control_systems/0/associated_bes_system_id", "value": bad}])
		_has(cip_002.violations, "R1", "One or more EACMS are not associated with a BES Cyber System and classified") with input as e
		er := json.patch(cip_002_pass, [{"op": "replace", "path": "/electronic_access_control_systems/0/classification_rationale", "value": bad}])
		_has(cip_002.violations, "R1", "One or more EACMS are not associated with a BES Cyber System and classified") with input as er
		p := json.patch(cip_002_pass, [{"op": "replace", "path": "/physical_access_control_systems/0/associated_bes_system_id", "value": bad}])
		_has(cip_002.violations, "R1", "One or more PACS are not associated with a BES Cyber System and classified") with input as p
		not cip_002.compliant with input as p
	}
}

# --- CIP-003: applicability from the inventory ---------------------------------------------------------------

test_cip_003_untyped_categorization_shows_no_class_absent if {
	# a low-only inventory: the high/medium topics (R1 Part 1.1) do not apply
	low := {"bes_cyber_systems": [{"system_id": "S1", "impact_categorization": "low"}]}
	cip_003.required_policy_areas_covered with input as low

	# the same row with a categorization that is not high / medium / low: every part applies
	every bad in [null, 5, true, "lowest", "none"] {
		inp := {"bes_cyber_systems": [{"system_id": "S1", "impact_categorization": bad}]}
		not cip_003.inventory_present with input as inp
		not cip_003.high_medium_systems_absent with input as inp
		not cip_003.low_impact_systems_absent with input as inp
		not cip_003.required_policy_areas_covered with input as inp
		not cip_003.low_impact_plan_implemented with input as inp
	}
	no_cat := {"bes_cyber_systems": [{"system_id": "S1"}]}
	not cip_003.required_policy_areas_covered with input as no_cat
	not cip_003.low_impact_plan_implemented with input as no_cat
	mixed := {"bes_cyber_systems": [{"system_id": "S1", "impact_categorization": "low"}, "S2"]}
	not cip_003.required_policy_areas_covered with input as mixed
}

# --- CIP-014 ------------------------------------------------------------------------------------------------

test_cip_014_report_defined_without_input_document if {
	cip_014.report.compliant == false
	cip_014.report.station_summary == {"total_applicable_stations": 0, "stations_with_plans": 0}
}

test_cip_014_report_defined_on_null_station_list if {
	r := cip_014.report with input as {"applicable_transmission_stations": null, "station_security_plans": null, "transmission_risk_assessment": null}
	r.compliant == false
	r.station_summary.total_applicable_stations == 0
}

test_cip_014_station_attributes_must_hold_something if {
	station := {"station_id": "ST1", "station_name": "North", "risk_assessment_reference": "RA-1", "impact_level": "high"}
	cip_014.applicable_stations_identified with input as {"applicable_transmission_stations": [station]}
	every attr in ["station_id", "station_name", "risk_assessment_reference", "impact_level"] {
		every bad in [null, false, ""] {
			inp := {"applicable_transmission_stations": [json.patch(station, [{"op": "replace", "path": sprintf("/%s", [attr]), "value": bad}])]}
			not cip_014.applicable_stations_identified with input as inp
		}
	}
}
