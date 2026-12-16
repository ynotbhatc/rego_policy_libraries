package nerc_cip.per_item_lists_test

import rego.v1

import data.nerc_cip.cip_002
import data.nerc_cip.cip_004
import data.nerc_cip.cip_005
import data.nerc_cip.cip_006
import data.nerc_cip.cip_014

# A per-item requirement check over a list that is absent, not a list or empty judged nothing and read as met:
# on empty input ten requirement flags were true (cip_002 R1_categorization; cip_005 R1_1_systems_in_esp; cip_006
# R1_psps_defined, R1_2_access_controls; cip_014 R4, four R5 flags and R6). Each list below is one the requirement
# needs at least one item of; each bad form of it leaves the flag false and names the missing evidence.

_bad_lists := [null, "none", 0, true, {}, []]

_has_evidence_finding(vs, path) if {
	some v in vs
	startswith(v.description, sprintf("evidence missing — input.%s not collected, not a list or empty", [path]))
}

_without_evidence_finding(vs, path) if not _has_evidence_finding(vs, path)

test_no_requirement_flag_is_true_on_empty_input if {
	every m in [cip_002, cip_005, cip_006, cip_014] {
		r := m.report with input as {}
		every _, ok in r.requirements {
			ok == false
		}
	}
}

test_no_requirement_flag_is_true_without_an_input_document if {
	every m in [cip_002, cip_005, cip_006, cip_014] {
		every _, ok in m.report.requirements {
			ok == false
		}
	}
}

# ── CIP-002 R1 ──
test_cip_002_categorization_needs_the_inventory if {
	every bad in _bad_lists {
		not cip_002.all_bes_cyber_systems_categorized with input as {"bes_cyber_systems": bad}
		_has_evidence_finding(cip_002.violations, "bes_cyber_systems") with input as {"bes_cyber_systems": bad}
	}
	good := {"bes_cyber_systems": [{"impact_categorization": "low"}]}
	cip_002.all_bes_cyber_systems_categorized with input as good
	_without_evidence_finding(cip_002.violations, "bes_cyber_systems") with input as good
	not cip_002.all_bes_cyber_systems_categorized with input as {"bes_cyber_systems": [{"impact_categorization": "unknown"}]}
}

# ── CIP-005 R1.1, R1.3, R1.5, access-attempt logging ──
test_cip_005_systems_in_esp_needs_the_inventory if {
	every bad in _bad_lists {
		not cip_005.all_applicable_systems_in_esp with input as {"bes_cyber_systems": bad}
		_has_evidence_finding(cip_005.violations, "bes_cyber_systems") with input as {"bes_cyber_systems": bad}
	}
	good := {"bes_cyber_systems": [{"system_id": "s1", "impact_categorization": "low"}]}
	cip_005.all_applicable_systems_in_esp with input as good
	_without_evidence_finding(cip_005.violations, "bes_cyber_systems") with input as good
}

test_cip_005_access_point_checks_need_an_access_point if {
	every bad in _bad_lists {
		doc := {"electronic_access_points": bad}
		not cip_005.deny_by_default_implemented with input as doc
		not cip_005.access_attempt_logging with input as doc
		_has_evidence_finding(cip_005.violations, "electronic_access_points") with input as doc
	}
	good := {"electronic_access_points": [{"access_control": {"default_deny": true}, "logging": {"successful_access_logged": true, "failed_access_logged": true}}]}
	cip_005.deny_by_default_implemented with input as good
	cip_005.access_attempt_logging with input as good
	_without_evidence_finding(cip_005.violations, "electronic_access_points") with input as good
}

test_cip_005_esp_monitoring_needs_a_perimeter if {
	every bad in _bad_lists {
		doc := {"electronic_security_perimeter_ids": bad}
		not cip_005.esp_monitoring_enabled with input as doc
		_has_evidence_finding(cip_005.violations, "electronic_security_perimeter_ids") with input as doc
	}
	good := {
		"electronic_security_perimeter_ids": ["esp1"],
		"electronic_security_perimeters": {"esp1": {"monitoring": {"enabled": true, "logging_enabled": true, "alerting_configured": true, "review_process_documented": true}}},
	}
	cip_005.esp_monitoring_enabled with input as good
	_without_evidence_finding(cip_005.violations, "electronic_security_perimeter_ids") with input as good
}

# ── CIP-006 R1, R1.2, R1.4 ──
test_cip_006_perimeters_need_the_inventory if {
	every bad in _bad_lists {
		not cip_006.physical_security_perimeters_defined with input as {"bes_cyber_systems": bad}
		_has_evidence_finding(cip_006.violations, "bes_cyber_systems") with input as {"bes_cyber_systems": bad}
	}
	good := {"bes_cyber_systems": [{"system_id": "s1", "impact_categorization": "low"}]}
	cip_006.physical_security_perimeters_defined with input as good
	_without_evidence_finding(cip_006.violations, "bes_cyber_systems") with input as good
}

test_cip_006_access_controls_need_a_control if {
	every bad in _bad_lists {
		not cip_006.physical_access_controls_implemented with input as {"physical_access_controls": bad}
		_has_evidence_finding(cip_006.violations, "physical_access_controls") with input as {"physical_access_controls": bad}
	}
	good := {"physical_access_controls": [{"authentication_required": true, "authorization_verified": true, "monitoring_enabled": true, "logging_enabled": true, "visitor_escort_required": true}]}
	cip_006.physical_access_controls_implemented with input as good
	_without_evidence_finding(cip_006.violations, "physical_access_controls") with input as good
}

test_cip_006_monitoring_needs_a_location if {
	every bad in _bad_lists {
		not cip_006.physical_access_monitoring_enabled with input as {"physical_locations": bad}
		_has_evidence_finding(cip_006.violations, "physical_locations") with input as {"physical_locations": bad}
	}
	good := {"physical_locations": [{"monitoring": {"enabled": true, "recording_enabled": true, "retention_adequate": true, "retention_days": 90}}]}
	cip_006.physical_access_monitoring_enabled with input as good
	_without_evidence_finding(cip_006.violations, "physical_locations") with input as good
}

# ── CIP-014 R4, R5, R6 ──
_cip_014_station_flags(doc) := flags if {
	flags := [
		cip_014.station_physical_security_plans,
		cip_014.physical_security_plans_developed,
		cip_014.physical_threat_assessments_performed,
		cip_014.plan_development_timely,
		cip_014.plan_implementation_timely,
		cip_014.security_plans_reviewed,
		cip_014.physical_security_plan_third_party_reviewed,
	] with input as doc
}

test_cip_014_station_checks_need_a_station if {
	every bad in _bad_lists {
		doc := {"applicable_transmission_stations": bad}
		every flag in _cip_014_station_flags(doc) {
			flag == false
		}
		_has_evidence_finding(cip_014.violations, "applicable_transmission_stations") with input as doc
	}
}

# The one readable "none": the risk assessment documented that no station is applicable.
test_cip_014_documented_no_stations_is_not_missing_evidence if {
	doc := {"applicable_transmission_stations": [], "transmission_risk_assessment": {"no_applicable_stations_documented": true}}
	every flag in _cip_014_station_flags(doc) {
		flag == true
	}
	_without_evidence_finding(cip_014.violations, "applicable_transmission_stations") with input as doc

	# the string "true" documents nothing
	bad := {"applicable_transmission_stations": [], "transmission_risk_assessment": {"no_applicable_stations_documented": "true"}}
	every flag in _cip_014_station_flags(bad) {
		flag == false
	}
	_has_evidence_finding(cip_014.violations, "applicable_transmission_stations") with input as bad
}

# ── CIP-004 role changes (a helper no verdict reads) ──
test_cip_004_role_change_helper_needs_a_list if {
	not cip_004.access_changed_on_role_change with input as {}
	not cip_004.access_changed_on_role_change with input as {"personnel_role_changes": "none"}
	cip_004.access_changed_on_role_change with input as {"personnel_role_changes": []}
}
