package nerc_cip_main_parts_test

import rego.v1

# Validation 2026-12-25 (decision 2): nerc_cip_main takes each standard's verdict from its section module. A standard
# whose facts were not supplied is "not assessed" and is not passed.
#
# all_pass is one input that meets all fourteen standards through their section modules. It is put together from the
# section modules' own all-pass fixtures, so a change to what a section needs shows here too; the dates that those
# fixtures take from the clock are fixed below, and the clock is pinned.

# The fixture is written for this clock and then moved to today (all_pass), like the sections' all_pass_dated_from_today,
# so it stays all-pass on any day and for the bad-input check, which evaluates on the real clock.
_written_for := time.parse_rfc3339_ns("2026-11-29T12:00:00Z")

_sections := [
	data.nerc_cip.cip_002_test.base,
	data.nerc_cip.cip_003_test.good,
	data.nerc_cip.cip_004_parts_test.all_pass,
	data.nerc_cip.cip_005_parts_test.all_pass,
	data.nerc_cip.cip_007_parts_test.all_pass,
	data.nerc_cip.cip_008_parts_test.all_pass,
	data.nerc_cip.cip_009_parts_test.all_pass,
	data.nerc_cip.cip_010_parts_test.all_pass,
	data.nerc_cip.cip_011_parts_test.all_pass,
	data.nerc_cip.cip_012_parts_test.all_pass,
	data.nerc_cip.cip_013_parts_test.all_pass,
	data.nerc_cip.cip_014_validation_test.with_stations,
	data.nerc_cip_cip015_test.base,
	_cip_006,
]

_cip_006 := {
	"physical_security_plan": {"documented": true, "approved": true, "scope_defined": true, "psps_identified": true, "last_review_date": "2026-10-01T00:00:00Z", "last_quarterly_review_date": "2026-10-01T00:00:00Z"},
	"physical_security_perimeters": {"S1": {"boundary_defined": true, "access_points_identified": true, "controls_documented": true}},
	"physical_access_controls": [{"control_id": "PAC-1", "authentication_required": true, "authorization_verified": true, "monitoring_enabled": true, "logging_enabled": true, "visitor_escort_required": true}],
	"visitor_control_program": {"documented": true, "escort_procedures": true, "access_logging": true, "identification_required": true, "visitor_log_maintained": true},
	"physical_locations": [{"location_id": "CC-1", "monitoring": {"enabled": true, "recording_enabled": true, "retention_adequate": true, "retention_days": 90}}],
	"physical_access_alerting": {"enabled": true, "unauthorized_attempt_alert": true, "after_hours_alert": true, "response_procedures_documented": true},
	"standalone_bes_cyber_assets": false,
	"protected_cyber_assets": false,
	"electronic_access_control_systems": [{"system_id": "EACMS-1", "associated_bes_system_id": "S1", "impact_categorization": "high", "classification_rationale": "controls ESP-1 access", "physical_protection": {"in_psp": true, "access_controlled": true}}],
	"physical_access_control_systems": [{"system_id": "PACS-1", "associated_bes_system_id": "S1", "impact_categorization": "high", "physical_protection": {"access_controlled": true, "tampering_detection": true}}],
}

_inventory := [
	{"system_id": "S1", "system_name": "EMS", "functional_obligations": ["x"], "cyber_assets": ["a"], "impact_categorization": "high"},
	{"system_id": "S2", "system_name": "RTU", "functional_obligations": ["x"], "cyber_assets": ["b"], "impact_categorization": "low"},
]

_fixed := [
	{"op": "add", "path": "/electronic_security_perimeters/S1", "value": {"defined": true, "boundary_documented": true}},
	{"op": "replace", "path": "/categorization_documentation/last_review_date", "value": "2026-10-01T00:00:00Z"},
	{"op": "replace", "path": "/categorization_documentation/approval_date", "value": "2026-10-01T00:00:00Z"},
	{"op": "replace", "path": "/security_event_alerting/last_review_date", "value": "2026-11-25T00:00:00Z"},
	{"op": "replace", "path": "/communication_monitoring/last_review_date", "value": "2026-11-25T00:00:00Z"},
	{"op": "replace", "path": "/insm/categorization_review_date", "value": "2026-10-01T00:00:00Z"},
	{"op": "replace", "path": "/insm/documentation_review/last_review_date", "value": "2026-10-01T00:00:00Z"},
]

_written := json.patch(object.union(object.union_n(_sections), {"bes_cyber_systems": _inventory}), _fixed)

# Every RFC 3339 date, and every epoch-nanosecond number, moved by the time between _written_for and today.
all_pass := json.patch(_written, [{"op": "replace", "path": path, "value": _moved(value)} |
	[path, value] := walk(_written)
	_is_date(value)
])

_is_date(v) if {
	is_string(v)
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$`, v)
}

_is_date(v) if {
	is_number(v)
	v > 1000000000000000000
}

_moved(v) := time.format([time.parse_rfc3339_ns(v) + (time.now_ns() - _written_for), "UTC", "2006-01-02T15:04:05Z07:00"]) if is_string(v)

_moved(v) := v + (time.now_ns() - _written_for) if is_number(v)

_standards := {sprintf("CIP-%03d", [n]) | some n in numbers.range(2, 15)}

_owned := data.nerc_cip_main._owned_keys

main(doc) := r if {
	r := data.nerc_cip_main.report with input as doc
}

key(doc) := r if {
	r := data.nerc_cip.main.compliance_report with input as doc
}

_status(doc) := {std: s.status | some std, s in main(doc).standards}

# ---- all pass -------------------------------------------------------------------------

test_all_pass_meets_every_standard_through_the_section_modules if {
	data.nerc_cip_main.report.assessed_parts_compliant == true with input as all_pass
	r := main(all_pass)
	r.assessed_parts_compliant == true

	# decision 1 (validation 2026-12-25): parts the section modules do not evaluate (CIP-004 R4 Part 4.2 ...) keep
	# the entry point from stating compliance
	r.overall_compliant == false
	data.nerc_cip.main.compliance_report.compliant == false with input as all_pass
	"R4 Part 4.2 (quarterly verification of authorization records)" in r.requirement_parts_not_assessed["CIP-004"]
	r.standards["CIP-004"].parts_not_assessed == r.requirement_parts_not_assessed["CIP-004"]
	not r.requirement_parts_not_assessed["CIP-002"]
	r.compliance_level == "SUBSTANTIALLY_COMPLIANT"
	r.standards_not_assessed == []
	r.standards_not_applicable == []
	r.assessed_controls == 14
	r.standards_passing == 14
	{std | some std, st in _status(all_pass); st == "compliant"} == _standards
	data.nerc_cip_main.all_violations == [] with input as all_pass
	k := key(all_pass)
	k.compliant == false
	k.failed_controls == 0
	k.passed_controls == 14
}

# ---- not assessed is not passed -----------------------------------------------------------

test_each_standard_without_its_facts_is_not_assessed_and_fails if {
	every std in _standards {
		doc := object.remove(all_pass, _owned[std])
		st := _status(doc)
		st[std] == "not_assessed"
		r := main(doc)
		r.overall_compliant == false
		std in r.standards_not_assessed
		k := key(doc)
		k.compliant == false
		k.failed_controls >= 1
		some v in k.violations
		v.standard == std
		v.status == "not_assessed"
	}
}

# Only the standard without facts changes; the others keep their section verdict (CIP-002 owns the inventory and CIP-004
# the personnel roster that CIP-006 also reads, so they are left out here: without them those sections fail closed).
test_removing_one_standard_leaves_the_others_compliant if {
	every std in _standards - {"CIP-002", "CIP-004"} {
		doc := object.remove(all_pass, _owned[std])
		st := _status(doc)
		{s | some s, v in st; v != "compliant"} == {std}
		k := key(doc)
		k.failed_controls == 1
		k.passed_controls == 13
	}
}

test_empty_input_assesses_nothing if {
	r := main({})
	r.standards_not_assessed == sort([s | some s in _standards])
	r.assessed_controls == 0
	r.overall_compliant == false
	r.compliance_level == "NON_COMPLIANT"
}

# ---- a failing section fails its standard (the wiring test is in test_nerc_cip_main_wiring.rego) ---------

# Real facts: the section's timing logic now runs for the product (CIP-007 R4.4 15-day log review).
test_section_timing_logic_runs_for_the_product if {
	doc := json.patch(all_pass, [{"op": "replace", "path": "/security_event_alerting/last_review_date", "value": "2026-10-01T00:00:00Z"}])
	_status(doc)["CIP-007"] == "non_compliant"
	some v in data.nerc_cip_main.system_security_violations with input as doc
	v.requirement == "R4.4"
	not data.nerc_cip_main.system_security_management_compliant with input as doc
}

# ---- applicability --------------------------------------------------------------------------

# all_pass with the inventory rated low; insm.systems and the EACMS/PACS rows still rate S1 high
_low_inventory := json.patch(all_pass, [{"op": "replace", "path": "/bes_cyber_systems", "value": [
	{"system_id": "S1", "system_name": "EMS", "functional_obligations": ["x"], "cyber_assets": ["a"], "impact_categorization": "low"},
	{"system_id": "S2", "system_name": "RTU", "functional_obligations": ["x"], "cyber_assets": ["b"], "impact_categorization": "low"},
]}])

# every record rated low; no INSM facts (CIP-015 does not apply, section 4.2.3.6)
_low_only := json.patch(object.remove(_low_inventory, ["insm"]), [
	{"op": "replace", "path": "/electronic_access_control_systems/0/impact_categorization", "value": "low"},
	{"op": "replace", "path": "/physical_access_control_systems/0/impact_categorization", "value": "low"},
])

_exempt_when_low := {"CIP-004", "CIP-005", "CIP-006", "CIP-007", "CIP-008", "CIP-009", "CIP-010", "CIP-011", "CIP-013", "CIP-015"}

# Only the inventory: every exempt standard is not applicable (not "not assessed"), the others are not assessed.
test_low_only_inventory_makes_the_exempt_standards_not_applicable if {
	doc := {"bes_cyber_systems": [{"system_id": "L1", "impact_level": "low"}]}
	r := main(doc)
	{s | some s in r.standards_not_applicable} == _exempt_when_low
	{s | some s in r.standards_not_assessed} == {"CIP-003", "CIP-012", "CIP-014"}
	r.overall_compliant == false
}

# A system without a readable rating keeps every standard in scope (decision 6).
test_an_unrated_system_keeps_the_standards_in_scope if {
	every row in [{"system_id": "U1"}, {"system_id": "U2", "impact_level": "unknown"}, {"system_id": "U3", "impact_level": null}] {
		doc := {"bes_cyber_systems": [{"system_id": "L1", "impact_level": "low"}, row]}
		main(doc).standards_not_applicable == []
	}
}

# CIP-015-1 section 4.2.3.6: a medium system without External Routable Connectivity does not bring CIP-015 into scope;
# one with ERC, or one whose ERC is not stated, does.
test_cip_015_exemption_reads_erc if {
	no_erc := {"bes_cyber_systems": [{"system_id": "M1", "impact_level": "medium", "has_external_routable_connectivity": false}]}
	"CIP-015" in main(no_erc).standards_not_applicable
	not "CIP-007" in main(no_erc).standards_not_applicable
	every v in [true, "false", null] {
		doc := {"bes_cyber_systems": [{"system_id": "M1", "impact_level": "medium", "has_external_routable_connectivity": v}]}
		not "CIP-015" in main(doc).standards_not_applicable
	}
}

# Finding #0: in a mixed inventory the low system's records are not judged under CIP-007.
test_low_system_records_are_not_judged_in_a_mixed_inventory if {
	doc := json.patch(all_pass, [
		{"op": "add", "path": "/patch_management/S2", "value": {"patches_applied_or_mitigated": false}},
		{"op": "add", "path": "/malicious_code_protection/S2", "value": {"deployed": false}},
	])
	_status(doc)["CIP-007"] == "compliant"
	vs := data.nerc_cip_main.all_violations with input as doc
	every v in vs {
		not contains(v.description, "S2")
	}
}

# ---- names the product playbook reads --------------------------------------------------------

test_legacy_names_follow_the_section_verdicts if {
	none := {}
	count(data.nerc_cip_main.organization_violations) == 1 with input as none
	count(data.nerc_cip_main.personnel_violations) == 1 with input as none
	count(data.nerc_cip_main.security_perimeter_violations) == 1 with input as none
	count(data.nerc_cip_main.physical_security_violations) == 1 with input as none
	count(data.nerc_cip_main.incident_response_violations) == 1 with input as none
	count(data.nerc_cip_main.information_protection_violations) == 1 with input as none
	not data.nerc_cip_main.all_bes_cyber_systems_categorized with input as none
	not data.nerc_cip_main.system_security_management_compliant with input as none
	not data.nerc_cip_main.recovery_plans_compliant with input as none
	not data.nerc_cip_main.configuration_change_management_compliant with input as none
	not data.nerc_cip_main.communication_protection_implemented with input as none
	data.nerc_cip_main.nerc_cip_compliance_level == "NON_COMPLIANT" with input as none

	every name in ["organization_violations", "personnel_violations", "security_perimeter_violations", "physical_security_violations", "incident_response_violations", "information_protection_violations"] {
		count(data.nerc_cip_main[name]) == 0 with input as all_pass
	}
	data.nerc_cip_main.all_bes_cyber_systems_categorized with input as all_pass
	data.nerc_cip_main.system_security_management_compliant with input as all_pass
	data.nerc_cip_main.recovery_plans_compliant with input as all_pass
	data.nerc_cip_main.configuration_change_management_compliant with input as all_pass
	data.nerc_cip_main.communication_protection_implemented with input as all_pass
}

# Thirteen of fourteen passing is not COMPLIANT.
test_compliance_level_needs_every_standard if {
	doc := object.remove(all_pass, _owned["CIP-012"])
	data.nerc_cip_main.nerc_cip_compliance_level != "COMPLIANT" with input as doc
}

# Finding #17: an entity without a Control Center, or that is neither a Transmission Owner nor a notified Transmission
# Operator, declares it; only the boolean false makes CIP-012 or CIP-014 not applicable.
test_cip_012_and_cip_014_declared_not_applicable if {
	no_cc := object.union(object.remove(all_pass, _owned["CIP-012"]), {"control_center_communications": {"entity_has_control_centers": false}})
	"CIP-012" in main(no_cc).standards_not_applicable
	main(no_cc).assessed_parts_compliant == true

	not_to := object.union(object.remove(all_pass, _owned["CIP-014"]), {"transmission_risk_assessment": {"registered_transmission_owner": false, "notified_transmission_operator": false}})
	"CIP-014" in main(not_to).standards_not_applicable
	main(not_to).assessed_parts_compliant == true
	not main(not_to).requirement_parts_not_assessed["CIP-014"]

	every v in [null, "false", true] {
		d := object.union(object.remove(all_pass, _owned["CIP-012"]), {"control_center_communications": {"entity_has_control_centers": v}})
		not "CIP-012" in main(d).standards_not_applicable
		main(d).overall_compliant == false
	}
	only_to := object.union(object.remove(all_pass, _owned["CIP-014"]), {"transmission_risk_assessment": {"registered_transmission_owner": false}})
	not "CIP-014" in main(only_to).standards_not_applicable
}

# A CIP-014 station row rated high (the station's impact_level) is not a BES Cyber System rating: an entity whose
# systems are all low keeps the 4.2.3.5 and 4.2.3.6 exemptions (the fixture's station T1 is rated high).
test_station_rating_does_not_end_the_exemptions if {
	_low_only.applicable_transmission_stations[0].impact_level == "high"
	r := main(_low_only)
	{s | some s in r.standards_not_applicable} == _exempt_when_low
	every pkg in ["cip_004", "cip_005", "cip_006", "cip_007", "cip_008", "cip_009", "cip_010", "cip_011", "cip_013"] {
		data.nerc_cip[pkg].report.applicable == false with input as _low_only
	}
	data.nerc_cip_cip015.not_applicable with input as _low_only

	# a BES Cyber System rated high in another record still ends them
	with_insm := object.union(_low_only, {"insm": {"systems": [{"system_id": "S1", "impact_categorization": "high", "has_external_routable_connectivity": true}]}})
	main(with_insm).standards_not_applicable == []
}
