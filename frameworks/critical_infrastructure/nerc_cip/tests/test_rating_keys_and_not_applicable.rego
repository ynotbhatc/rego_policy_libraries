# Regrade 2026-12-20, L4 and L6. nerc_cip.main read impact_level and the CIP sections impact_categorization, so one
# inventory was rated for one and unrated for the other. With only low impact systems the per-system requirements
# of CIP-005, -006, -007, -009 and -010 counted as passed although no system was judged; section 4.2.3.5 of these standards
# exempts such an entity altogether.
package nerc_cip.rating_keys_test

import rego.v1

_fixtures := {
	"cip_005": data.nerc_cip.cip_005_parts_test.all_pass,
	"cip_007": data.nerc_cip.cip_007_parts_test.all_pass,
	"cip_009": data.nerc_cip.cip_009_parts_test.all_pass_dated_from_today,
	"cip_010": data.nerc_cip.cip_010_parts_test.all_pass_dated_from_today,
}

_report(section, doc) := r if r := data.nerc_cip[section].compliance_report with input as doc

# every system of the fixture with the given rating keys instead of its own
_rated(doc, rating) := object.union(doc, {"bes_cyber_systems": [object.union(object.remove(s, ["impact_categorization", "impact_level"]), rating) |
	some s in doc.bes_cyber_systems
]})

_adds_up(r) if (r.passed_controls + r.failed_controls) + r.not_applicable_controls == r.total_controls

test_low_is_not_applicable_under_either_key if {
	# CIP-005 counts 8: its four advisory checks are not scored (validation 2026-12-25)
	every section, n in {"cip_005": 8, "cip_007": 16, "cip_009": 12, "cip_010": 11} {
		every key in ["impact_categorization", "impact_level"] {
			r := _report(section, {"bes_cyber_systems": _rated(_fixtures[section], {key: " Low"}).bes_cyber_systems})
			r.compliant == true
			r.not_applicable_controls == n
			_adds_up(r)
		}
	}
}

test_high_is_judged_under_either_key if {
	every section in ["cip_005", "cip_009", "cip_010"] {
		doc := _fixtures[section]
		every key in ["impact_categorization", "impact_level"] {
			r := _report(section, _rated(doc, {key: "high"}))
			r.compliant == (section == "cip_005") # the low rated systems of the other fixtures have no records
			r.not_applicable_controls == 0
		}
	}
}

# a missing or unreadable rating, or two that differ, keeps the system in scope
_not_low := [{}, {"impact_level": null}, {"impact_level": "zzz"}, {"impact_level": ["low"]}, {"impact_level": "low", "impact_categorization": "high"}, {"impact_level": "low", "impact_categorization": null}]

test_an_unreadable_rating_is_in_scope if {
	every rating in _not_low {
		row := object.union({"system_id": "unlisted"}, rating)
		every section in ["cip_005", "cip_009", "cip_010"] {
			r := _report(section, object.union(_fixtures[section], {"bes_cyber_systems": [row]}))
			r.compliant == false
			r.not_applicable_controls == 0
		}
	}
}

# The main takes each verdict from the section modules (validation 2026-12-25), which read either key.
test_main_reads_either_key if {
	fx := data.nerc_cip_main_parts_test.all_pass
	now := data.nerc_cip_main_parts_test.now
	main := object.union(fx, {"bes_cyber_systems": [fx.bes_cyber_systems[0]]})
	every key in ["impact_categorization", "impact_level"] {
		data.nerc_cip.main.compliance_report.compliant == true with input as _rated(main, {key: "high"}) with time.now_ns as now
	}
	every rating in _not_low {
		data.nerc_cip.main.compliance_report.compliant == false with input as _rated(main, rating) with time.now_ns as now
	}
}

# The 15-minute idle timeout is an advisory check since 2026-12-25 (not a CIP-005-7 part): it is still reported.
_timeout_ok(fx, v) := _report("cip_005", json.patch(fx, [{"op": "replace", "path": "/remote_access/session_management/idle_timeout_minutes", "value": v}])).requirements.R2_advisory_session_timeout

test_idle_timeout_above_zero if {
	fx := _fixtures.cip_005
	every v in [15, 1] {
		_timeout_ok(fx, v) == true
	}
	every v in [0, -1, 16, "15", null] {
		_timeout_ok(fx, v) == false
	}
}

test_lists_of_unreadable_entries if {
	every bad in [[null], [""], [{}], "EAP-1", {"a": "b"}] {
		_report("cip_005", json.patch(_fixtures.cip_005, [{"op": "replace", "path": "/electronic_security_perimeters/ESP-1/electronic_access_points", "value": bad}])).compliant == false
	}
	every bad in [[null], [""], [{}]] {
		# malicious communication tools are a CIP-015 supporting check since 2026-12-25: reported, not deciding
		not data.nerc_cip_cip015.supporting_malicious_comm_detection with input as json.patch(data.nerc_cip_cip015_test.base, [{"op": "replace", "path": "/insm/systems/0/malicious_comm_detection/tools", "value": bad}])
	}
	every key in ["cyber_assets", "functional_obligations"] {
		every bad in [[null], [""], [{}]] {
			r := data.nerc_cip.cip_002.compliance_report with input as json.patch(data.nerc_cip.cip_002_test.base, [{"op": "replace", "path": sprintf("/bes_cyber_systems/0/%s", [key]), "value": bad}])
			r.compliant == false
		}
	}
}

test_senior_manager_is_named if {
	every field in ["name", "title"] {
		every bad in [null, "", " ", true] {
			r := data.nerc_cip.cip_003.compliance_report with input as json.patch(data.nerc_cip.cip_003_test.good, [{"op": "replace", "path": sprintf("/cybersecurity_organization/senior_manager/%s", [field]), "value": bad}])
			r.compliant == false
		}
	}
}

# CIP-003 is the mirror: R1 Part 1.1 is for high and medium, R1 Part 1.2 and R2 for low impact systems, if any.
test_cip_003_class_that_is_absent_is_not_applicable if {
	fx := data.nerc_cip.cip_003_test.good
	every rating, n in {"high": 7, "low": 1} {
		r := _report("cip_003", object.union(fx, {"bes_cyber_systems": [{"system_id": "S1", "impact_level": rating}]}))
		r.compliant == true
		r.not_applicable_controls == n
		_adds_up(r)
	}
}

_simplified_personnel(row) if {
	fx := data.nerc.cip.simplified_parts_test.all_pass
	data.nerc.cip.simplified.personnel_risk_assessment_compliant with input as object.union(fx, {"personnel": array.concat(fx.personnel, [row])})
}

test_simplified_access_level_is_stated if {
	_simplified_personnel({"person_id": "x", "access_level": "none"})
	_simplified_personnel({"person_id": "x", "employment_status": "terminated"})
	every row in [null, "x", {}, {"person_id": "x"}, {"person_id": "x", "access_level": null}] {
		not _simplified_personnel(row)
	}
}

# one system that is not readable and rated low keeps the whole standard in scope
test_one_unrated_system_ends_the_exemption if {
	every section in ["cip_005", "cip_006", "cip_007", "cip_009", "cip_010"] {
		low := {"system_id": "L1", "impact_level": "low"}
		_report(section, {"bes_cyber_systems": [low]}).not_applicable_controls == _report(section, {"bes_cyber_systems": [low]}).total_controls
		every row in [null, "L2", {"system_id": "L2"}, {"system_id": "L2", "impact_level": "lowest"}, {"system_id": "L2", "impact_level": "medium"}] {
			r := _report(section, {"bes_cyber_systems": [low, row]})
			r.compliant == false
			r.failed_controls > 0
			_adds_up(r)
		}
	}
}

test_an_empty_inventory_is_no_evidence if {
	every section in ["cip_007", "cip_009", "cip_010"] {
		r := _report(section, object.union(_fixtures[section], {"bes_cyber_systems": []}))
		r.compliant == false
		r.not_applicable_controls == 0
	}
}

# An entity with only low impact systems: the exempt standards are not applicable through their section modules;
# CIP-002, CIP-003, CIP-012 and CIP-014 are still judged.
test_main_low_only_entity if {
	fx := data.nerc_cip_main_parts_test._low_only
	now := data.nerc_cip_main_parts_test.now
	r := data.nerc_cip.main.compliance_report with input as fx with time.now_ns as now
	r.not_applicable_controls == 10
	_adds_up(r)
	every v in r.violations {
		not regex.match(`^CIP-0(04|05|06|07|08|09|10|11|13|15)`, v.standard)
	}
	r2 := data.nerc_cip.main.compliance_report with input as object.remove(fx, ["categorization_documentation", "cybersecurity_organization"]) with time.now_ns as now
	every std in ["CIP-002", "CIP-003"] {
		some v in r2.violations
		v.standard == std
	}
}

test_rating_spelling if {
	doc := {"bes_cyber_systems": [{"system_id": "S1", "impact_categorization": " High", "impact_level": "high"}]}
	data.nerc_cip.cip_002.all_bes_cyber_systems_categorized with input as doc
	data.nerc_cip_main.all_bes_cyber_systems_categorized with input as doc
	not data.nerc_cip.cip_002.all_bes_cyber_systems_categorized with input as {"bes_cyber_systems": [{"system_id": "S1", "impact_categorization": "High", "impact_level": "low"}]}
}

# CIP-010 R2 Part 2.1 is for high impact BES Cyber Systems
test_medium_only_configuration_monitoring_is_not_applicable if {
	fx := _fixtures.cip_010
	medium := object.remove(object.union(fx, {"bes_cyber_systems": [object.union(object.remove(fx.bes_cyber_systems[0], ["impact_level"]), {"impact_categorization": "medium"})]}), ["configuration_monitoring"])
	r := _report("cip_010", medium)
	r.compliant == true
	r.not_applicable_controls == 2
	_report("cip_010", object.union(medium, {"bes_cyber_systems": [object.remove(medium.bes_cyber_systems[0], ["impact_categorization"])]})).compliant == false
}

# CIP-004: the words are compared without case, and a word nobody knows is a finding
test_cip_004_words if {
	fx := data.nerc_cip.cip_004_parts_test.all_pass_dated_from_today
	every row, want in {
		"left, not revoked": false, "Left, not revoked": false, "unknown status": false, "unknown level": false,
		"no access": true, "spelled access, no training": false,
	} {
		p := {
			"left, not revoked": {"employment_status": "terminated"},
			"Left, not revoked": {"employment_status": " Terminated"},
			"unknown status": {"access_level": "none", "employment_status": "zzz"},
			"unknown level": {"access_level": "admin"},
			"no access": {"access_level": "No Access", "employment_status": "Active"},
			"spelled access, no training": {"access_level": "Authorized_Electronic_Access"},
		}[row]
		_report("cip_004", object.union(fx, {"personnel": array.concat(fx.personnel, [object.union({"person_id": "x", "cyber_security_training": {"record_maintained": true}}, p)])})).compliant == want
	}
	not _simplified_personnel({"person_id": "x", "access_level": "Authorized_Electronic_Access"})
	not _simplified_personnel({"person_id": "x", "access_level": "admin"})
}

# Every control that looks up a record per system fails with a row that names no system, like a system without a
# record. `not input.x[row.system_id].y == true` is undefined there, so CIP-005 R1 and CIP-007 R1.2 and R5.4 passed.
test_a_row_that_names_no_system if {
	every row in [null, {}, "S9", {"impact_categorization": "high"}, {"system_id": "S9"}] {
		r5 := data.nerc_cip.cip_005.unused_ports_disabled with input as _with_row(data.nerc_cip.cip_005_parts_test.all_pass, row)
		r7p := data.nerc_cip.cip_007.physical_io_ports_protected with input as _with_row(data.nerc_cip.cip_007_parts_test.all_pass, row)
		r7d := data.nerc_cip.cip_007.default_passwords_changed with input as _with_row(data.nerc_cip.cip_007_parts_test.all_pass, row)
		r9 := data.nerc_cip.cip_009.recovery_plans_current with input as _with_row(data.nerc_cip.cip_009_parts_test.all_pass_dated_from_today, row)
		[r5, r7p, r7d, r9] == [false, false, false, false]
	}
}

_with_row(doc, row) := object.union(doc, {"bes_cyber_systems": array.concat(doc.bes_cyber_systems, [row])})

# No inventory, or one that is no list, shows nothing about the high and medium impact criteria.
test_cip_002_criteria_need_an_inventory if {
	every inventory in [[], {}, {"a": {"impact_categorization": "low"}}, null, "x"] {
		doc := object.union(data.nerc_cip.cip_002_test.base, {"bes_cyber_systems": inventory})
		not data.nerc_cip.cip_002.high_impact_criteria_documented with input as doc
		not data.nerc_cip.cip_002.medium_impact_criteria_documented with input as doc
	}
	low := {"bes_cyber_systems": [{"system_id": "L1", "impact_categorization": "Low"}]}
	data.nerc_cip.cip_002.high_impact_criteria_documented with input as low
	data.nerc_cip.cip_002.medium_impact_criteria_documented with input as low
}

test_the_simplified_verdict_is_false_not_undefined if {
	data.nerc.cip.simplified.nerc_cip_compliant == false with input as {}
	bad := object.union(data.nerc.cip.simplified_parts_test.all_pass, {"personnel": [{"person_id": "z", "access_level": ["x"]}]})
	data.nerc.cip.simplified.nerc_cip_compliant == false with input as bad
}

# A system rated high or medium outside the inventory contradicts an all-low inventory: no exemption, and CIP-002
# names the system when the inventory does not hold it as high or medium.
test_main_no_exemption_when_another_record_rates_a_system_higher if {
	fx := data.nerc_cip_main_parts_test._low_inventory # insm.systems still rates S1 high
	now := data.nerc_cip_main_parts_test.now
	r := data.nerc_cip.main.compliance_report with input as fx with time.now_ns as now
	r.not_applicable_controls == 0
	some v in r.violations
	v.standard == "CIP-002"
	contains(v.description, "S1")
	r.compliant == false
}

# A high system without records, or a high row that names no system, fails CIP-007, CIP-009 and CIP-010 through their
# section modules.
test_main_high_system_needs_its_records if {
	fx := data.nerc_cip_main_parts_test.all_pass
	now := data.nerc_cip_main_parts_test.now
	every row in [{"system_id": "S3", "impact_level": "high"}, {"impact_level": "high"}, {"system_id": " ", "impact_level": "medium"}] {
		r := data.nerc_cip_main.report with input as object.union(fx, {"bes_cyber_systems": array.concat(fx.bes_cyber_systems, [row])}) with time.now_ns as now
		[r.standards["CIP-007"].compliant, r.standards["CIP-009"].compliant, r.standards["CIP-010"].compliant] == [false, false, false]
	}
	r2 := data.nerc_cip_main.report with input as object.union(fx, {"bes_cyber_systems": array.concat(fx.bes_cyber_systems, [{"system_id": "", "impact_level": "high"}])}) with time.now_ns as now
	r2.standards["CIP-002"].compliant == false
	data.nerc_cip_main.report.overall_compliant with input as fx with time.now_ns as now
}

# Section 4.2.3.5 also stands in CIP-004-7, CIP-008-6, CIP-011-3 and CIP-013-2 (nerc.com PDFs).
test_low_only_exemption_in_cip_004_008_011_013 if {
	low := {"bes_cyber_systems": [{"system_id": "L1", "impact_categorization": " Low"}, {"system_id": "L2", "impact_level": "low"}]}
	every section in ["cip_004", "cip_008", "cip_011", "cip_013"] {
		r := data.nerc_cip[section].compliance_report with input as low
		r.compliant == true
		r.not_applicable_controls == r.total_controls
		r.applicable == false
		_adds_up(r)
		every doc in [
			{"bes_cyber_systems": array.concat(low.bes_cyber_systems, [{"system_id": "M1"}])},
			object.union(low, {"insm": {"systems": [{"system_id": "M1", "impact_categorization": "Medium"}]}}),
			{},
		] {
			r2 := data.nerc_cip[section].compliance_report with input as doc
			r2.compliant == false
			r2.not_applicable_controls == 0
		}
	}
	every section in ["cip_005", "cip_006", "cip_007", "cip_009", "cip_010"] {
		r3 := data.nerc_cip[section].compliance_report with input as object.union(low, {"electronic_access_control_systems": [{"associated_bes_system_id": "M1", "impact_categorization": "high"}]})
		r3.compliant == false # judged: only parts that apply to high impact alone may stay not applicable
		r3.not_applicable_controls < r3.total_controls
	}
}
