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
	every section, n in {"cip_005": 12, "cip_007": 16, "cip_009": 12, "cip_010": 11} {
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

test_main_reads_either_key if {
	main := data.nerc_cip_main_parts_test.all_pass
	every key in ["impact_categorization", "impact_level"] {
		data.nerc_cip.main.compliance_report.compliant == true with input as _rated(main, {key: "high"})
	}
	every rating in _not_low {
		data.nerc_cip.main.compliance_report.compliant == false with input as _rated(main, rating)
	}
}

test_idle_timeout_above_zero if {
	fx := _fixtures.cip_005
	every v, want in {15: true, 1: true} {
		_report("cip_005", json.patch(fx, [{"op": "replace", "path": "/remote_access/session_management/idle_timeout_minutes", "value": v}])).compliant == want
	}
	every v in [0, -1, 16, "15", null] {
		_report("cip_005", json.patch(fx, [{"op": "replace", "path": "/remote_access/session_management/idle_timeout_minutes", "value": v}])).compliant == false
	}
}

test_lists_of_unreadable_entries if {
	every bad in [[null], [""], [{}], "EAP-1", {"a": "b"}] {
		_report("cip_005", json.patch(_fixtures.cip_005, [{"op": "replace", "path": "/electronic_security_perimeters/ESP-1/electronic_access_points", "value": bad}])).compliant == false
	}
	every bad in [[null], [""], [{}]] {
		r := data.nerc_cip.main.compliance_report with input as json.patch(data.nerc_cip_main_parts_test.all_pass, [{"op": "replace", "path": "/insm/systems/0/malicious_comm_detection/tools", "value": bad}])
		r.compliant == false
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

test_main_low_only_entity if {
	fx := _rated(data.nerc_cip_main_parts_test.all_pass, {"impact_level": "low"})
	gone := ["electronic_access_points", "remote_access", "physical_security_perimeters", "patch_management", "recovery_plans", "baseline_configurations"]
	doc := object.union(object.remove(fx, gone), {"cybersecurity_organization": object.union(fx.cybersecurity_organization, {"low_impact_vendor_remote_access": {"allowed": false}})})
	r := data.nerc_cip.main.compliance_report with input as doc
	r.not_applicable_controls == 5
	_adds_up(r)
	every v in r.violations {
		not regex.match(`^CIP-0(05|06|07|09|10)`, v)
	}

	# CIP-002, CIP-003 and CIP-004 stay
	r2 := data.nerc_cip.main.compliance_report with input as object.remove(doc, ["personnel", "categorization_documentation", "cybersecurity_organization"])
	every std in ["CIP-002", "CIP-003", "CIP-004"] {
		some v in r2.violations
		startswith(v, std)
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
