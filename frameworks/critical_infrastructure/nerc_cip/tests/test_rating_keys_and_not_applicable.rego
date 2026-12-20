# Regrade 2026-12-20, L4 and L6. nerc_cip.main read impact_level and the CIP sections impact_categorization, so one
# inventory was rated for one and unrated for the other. With only low impact systems the per-system requirements
# of CIP-005, -006, -007, -009 and -010 counted as passed although no system was judged.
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
	every section, n in {"cip_005": 2, "cip_007": 9, "cip_009": 5, "cip_010": 4} {
		every key in ["impact_categorization", "impact_level"] {
			r := _report(section, _rated(_fixtures[section], {key: "low"}))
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
