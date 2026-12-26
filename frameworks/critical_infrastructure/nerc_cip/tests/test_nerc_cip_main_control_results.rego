package nerc_cip_main_control_results_test

import rego.v1

import data.nerc_cip.main as key_main
import data.nerc_cip_main as m
import data.nerc_cip_main_parts_test as parts

# The roll-up's control_results (nerc_cip_main, and nerc_cip.main.compliance_report through its report): the union of
# the fourteen section lists, ids unique, rows of an assessed standard unchanged, a standard with a failing row
# exactly when the roll-up counts it failed, the rows in scope equal to the sections' own in-scope totals, and no pass
# on empty input. Inputs: empty, unrelated, the all-standards fixture, that fixture with each standard's facts removed
# in turn (not assessed), and an inventory of low impact systems only.

_section_reports := {
	"CIP-002": data.nerc_cip.cip_002.compliance_report,
	"CIP-003": data.nerc_cip.cip_003.compliance_report,
	"CIP-004": data.nerc_cip.cip_004.compliance_report,
	"CIP-005": data.nerc_cip.cip_005.compliance_report,
	"CIP-006": data.nerc_cip.cip_006.compliance_report,
	"CIP-007": data.nerc_cip.cip_007.compliance_report,
	"CIP-008": data.nerc_cip.cip_008.compliance_report,
	"CIP-009": data.nerc_cip.cip_009.compliance_report,
	"CIP-010": data.nerc_cip.cip_010.compliance_report,
	"CIP-011": data.nerc_cip.cip_011.compliance_report,
	"CIP-012": data.nerc_cip.cip_012.compliance_report,
	"CIP-013": data.nerc_cip.cip_013.compliance_report,
	"CIP-014": data.nerc_cip.cip_014.compliance_report,
	"CIP-015": object.union(data.nerc_cip_cip015.cip_015_compliance_report, {
		"total_controls": data.nerc_cip_cip015.total_controls,
		"not_applicable_controls": data.nerc_cip_cip015.not_applicable_controls,
	}),
}

_failing := {"fail", "evidence_missing", "not_attested"}

_std_of(row) := substring(row.standard, 0, 7)

_rows_of(rows, std) := [r | some r in rows; _std_of(r) == std]

# Problems of the roll-up on one input; empty when every invariant holds.
_problems(doc) := p if {
	rows := m.control_results with input as doc
	counts := m.control_result_counts with input as doc
	status := m._status with input as doc
	sections := _section_reports with input as doc
	k := key_main.compliance_report with input as doc
	p := ((({"duplicate ids" | count(rows) != count({r.id | some r in rows})} | {"ids differ from the union of the sections" |
		{r.id | some r in rows} != {r.id | some _, sr in sections; some r in sr.control_results}
	}) | ({sprintf("rows of assessed %s changed", [std]) |
		some std, st in status
		st in {"compliant", "non_compliant"}
		_rows_of(rows, std) != sections[std].control_results
	} | {sprintf("%s: failing rows disagree with status %s", [std, st]) |
		some std, st in status
		_failing_flag(rows, std) != _failed_flag(st)
	})) | ({"failed standards differ from the roll-up's failed_controls" |
		count({std | some std, _ in status; _has_failing(rows, std)}) != k.failed_controls
	} | {"rows in scope differ from the sections' in-scope totals" |
		count([r | some r in rows; r.in_scope]) != sum([_in_scope_total(st, sections[std]) | some std, st in status])
	})) | ({"control_result_counts disagree with the rows" |
		counts != {s: n | some s in ["pass", "fail", "evidence_missing", "not_attested", "not_applicable"]; n := count([r | some r in rows; r.status == s])}
	} | {"nerc_cip.main.compliance_report does not carry the rows" | k.control_results != rows})
}

_failing_flag(rows, std) if {
	_has_failing(rows, std)
} else := false

_failed_flag(st) if {
	st in {"non_compliant", "not_assessed"}
} else := false

_has_failing(rows, std) if {
	some r in rows
	_std_of(r) == std
	r.status in _failing
}

_in_scope_total("not_applicable", _) := 0

_in_scope_total("not_assessed", sr) := sr.total_controls

_in_scope_total(st, sr) := sr.total_controls - object.get(sr, "not_applicable_controls", 0) if st in {"compliant", "non_compliant"}

_all_low(extra) := object.union({"bes_cyber_systems": [{"system_id": "L1", "impact_categorization": "low"}]}, extra)

test_invariants_on_empty_and_unrelated_input if {
	every doc in [{}, {"unrelated": true}] {
		count(_problems(doc)) == 0
	}
}

test_invariants_on_the_all_pass_fixture if count(_problems(parts.all_pass)) == 0

test_invariants_on_a_low_only_inventory if count(_problems(_all_low({}))) == 0

# One test per standard (each evaluates the fourteen modules once), so no test runs near the 30 s CI timeout.
_without(std) := _problems(object.remove(parts.all_pass, m._owned_keys[std]))

test_invariants_with_cip_002_not_assessed if count(_without("CIP-002")) == 0

test_invariants_with_cip_003_not_assessed if count(_without("CIP-003")) == 0

test_invariants_with_cip_004_not_assessed if count(_without("CIP-004")) == 0

test_invariants_with_cip_005_not_assessed if count(_without("CIP-005")) == 0

test_invariants_with_cip_006_not_assessed if count(_without("CIP-006")) == 0

test_invariants_with_cip_007_not_assessed if count(_without("CIP-007")) == 0

test_invariants_with_cip_008_not_assessed if count(_without("CIP-008")) == 0

test_invariants_with_cip_009_not_assessed if count(_without("CIP-009")) == 0

test_invariants_with_cip_010_not_assessed if count(_without("CIP-010")) == 0

test_invariants_with_cip_011_not_assessed if count(_without("CIP-011")) == 0

test_invariants_with_cip_012_not_assessed if count(_without("CIP-012")) == 0

test_invariants_with_cip_013_not_assessed if count(_without("CIP-013")) == 0

test_invariants_with_cip_014_not_assessed if count(_without("CIP-014")) == 0

test_invariants_with_cip_015_not_assessed if count(_without("CIP-015")) == 0

test_every_standard_has_a_not_assessed_test if {
	object.keys(m._owned_keys) == {
		"CIP-002", "CIP-003", "CIP-004", "CIP-005", "CIP-006", "CIP-007", "CIP-008",
		"CIP-009", "CIP-010", "CIP-011", "CIP-012", "CIP-013", "CIP-014", "CIP-015",
	}
}

# Inputs go through these functions, so this file adds no fixture to the bad-input harness (it names every section).
_rows(doc) := r if {
	r := m.control_results with input as doc
}

_counts(doc) := c if {
	c := m.control_result_counts with input as doc
}

_key_rows(doc) := r if {
	r := key_main.compliance_report.control_results with input as doc
}

_section_row_total(doc) := n if {
	n := sum([count(sr.control_results) | some _, sr in _section_reports]) with input as doc
}

_total_009(doc) := n if {
	n := data.nerc_cip.cip_009.total_controls with input as doc
}

test_all_pass_every_row_passes if {
	counts := _counts(parts.all_pass)
	counts.pass == _section_row_total(parts.all_pass)
	(counts.fail + counts.evidence_missing) + counts.not_attested == 0
}

test_empty_input_passes_nothing if {
	rows := _rows({})
	count(rows) > 0
	every r in rows {
		r.status in {"evidence_missing", "not_attested"}
	}
	_key_rows({}) == rows
}

test_not_assessed_standard_has_no_pass_and_names_the_finding if {
	doc := object.remove(parts.all_pass, m._owned_keys["CIP-009"])
	rows := [r | some r in _rows(doc); startswith(r.standard, "CIP-009")]
	count(rows) == _total_009(doc)
	every r in rows {
		r.status in {"evidence_missing", "not_attested"}
		some f in r.findings
		f.status == "not_assessed"
	}
}

test_ids_carry_the_standard_version if {
	rows := _rows(parts.all_pass)
	{r.standard | some r in rows} == {
		"CIP-002-5.1a", "CIP-003-9", "CIP-004-7", "CIP-005-7", "CIP-006-6", "CIP-007-6", "CIP-008-6",
		"CIP-009-6", "CIP-010-4", "CIP-011-3", "CIP-012-2", "CIP-013-2", "CIP-014-3", "CIP-015-1",
	}
	some r in rows
	r.id == "CIP-007-6 R2_3_patches_applied"
}
