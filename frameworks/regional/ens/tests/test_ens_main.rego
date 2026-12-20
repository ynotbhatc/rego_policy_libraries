# Tests for ens.main (Esquema Nacional de Seguridad, Real Decreto 311/2022, Anexo II). The figures below are the decree's own,
# counted from the table of Anexo II 2.4 in the BOE text (BOE-A-2022-7191): 73 measures (org 4, op 33, mp 36); 52 apply at
# category BASICA, 68 at MEDIA and 73 at ALTA; reinforcements are required for 3, 29 and 38 of them.

package ens.main_test

import data.ens.index
import data.ens.main
import rego.v1

_cats := ["basica", "media", "alta"]

_progs := {
	"basica": ["security_policy_approved", "roles_assigned", "security_responsible_separate", "applicability_declaration_signed", "conformity_published", "self_assessment_documented", "self_assessment_reviewed"],
	"media": ["security_policy_approved", "roles_assigned", "security_responsible_separate", "applicability_declaration_signed", "conformity_published", "certification_audit_current", "audit_report_reviewed"],
	"alta": ["security_policy_approved", "roles_assigned", "security_responsible_separate", "applicability_declaration_signed", "conformity_published", "certification_audit_current", "audit_report_reviewed"],
}

# one reinforcement attestation set that satisfies every cell of the category: each single one true, the first alternative of
# each one-of group true (the others omitted)
_reinf(c) := {id: o |
	some id, req in index.reinforcements[c]
	o := object.union({r: true | some r in req.all}, {g[0]: true | some g in req.any})
}

_full(c) := {"ens": {
	"category": c,
	"measures": {id: true | some id in index.applies[c]},
	"reinforcements": _reinf(c),
	"programme": {k: true | some k in _progs[c]},
}}

good_basica := _full("basica")

good_media := _full("media")

good_alta := _full("alta")

_r(inp) := r if {
	r := main.compliance_report with input as inp
}

_identity(r) if (r.passed_controls + r.failed_controls) + r.not_applicable_controls == r.total_controls

_mentions(r, id) if {
	some m in r.violations
	startswith(m, concat("", ["ENS ", id, ":"]))
}

_with(inp, path, v) := json.patch(inp, [{"op": "add", "path": path, "value": v}])

_without(inp, path) := json.patch(inp, [{"op": "remove", "path": path}])

# ── the index is the decree's ────────────────────────────────────────────────

test_index_counts_are_the_decrees if {
	count(index.order) == 73
	main.measures_total == 73
	count({id | some id in index.order}) == 73
	count({id | some id in index.order; startswith(id, "org.")}) == 4
	count({id | some id in index.order; startswith(id, "op.")}) == 33
	count({id | some id in index.order; startswith(id, "mp.")}) == 36
	count(index.applies.basica) == 52
	count(index.applies.media) == 68
	count(index.applies.alta) == 73
	index.in_scope_totals == {"basica": 52, "media": 68, "alta": 73}
	count(index.CONTROL_INDEX) == 73
	count(index.family_labels) == 16
	count(index.labels) == 73
	count(index.dimensions) == 73
	index.applies.alta == {id | some id in index.order}
}

test_categories_are_nested if {
	index.applies.basica - index.applies.media == set()
	index.applies.media - index.applies.alta == set()
}

test_index_families if {
	index.by_family["op.pl"] == ["op.pl.1", "op.pl.2", "op.pl.3", "op.pl.4", "op.pl.5"]
	count(index.by_family["op.acc"]) == 6
	count(index.by_family["op.exp"]) == 10
	count(index.by_family["op.ext"]) == 4
	count(index.by_family["op.nub"]) == 1
	count(index.by_family["op.cont"]) == 4
	count(index.by_family["op.mon"]) == 3
	count(index.by_family["mp.if"]) == 7
	count(index.by_family["mp.per"]) == 4
	count(index.by_family["mp.eq"]) == 4
	count(index.by_family["mp.com"]) == 4
	count(index.by_family["mp.si"]) == 5
	count(index.by_family["mp.sw"]) == 2
	count(index.by_family["mp.info"]) == 6
	count(index.by_family["mp.s"]) == 4
	count(index.by_family.org) == 4
	sum([count(m) | some _, m in index.by_family]) == 73
}

test_index_reinforcement_counts if {
	count(index.reinforcements.basica) == 3
	count(index.reinforcements.media) == 29
	count(index.reinforcements.alta) == 38
}

# reinforcements are read per cell, never cumulatively
test_index_reinforcements_read_literally if {
	index.reinforcements.media["op.pl.1"] == {"all": ["R1"], "any": []}
	index.reinforcements.alta["op.pl.1"] == {"all": ["R2"], "any": []}
	index.reinforcements.alta["op.pl.2"] == {"all": ["R1", "R2", "R3"], "any": []}
	index.reinforcements.basica["op.acc.5"] == {"all": [], "any": [["R1", "R2", "R3", "R4"]]}
	index.reinforcements.media["op.acc.5"] == {"all": ["R5"], "any": [["R2", "R3", "R4"]]}
	index.reinforcements.basica["op.acc.6"] == {"all": ["R8", "R9"], "any": [["R1", "R2", "R3", "R4"]]}
	index.reinforcements.alta["op.acc.6"] == {"all": ["R5", "R6", "R7", "R8", "R9"], "any": [["R1", "R2", "R3", "R4"]]}
	index.reinforcements.basica["mp.s.2"] == {"all": [], "any": [["R1", "R2"]]}
	index.reinforcements.alta["mp.s.2"] == {"all": ["R2", "R3"], "any": []}
	index.reinforcements.alta["op.mon.3"] == {"all": ["R1", "R2", "R3", "R4", "R5", "R6"], "any": []}
	object.get(index.reinforcements.basica, "op.pl.1", null) == null
	object.get(index.reinforcements.alta, "org.1", null) == null
}

test_index_not_applicable_cells if {
	not "op.cont.2" in index.applies.basica
	not "op.cont.2" in index.applies.media
	"op.cont.2" in index.applies.alta
	not "op.ext.3" in index.applies.media
	"op.ext.3" in index.applies.alta
	not "mp.info.4" in index.applies.media
	"org.1" in index.applies.basica
}

# ── empty and bad category ───────────────────────────────────────────────────

test_empty_input_fails_closed_at_alta if {
	r := _r({})
	r.compliant == false
	r.assessed_category == "alta"
	r.declared_category == null
	r.total_controls == 73
	r.passed_controls == 0
	r.failed_controls == 73
	r.not_applicable_controls == 0
	_identity(r)
	count(r.control_results) == 73
}

test_no_input_document_fails_closed if {
	r := main.compliance_report with input as null
	r.compliant == false
	r.total_controls == 73
	r.failed_controls == 73
}

test_unknown_category_values_assess_alta if {
	some bad in ["BASICA", "BÁSICA", "Media", "ALTA", "high", "low", "", " alta", null, true, 2, ["alta"], {"c": "alta"}]
	inp := object.union(good_alta, {"ens": {"category": bad}})
	r := _r(inp)
	r.compliant == false
	r.assessed_category == "alta"
	r.total_controls == 73
	r.passed_controls == 72 # the results are fine; the declaration is not
	some m in r.violations
	contains(m, "input.ens.category is missing or is not")
}

test_missing_category_with_alta_data_does_not_pass if {
	inp := _without(good_alta, "/ens/category")
	r := _r(inp)
	r.compliant == false
	r.passed_controls == 72
	r.violation_count == 1
}

test_missing_category_with_basica_data_assesses_alta if {
	inp := _without(good_basica, "/ens/category")
	r := _r(inp)
	r.compliant == false
	r.assessed_category == "alta"
	r.total_controls == 73
	r.failed_controls >= 21 # the 21 measures only ALTA has, and those whose ALTA reinforcements the BASICA data lacks
	_identity(r)
}

# ── all-pass fixtures, one per category ──────────────────────────────────────

test_all_pass_basica if {
	r := _r(good_basica)
	r.compliant == true
	r.assessed_category == "basica"
	r.total_controls == 52
	r.passed_controls == 52
	r.failed_controls == 0
	r.not_applicable_controls == 0
	r.violation_count == 0
	_identity(r)
	count(r.control_results) == 52
}

test_all_pass_media if {
	r := _r(good_media)
	r.compliant == true
	r.total_controls == 68
	r.passed_controls == 68
	r.violation_count == 0
	_identity(r)
}

test_all_pass_alta if {
	r := _r(good_alta)
	r.compliant == true
	r.total_controls == 73
	r.passed_controls == 73
	r.violation_count == 0
	_identity(r)
	r.group_results.org == {"label": "Organisational framework", "total": 4, "passed": 4, "not_applicable": 0, "failed": 0}
	r.group_results.op.total == 33
	r.group_results.mp.total == 36
	count(r.family_results) == 16
}

test_group_results_at_basica if {
	r := _r(good_basica)
	r.group_results.org.total == 4
	r.group_results.op.total + r.group_results.mp.total == 48
}

test_results_for_measures_outside_the_category_are_ignored if {
	inp := _with(good_basica, "/ens/measures/op.cont.2", false)
	r := _r(inp)
	r.compliant == true
	r.total_controls == 52
	r.results_out_of_scope == ["op.cont.2"]
}

test_arithmetic_identity_per_category if {
	some c in _cats
	base := _full(c)
	ids := sort([id | some id in index.applies[c]])
	inp := json.patch(base, [
		{"op": "add", "path": sprintf("/ens/measures/%s", [ids[0]]), "value": false},
		{"op": "add", "path": sprintf("/ens/measures/%s", [ids[1]]), "value": "true"},
		{"op": "remove", "path": sprintf("/ens/measures/%s", [ids[2]])},
		{"op": "remove", "path": sprintf("/ens/measures/%s", [ids[3]])},
		{"op": "add", "path": "/ens/not_applicable", "value": {ids[3]: "not relevant to this system"}},
	])
	r := _r(inp)
	_identity(r)
	r.total_controls == count(index.applies[c])
	r.not_applicable_controls == 1
	r.failed_controls == 3 # false, "true" and removed
	r.passed_controls == count(index.applies[c]) - 4
	r.compliant == false
}

# ── bad values per measure ───────────────────────────────────────────────────

# each measure removed in slices of 20 ids (a cover test checks the slices); exactly that measure must fail
_slice(n) := [id | some i, id in index.order; i >= n * 20; i < (n * 20) + 20]

_removed_one_at_a_time(n) if {
	every id in _slice(n) {
		r := main.failed_control_ids with input as _without(good_alta, concat("", ["/ens/measures/", id]))
		r == [id]
	}
}

test_removal_slices_cover_every_measure if {
	{id | some n in numbers.range(0, 3); some id in _slice(n)} == {id | some id in index.order}
	count(_slice(3)) > 0
	count(_slice(4)) == 0 # test_removal_slice_00 to test_removal_slice_03 are the slices that exist
}

test_removal_slice_00 if _removed_one_at_a_time(0)

test_removal_slice_01 if _removed_one_at_a_time(1)

test_removal_slice_02 if _removed_one_at_a_time(2)

test_removal_slice_03 if _removed_one_at_a_time(3)

_named(r) := {split(m, ":")[0] | some m in r.violations}

test_every_measure_removed_is_named_and_fails if {
	r := _r(_with(good_alta, "/ens/measures", {}))
	r.failed_controls == 73
	r.control_result_counts.evidence_missing == 73
	every id in index.order {
		concat("", ["ENS ", id]) in _named(r)
	}
}

test_every_measure_null_is_named_and_fails if {
	r := _r(_with(good_alta, "/ens/measures", {id: null | some id in index.order}))
	r.failed_controls == 73
	r.control_result_counts.evidence_missing == 73
	every id in index.order {
		concat("", ["ENS ", id]) in _named(r)
	}
}

test_every_measure_as_string_true_fails if {
	r := _r(_with(good_alta, "/ens/measures", {id: "true" | some id in index.order}))
	r.compliant == false
	r.passed_controls == 0
	r.control_result_counts.evidence_invalid == 73
	every id in index.order {
		concat("", ["ENS ", id]) in _named(r)
	}
}

test_every_measure_as_string_false_fails if {
	r := _r(_with(good_alta, "/ens/measures", {id: "false" | some id in index.order}))
	r.compliant == false
	r.control_result_counts.evidence_invalid == 73
}

test_every_measure_as_number_fails if {
	some bad in [0, 1]
	r := _r(_with(good_alta, "/ens/measures", {id: bad | some id in index.order}))
	r.compliant == false
	r.passed_controls == 0
}

test_every_measure_false_is_a_failed_measure if {
	r := _r(_with(good_alta, "/ens/measures", {id: false | some id in index.order}))
	r.control_result_counts.fail == 73
	r.failed_controls == 73
	every id in index.order {
		concat("", ["ENS ", id]) in _named(r)
	}
}

test_one_measure_string_true_names_the_type if {
	r := _r(_with(good_media, "/ens/measures/op.acc.4", "true"))
	r.compliant == false
	r.failed_control_ids == ["op.acc.4"]
	some m in r.violations
	contains(m, "ENS op.acc.4: input.ens.measures[\"op.acc.4\"] is not a boolean (got string)")
}

test_bad_containers if {
	some bad in ["x", 1, null, true, [], ["op.acc.4"]]
	r := _r(_with(good_alta, "/ens/measures", bad))
	r.compliant == false
	r.passed_controls == 0
	r.failed_controls == 73
}

# ── not applicable ───────────────────────────────────────────────────────────

_na_inp(c, id, reason) := json.patch(_full(c), [
	{"op": "remove", "path": concat("", ["/ens/measures/", id])},
	{"op": "add", "path": "/ens/not_applicable", "value": {id: reason}},
])

test_not_applicable_with_reason_is_counted if {
	r := _r(_na_inp("alta", "op.nub.1", "no cloud services are used by this system"))
	r.compliant == true
	r.total_controls == 73
	r.passed_controls == 72
	r.not_applicable_controls == 1
	r.not_applicable_ids == ["op.nub.1"]
	_identity(r)
}

test_not_applicable_without_a_usable_reason_fails if {
	some bad in ["", "   ", null, true, 1, [], {}, ["reason"]]
	r := _r(_na_inp("alta", "op.nub.1", bad))
	r.compliant == false
	r.not_applicable_controls == 0
	r.failed_control_ids == ["op.nub.1"]
	_mentions(r, "op.nub.1")
	_identity(r)
}

test_not_applicable_beside_a_result_conflicts if {
	inp := _with(good_alta, "/ens/not_applicable", {"op.nub.1": "no cloud services"})
	r := _r(inp)
	r.compliant == false
	r.not_applicable_controls == 0
	r.failed_control_ids == ["op.nub.1"]
	_identity(r)
}

test_not_applicable_outside_the_category_is_refused if {
	inp := _with(good_basica, "/ens/not_applicable", {"op.cont.2": "no continuity plan needed"})
	r := _r(inp)
	r.compliant == false
	r.not_applicable_controls == 0
	r.total_controls == 52
	some m in r.violations
	contains(m, "not_applicable[\"op.cont.2\"] is a measure that does not apply at category basica")
}

test_not_applicable_unknown_id_is_a_finding if {
	inp := _with(good_alta, "/ens/not_applicable", {"op.zzz.1": "x"})
	r := _r(inp)
	r.compliant == false
	some m in r.violations
	contains(m, "not_applicable[\"op.zzz.1\"] is not a measure id")
}

test_not_applicable_bad_container if {
	some bad in ["x", 1, true, []]
	r := _r(_with(good_alta, "/ens/not_applicable", bad))
	r.compliant == false
	some m in r.violations
	contains(m, "input.ens.not_applicable is not an object")
}

test_all_not_applicable_is_not_compliant if {
	inp := {"ens": {
		"category": "alta",
		"not_applicable": {id: "x" | some id in index.order},
		"programme": {k: true | some k in _progs.alta},
	}}
	r := _r(inp)
	r.compliant == false
	r.not_applicable_controls == 72
	r.failed_controls == 1 # not compliant never reports 0 failed
	r.passed_controls == 0
	_identity(r)
}

test_unknown_measure_id_is_a_finding if {
	inp := _with(good_alta, "/ens/measures/op.acc.99", true)
	r := _r(inp)
	r.compliant == false
	r.passed_controls == 72
	some m in r.violations
	contains(m, "measures[\"op.acc.99\"] is not a measure id")
}

# ── reinforcements ───────────────────────────────────────────────────────────

_reinf_slice(c, n) := [id | some i, id in sort([x | some x, _ in index.reinforcements[c]]); i >= n * 12; i < (n * 12) + 12]

# with its reinforcements removed a measure fails, and only it
_reinf_removed(c, n) if {
	every id in _reinf_slice(c, n) {
		r := main.failed_control_ids with input as _without(_full(c), concat("", ["/ens/reinforcements/", id]))
		r == [id]
	}
}

test_reinforcement_slices_cover_every_reinforced_measure if {
	{id | some c in _cats; some n in numbers.range(0, 3); some id in _reinf_slice(c, n)} == {id | some c in _cats; some id, _ in index.reinforcements[c]}
	count(_reinf_slice("alta", 3)) > 0
	count(_reinf_slice("alta", 4)) == 0
}

test_reinforcement_removed_basica_0 if _reinf_removed("basica", 0)

test_reinforcement_removed_media_0 if _reinf_removed("media", 0)

test_reinforcement_removed_media_1 if _reinf_removed("media", 1)

test_reinforcement_removed_media_2 if _reinf_removed("media", 2)

test_reinforcement_removed_alta_0 if _reinf_removed("alta", 0)

test_reinforcement_removed_alta_1 if _reinf_removed("alta", 1)

test_reinforcement_removed_alta_2 if _reinf_removed("alta", 2)

test_reinforcement_removed_alta_3 if _reinf_removed("alta", 3)

test_reinforcement_removed_is_evidence_missing if {
	r := _r(_without(good_alta, "/ens/reinforcements/op.pl.1"))
	r.compliant == false
	r.failed_control_ids == ["op.pl.1"]
	r.control_result_counts.evidence_missing == 1
	some m in r.violations
	contains(m, "ENS op.pl.1: evidence missing: input.ens.reinforcements[\"op.pl.1\"] has no value for R2")
}

test_reinforcement_false_null_string_each_fail if {
	some bad in [false, null, "true", "false", 1, 0]
	r := _r(_with(good_alta, "/ens/reinforcements/op.pl.1/R2", bad))
	r.compliant == false
	r.failed_control_ids == ["op.pl.1"]
	_mentions(r, "op.pl.1")
	_identity(r)
}

test_reinforcement_false_is_fail_and_string_is_invalid if {
	r1 := _r(_with(good_alta, "/ens/reinforcements/op.pl.1/R2", false))
	r1.control_result_counts.fail == 1
	r2 := _r(_with(good_alta, "/ens/reinforcements/op.pl.1/R2", "true"))
	r2.control_result_counts.evidence_invalid == 1
	r3 := _r(_with(good_alta, "/ens/reinforcements/op.pl.1/R2", null))
	r3.control_result_counts.evidence_missing == 1
}

# the cell is read as printed: op.pl.1 at ALTA needs R2, not R1 and R2, and not R1 alone
test_reinforcements_are_not_cumulative if {
	only_r2 := _r(_with(good_alta, "/ens/reinforcements/op.pl.1", {"R2": true}))
	only_r2.compliant == true
	only_r1 := _r(_with(good_alta, "/ens/reinforcements/op.pl.1", {"R1": true}))
	only_r1.compliant == false
	only_r1.failed_control_ids == ["op.pl.1"]
	r1_media := _r(_with(good_media, "/ens/reinforcements/op.pl.1", {"R1": true}))
	r1_media.compliant == true
}

test_a_base_that_fails_is_not_rescued_by_reinforcements if {
	r := _r(_with(good_alta, "/ens/measures/op.pl.1", false))
	r.failed_control_ids == ["op.pl.1"]
	r.control_result_counts.fail == 1
}

test_reinforcement_attested_for_a_failed_base_is_not_a_second_finding if {
	r := _r(_without(_with(good_alta, "/ens/measures/op.pl.1", false), "/ens/reinforcements/op.pl.1"))
	r.failed_control_ids == ["op.pl.1"]
	r.violation_count == 1
}

# one-of groups: one alternative true is enough, none true is a finding
test_one_of_group_any_alternative_passes if {
	some alt in ["R1", "R2", "R3", "R4"]
	inp := _with(good_alta, "/ens/reinforcements/op.acc.6", {"R5": true, "R6": true, "R7": true, "R8": true, "R9": true, alt: true})
	r := _r(inp)
	r.compliant == true
}

test_one_of_group_with_other_alternatives_false_passes if {
	inp := _with(good_alta, "/ens/reinforcements/op.acc.6", {"R1": false, "R2": true, "R3": false, "R4": false, "R5": true, "R6": true, "R7": true, "R8": true, "R9": true})
	r := _r(inp)
	r.compliant == true
}

test_one_of_group_all_false_fails if {
	inp := _with(good_alta, "/ens/reinforcements/op.acc.6", {"R1": false, "R2": false, "R3": false, "R4": false, "R5": true, "R6": true, "R7": true, "R8": true, "R9": true})
	r := _r(inp)
	r.compliant == false
	r.failed_control_ids == ["op.acc.6"]
	r.control_result_counts.fail == 1
	some m in r.violations
	contains(m, "reinforcement one of R1, R2, R3, R4 is false")
}

test_one_of_group_none_given_is_missing if {
	inp := _with(good_alta, "/ens/reinforcements/op.acc.6", {"R5": true, "R6": true, "R7": true, "R8": true, "R9": true})
	r := _r(inp)
	r.failed_control_ids == ["op.acc.6"]
	r.control_result_counts.evidence_missing == 1
}

test_one_of_group_non_boolean_is_invalid if {
	inp := _with(good_alta, "/ens/reinforcements/op.acc.6", {"R1": "true", "R2": false, "R5": true, "R6": true, "R7": true, "R8": true, "R9": true})
	r := _r(inp)
	r.failed_control_ids == ["op.acc.6"]
	r.control_result_counts.evidence_invalid == 1
}

test_one_of_group_true_beside_a_bad_alternative_passes if {
	inp := _with(good_alta, "/ens/reinforcements/op.acc.6", {"R1": true, "R2": "yes", "R5": true, "R6": true, "R7": true, "R8": true, "R9": true})
	r := _r(inp)
	r.compliant == true
}

test_one_of_group_at_basica if {
	ok := _r(_with(good_basica, "/ens/reinforcements/mp.s.2", {"R2": true}))
	ok.compliant == true
	bad := _r(_with(good_basica, "/ens/reinforcements/mp.s.2", {"R3": true}))
	bad.compliant == false
	bad.failed_control_ids == ["mp.s.2"]
}

test_reinforcements_not_required_are_ignored_and_listed if {
	inp := _with(good_basica, "/ens/reinforcements/op.pl.1", {"R1": true})
	r := _r(inp)
	r.compliant == true
	r.reinforcements_ignored == ["op.pl.1.R1"]
	r2 := _r(_with(good_alta, "/ens/reinforcements/op.pl.1/R9", false))
	r2.compliant == true
	r2.reinforcements_ignored == ["op.pl.1.R9"]
}

test_reinforcements_for_a_measure_outside_the_category_are_listed_not_assessed if {
	r := _r(_with(good_basica, "/ens/reinforcements/op.cont.2", {"R1": false}))
	r.compliant == true
	r.results_out_of_scope == ["op.cont.2"]
}

test_reinforcements_bad_containers if {
	some bad in ["x", 1, true, []]
	r := _r(_with(good_alta, "/ens/reinforcements", bad))
	r.compliant == false
	count(r.failed_control_ids) == 38
}

test_reinforcements_for_a_measure_not_an_object if {
	r := _r(_with(good_alta, "/ens/reinforcements/op.pl.1", "R2"))
	r.compliant == false
	r.failed_control_ids == ["op.pl.1"]
	some m in r.violations
	contains(m, "reinforcements[\"op.pl.1\"] is not an object")
}

test_reinforcements_unknown_measure_is_a_finding if {
	r := _r(_with(good_alta, "/ens/reinforcements/op.zzz.1", {"R1": true}))
	r.compliant == false
	r.passed_controls == 72
}

test_not_applicable_measure_needs_no_reinforcements if {
	inp := json.patch(good_alta, [
		{"op": "remove", "path": "/ens/measures/op.pl.1"},
		{"op": "remove", "path": "/ens/reinforcements/op.pl.1"},
		{"op": "add", "path": "/ens/not_applicable", "value": {"op.pl.1": "risk analysis performed by the parent organisation under its own declaration"}},
	])
	r := _r(inp)
	r.compliant == true
	r.not_applicable_controls == 1
}

test_media_alta_without_any_reinforcements_fails_the_reinforced_measures if {
	r_media := _r(_with(good_media, "/ens/reinforcements", {}))
	count(r_media.failed_control_ids) == 29
	r_alta := _r(_with(good_alta, "/ens/reinforcements", {}))
	count(r_alta.failed_control_ids) == 38
	r_basica := _r(_with(good_basica, "/ens/reinforcements", {}))
	count(r_basica.failed_control_ids) == 3
}

# ── organisation-level facts ─────────────────────────────────────────────────

test_programme_each_fact_false_null_string_removed_blocks_compliance if {
	some c in _cats
	some k in _progs[c]
	some bad in [false, null, "true", "false", 1]
	r := _r(_with(_full(c), concat("", ["/ens/programme/", k]), bad))
	r.compliant == false
	r.passed_controls == count(index.applies[c]) - 1
	r.failed_controls == 1 # a finding outside the controls: not compliant never reports 0 failed
	_identity(r)
	some m in r.violations
	startswith(m, concat("", ["ENS programme ", k, " ("]))
}

test_programme_each_fact_removed_blocks_compliance if {
	some c in _cats
	some k in _progs[c]
	r := _r(_without(_full(c), concat("", ["/ens/programme/", k])))
	r.compliant == false
	r.violation_count == 1
}

test_programme_missing_entirely if {
	r := _r(_without(good_alta, "/ens/programme"))
	r.compliant == false
	r.passed_controls == 72
	count(r.programme_results) == 7
}

test_programme_is_per_category if {
	count(_r(good_basica).programme_results) == 7
	{p.key | some p in _r(good_basica).programme_results} == {k | some k in _progs.basica}
	{p.key | some p in _r(good_media).programme_results} == {k | some k in _progs.media}

	# a BASICA system is not asked for a certification audit, an ALTA system is not asked for a self-assessment
	not _mentions_programme(_r(_with(good_basica, "/ens/programme/certification_audit_current", false)), "certification_audit_current")
	r := _r(_without(good_alta, "/ens/programme/certification_audit_current"))
	_mentions_programme(r, "certification_audit_current")
	r2 := _r(_with(good_alta, "/ens/programme/self_assessment_documented", false))
	r2.compliant == true
}

_mentions_programme(r, k) if {
	some m in r.violations
	startswith(m, concat("", ["ENS programme ", k, " ("]))
}

test_programme_bad_container if {
	some bad in ["x", 1, null, true, []]
	r := _r(_with(good_alta, "/ens/programme", bad))
	r.compliant == false
}

# ── the report's own contract ────────────────────────────────────────────────

test_control_results_carry_requirements_and_findings if {
	r := _r(_without(good_alta, "/ens/reinforcements/op.acc.6"))
	row := [x | some x in r.control_results; x.id == "op.acc.6"][0]
	row.status == "evidence_missing"
	row.group == "op"
	row.family == "op.acc"
	row.requires == {"all": ["R5", "R6", "R7", "R8", "R9"], "any": [["R1", "R2", "R3", "R4"]]}
	count(row.findings) == 6 # R5 to R9 and the one-of group
	ok := [x | some x in r.control_results; x.id == "org.1"][0]
	ok.status == "pass"
	ok.findings == []
	ok.family == "org"
}

test_control_results_are_in_the_decrees_order if {
	r := _r(good_alta)
	[x.id | some x in r.control_results] == index.order
}

test_every_finding_starts_with_the_control_index_id if {
	r := _r(_with(good_alta, "/ens/measures", {}))
	ci := {x.id | some x in index.CONTROL_INDEX}
	every id in index.order {
		concat("", ["ENS ", id]) in ci
	}
	every m in r.violations {
		startswith(m, "ENS ")
	}
}
