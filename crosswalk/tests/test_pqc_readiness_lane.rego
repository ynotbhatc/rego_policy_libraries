package crosswalk.pqc_readiness_test

import rego.v1

import data.crosswalk.correlation
import data.crosswalk.pqc_readiness as lane

_bench := "Post-Quantum Cryptography Readiness"

_spec := data.crosswalk.editorial_800_53.maps.pqc_readiness

_rep(evaluated, failed) := {"benchmark": _bench, "evaluated_control_ids": evaluated, "failed_control_ids": failed}

_report(inp) := r if {
	r := lane.report with input as inp
}

_general := [
	"inventory.complete", "inventory.refreshed_within_year", "inventory.hndl_data_identified",
	"inventory.migration_plan_exists", "agility.algorithms_replaceable", "agility.library_inventory_maintained",
	"agility.vendor_roadmaps_tracked", "data.input_contract_and_inventory_evidence", "data.unrecognised_algorithm",
	"data.quantum_vulnerable_migration", "data.undersized_public_key", "data.legacy_112_bit_hash",
	"data.disallowed_symmetric_or_hash", "data.deadline_passed",
]

# ── No evidence ──────────────────────────────────────────────────────────────
test_no_report_is_no_evidence_and_no_controls if {
	r := _report({"reports": []})
	r.evidence_supplied == false
	r.control_readiness == {}
	r.lane == "pqc_readiness"
	r.affects_control_verdict == false
}

test_empty_input_is_no_evidence if {
	r := _report({})
	r.evidence_supplied == false
	r.control_readiness == {}
}

# ── Readiness ────────────────────────────────────────────────────────────────
test_nothing_failed_is_ready_on_every_control_reached if {
	r := _report({"reports": [_rep(_general, [])]})
	r.evidence_supplied == true
	count(r.control_readiness) > 0
	every _, st in r.control_readiness {
		st == "ready"
	}
	r.control_readiness["SC-13"] == "ready"
	r.control_readiness["CM-8"] == "ready"
}

# A quantum-vulnerable algorithm still in use: the cryptographic controls are not ready, the inventory is.
test_a_failed_control_makes_its_controls_not_ready_and_no_other if {
	r := _report({"reports": [_rep(_general, ["data.quantum_vulnerable_migration"])]})
	r.control_readiness["SC-13"] == "not_ready"
	r.control_readiness["SC-12"] == "not_ready"
	r.control_readiness["CM-8"] == "ready"
	r.failed_pqc_controls_by_control["SC-13"] == {"data.quantum_vulnerable_migration"}
	not r.failed_pqc_controls_by_control["CM-8"]
	r.summary.pqc_controls_failed == 1
}

# One failure among the pqc.main controls that speak to a control is enough.
test_one_gap_among_several_is_not_ready if {
	r := _report({"reports": [_rep(_general, ["inventory.refreshed_within_year"])]})
	r.control_readiness["CM-8"] == "not_ready"
}

# A failed id the report did not list as evaluated still counts (fail closed).
test_a_failed_id_outside_the_evaluated_list_still_fails if {
	r := _report({"reports": [_rep(["inventory.complete"], ["data.legacy_112_bit_hash"])]})
	r.control_readiness["SC-13"] == "not_ready"
}

# The statuses are this lane's own: never the publisher lane's words for a control verdict.
test_statuses_are_never_satisfied_or_gap if {
	r := _report({"reports": [_rep(_general, ["data.quantum_vulnerable_migration"])]})
	every _, st in r.control_readiness {
		st in {"ready", "not_ready", "not_reviewed"}
	}
}

# A control outside the profile the assessment chose gives no row: the federal TLS control is absent in a general
# assessment, so SC-8 rests only on the harvest-now-decrypt-later control.
test_controls_not_evaluated_give_no_row if {
	r := _report({"reports": [_rep(_general, [])]})
	r.summary.pqc_controls_supplied == count(_general)
	r2 := _report({"reports": [_rep(["federal.tls_endpoints_support_pqc_kem"], ["federal.tls_endpoints_support_pqc_kem"])]})
	r2.control_readiness == {"SC-8": "not_ready", "SC-13": "not_ready"}
}

# ── Unreadable reports ───────────────────────────────────────────────────────
test_a_report_without_the_lists_is_counted_and_is_not_evidence if {
	r := _report({"reports": [{"benchmark": _bench}]})
	r.evidence_supplied == false
	r.summary.unreadable_reports == 1
	r.control_readiness == {}
}

test_lists_of_the_wrong_type_are_unreadable if {
	every bad in [
		_rep("inventory.complete", []),
		_rep(["inventory.complete"], null),
		_rep([1, 2], []),
		_rep([], []),
		_rep(["inventory.complete"], [true]),
	] {
		r := _report({"reports": [bad]})
		r.evidence_supplied == false
		r.summary.unreadable_reports == 1
	}
}

# ── What the map does not place ──────────────────────────────────────────────
test_controls_the_map_leaves_out_are_stated_with_the_reason if {
	r := _report({"reports": [_rep(_general, [])]})
	count(r.not_mapped_by_design["agility.vendor_roadmaps_tracked"]) > 0
	r.unmapped_controls == set()
}

test_a_control_the_map_does_not_know_is_reported if {
	r := _report({"reports": [_rep(["inventory.complete", "new.control_not_in_the_map"], [])]})
	r.unmapped_controls == {"new.control_not_in_the_map"}
}

# ── The map ──────────────────────────────────────────────────────────────────
_base(c) := split(c, "(")[0]

# Every control the library assigns to a pqc.main control is one NIST CSWP 48 lists as supported by that capability.
test_every_assigned_control_is_one_nist_lists_for_the_capability if {
	count(_spec.by_control) >= 24
	every _, row in _spec.by_control {
		supported := {_base(c) | some c, _ in _spec.components[row.component].supports}
		count(row.controls) > 0
		every c in row.controls {
			c in supported
		}
	}
}

# Every control of pqc.main is either placed or listed as not mapped with a reason; none is forgotten.
test_every_control_of_pqc_main_is_placed_or_stated if {
	known := object.keys(_spec.by_control) | object.keys(_spec.not_mapped)

	# No single profile evaluates every control: the EO 14412 / OMB M-26-15 controls are federal only and the
	# CNSA controls are nss only, so the union of the two (with host evidence supplied) is the whole set.
	rf := data.pqc.main.compliance_report with input as {"pqc": {"profile": "federal", "host": {}}}
	rn := data.pqc.main.compliance_report with input as {"pqc": {"profile": "nss", "host": {}}}
	ids := {id | some id in rf.evaluated_control_ids} | {id | some id in rn.evaluated_control_ids}
	count(ids) == 27
	every id in ids {
		id in known
	}
	"host.pqc_not_disabled" in known
}

test_the_map_states_what_it_is if {
	r := _report({"reports": [_rep(_general, [])]})
	r.map.status == "editorial"
	contains(r.map.basis, "CSWP 48")
	r.map_loaded == true
}

# ── The pqc.main report feeds the lane as it is ──────────────────────────────
test_the_pqc_report_is_read_as_it_is if {
	pr := data.pqc.main.compliance_report with input as {}
	pr.benchmark == _bench
	count(pr.evaluated_control_ids) > 0
	r := _report({"reports": [pr]})
	r.evidence_supplied == true
	r.summary.unreadable_reports == 0

	# with no facts every data-driven control fails, so the cryptographic controls are not ready
	r.control_readiness["SC-13"] == "not_ready"
}

# ── The publisher lane is untouched ──────────────────────────────────────────
_stig_reports := [{"benchmark": "stig_rhel_9", "rule_results": [
	{"rule": "RHEL-09-671010", "status": "Not_a_Finding"},
	{"rule": "RHEL-09-255050", "status": "Open"},
]}]

test_a_pqc_report_does_not_change_the_publisher_lane if {
	without := correlation.control_status with input as {"reports": _stig_reports}
	with_pqc := correlation.control_status with input as {"reports": array.concat(
		_stig_reports,
		[_rep(_general, ["data.quantum_vulnerable_migration"])],
	)}
	count(without) > 0
	without == with_pqc
}

test_a_pqc_report_is_not_an_unreadable_report_of_the_publisher_lane if {
	n := correlation.unreadable_reports with input as {"reports": array.concat(
		_stig_reports,
		[_rep(_general, [])],
	)}
	n == 0
}

# A benchmark result never counts towards readiness: STIG rows alone give this lane nothing.
test_benchmark_results_give_the_lane_nothing if {
	r := _report({"reports": _stig_reports})
	r.evidence_supplied == false
	r.control_readiness == {}
}

# ── Frameworks that inherit the controls ─────────────────────────────────────
test_framework_readiness_is_reported_in_the_lanes_own_words if {
	r := _report({"reports": [_rep(_general, ["data.quantum_vulnerable_migration"])]})
	count(r.framework_readiness) > 0
	fr := r.framework_readiness.fedramp_rev5_moderate
	"SC-13" in fr.requirements_not_ready
	"CM-8" in fr.requirements_ready
	fr.requirements_reached == count(fr.requirements_ready) + count(fr.requirements_not_ready)
	fr.requirements_reached < fr.requirements_total
	every _, f in r.framework_readiness {
		object.keys(f) == {"requirements_total", "requirements_reached", "requirements_ready", "requirements_not_ready"}
	}
}

test_no_evidence_gives_no_framework_readiness if {
	r := _report({"reports": []})
	r.framework_readiness == {}
}
