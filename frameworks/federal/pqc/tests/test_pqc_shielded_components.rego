# Shielded components in pqc.main: a quantum-vulnerable component behind a PQC-capable gateway is a time-bound
# exception, never migrated and never a pass. The shield clears no finding; it needs an owner and an expiry, and
# the expiry is checked here against assessment_date.
package pqc.shielded_components_test

import rego.v1

import data.pqc.control_results_test as cr
import data.pqc.main

_att := {"complete": true, "refreshed_within_year": true, "hndl_data_identified": true, "migration_plan_exists": true}

_agility := {"algorithms_replaceable": true, "library_inventory_maintained": true, "vendor_roadmaps_tracked": true}

_shield := {"shielded_by": "gw-01:*:443", "shield_status": "active", "shield_expires": "2027-06-30", "shield_owner": "OT engineering"}

_record := {
	"component": "plc-01", "assets": ["tls:443"], "shielded_by": "gw-01:*:443", "owner": "OT engineering",
	"expires": "2027-06-30", "inside_leg_algorithm": "RSA", "inside_leg_source": "measured",
	"inside_leg_verified": true, "reference": "CHG-42", "component_pqc": false, "status": "active", "matched_rows": 1,
}

_legacy(planned) := object.union(
	{"asset": "plc-01:tls:443", "algorithm": "RSA-2048", "usage": "key_establishment", "protocol": "tls", "criticality": "moderate", "pqc_migration_planned": planned},
	_shield,
)

_pq_row := {"asset": "api-gw", "algorithm": "ML-KEM-768", "usage": "key_establishment", "protocol": "tls", "criticality": "moderate"}

_doc(rows, records) := {"pqc": {
	"profile": "general", "assessment_date": "2026-12-26", "inventory": _att, "agility": _agility,
	"crypto_inventory": rows, "shielded_components": records,
}}

_active := _doc([_pq_row, _legacy(false)], [_record])

_active_planned := _doc([_pq_row, _legacy(true)], [_record])

_patch(d, ops) := json.patch(d, ops)

_report(inp) := r if {
	r := main.compliance_report with input as inp
}

_status(r, id) := s if {
	some x in r.control_results
	x.id == id
	s := x.status
}

_state(r, asset) := s if {
	some c in r.inventory_classification
	c.asset == asset
	s := c.migration_state
}

_shield_msgs(r) := {v | some v in r.violations; contains(v, "shield")}

# ── without shield input nothing changes ─────────────────────────────────────

test_without_shield_input_the_control_is_not_in_scope_and_no_key_is_added if {
	inp := json.remove(_doc([_pq_row, object.remove(_legacy(false), object.keys(_shield))], []), ["pqc/shielded_components"])
	r := _report(inp)
	not "data.shielded_exception" in r.evaluated_control_ids
	_status(r, "data.shielded_exception") == "not_applicable"
	not "shielded_exception" in object.keys(r.migration_progress)
	not "shielded_exception" in object.keys(r.migration_progress.by_usage.key_establishment)
	every c in r.inventory_classification {
		not "shield" in object.keys(c)
	}
	r.shielded_components == {"rows": 0, "active": 0, "expired": 0, "not_accepted": 0, "records": 0, "post_quantum_rows_named_shielded": 0, "exceptions": []}
	_state(r, "plc-01:tls:443") == "not_planned"
}

# ── an active shield is an exception, not a migration ────────────────────────

test_an_active_shield_is_a_dated_exception_and_never_migrated if {
	r := _report(_active)
	_state(r, "plc-01:tls:443") == "shielded_exception"
	r.migration_progress.shielded_exception == 1
	r.migration_progress.migrated == 1
	r.migration_progress.percent_migrated == 50
	r.migration_progress.public_key_assets == 2
	r.migration_complete == false
	r.inventory_assets_quantum_vulnerable == 1
	r.inventory_assets_pqc == 1
	r.shielded_components.active == 1
	r.shielded_components.rows == 1
	r.shielded_components.exceptions == [{"asset": "plc-01:tls:443", "algorithm": "RSA-2048", "shielded_by": "gw-01:*:443", "owner": "OT engineering", "expires": "2027-06-30", "state": "active"}]
	some c in r.inventory_classification
	c.asset == "plc-01:tls:443"
	c.shield.state == "active"
}

# The progress buckets still add up to the public-key rows.
test_progress_buckets_add_up_with_shields if {
	p := _report(_active).migration_progress
	sum([p.migrated, p.hybrid_deployed, p.post_quantum_not_nist_approved, p.shielded_exception, p.planned, p.not_planned]) == p.public_key_assets
}

test_an_active_shield_is_never_a_pass if {
	r := _report(_active)
	_status(r, "data.shielded_exception") == "fail"
	"data.shielded_exception" in r.failed_control_ids
	not r.compliant
	some v in r.violations
	contains(v, "time-bound exception, not a migration")
	contains(v, "until 2027-06-30 (owner: OT engineering)")
}

# The shield clears no finding: an unplanned row still fails its migration control.
test_the_shield_clears_no_finding if {
	r := _report(_active)
	_status(r, "data.quantum_vulnerable_migration") == "fail"
	without := _report(_patch(_active, [
		{"op": "remove", "path": "/pqc/shielded_components"},
		{"op": "replace", "path": "/pqc/crypto_inventory/1", "value": object.remove(_legacy(false), object.keys(_shield))},
	]))
	without.violations == r.violations - _shield_msgs(r)
}

# With a migration plan the migration control passes on the plan; the exception still keeps the report from passing.
test_a_planned_shielded_row_passes_on_its_plan_and_the_exception_still_fails if {
	r := _report(_active_planned)
	_status(r, "data.quantum_vulnerable_migration") == "pass"
	_state(r, "plc-01:tls:443") == "shielded_exception"
	_status(r, "data.shielded_exception") == "fail"
	not r.compliant
	r.readiness_state == "not_compliant"
}

test_deadline_findings_are_not_cleared_by_a_shield if {
	inp := _patch(_active_planned, [
		{"op": "replace", "path": "/pqc/assessment_date", "value": "2036-01-02"},
		{"op": "replace", "path": "/pqc/crypto_inventory/1/shield_expires", "value": "2037-01-01"},
		{"op": "replace", "path": "/pqc/shielded_components/0/expires", "value": "2037-01-01"},
	])
	r := _report(inp)
	_status(r, "data.deadline_passed") == "fail"
	_state(r, "plc-01:tls:443") == "shielded_exception"
}

test_a_measured_tls_finding_is_not_cleared_by_a_shield if {
	inp := _patch(_active, [
		{"op": "replace", "path": "/pqc/profile", "value": "federal"},
		{"op": "add", "path": "/pqc/crypto_inventory/1/client_offered_pqc", "value": true},
		{"op": "add", "path": "/pqc/crypto_inventory/1/criticality", "value": "high"},
	])
	r := _report(inp)
	some v in r.violations
	contains(v, "measured — TLS endpoint 'plc-01:tls:443'")
}

# ── expiry, checked here ─────────────────────────────────────────────────────

test_a_shield_is_active_on_its_expiry_day if {
	inp := _patch(_active, [
		{"op": "replace", "path": "/pqc/crypto_inventory/1/shield_expires", "value": "2026-12-26"},
		{"op": "replace", "path": "/pqc/shielded_components/0/expires", "value": "2026-12-26"},
	])
	_state(_report(inp), "plc-01:tls:443") == "shielded_exception"
	_report(inp).shielded_components.active == 1
}

test_a_shield_past_its_expiry_is_expired_whatever_the_collector_says if {
	inp := _patch(_active, [
		{"op": "replace", "path": "/pqc/crypto_inventory/1/shield_expires", "value": "2026-12-25"},
		{"op": "replace", "path": "/pqc/shielded_components/0/expires", "value": "2026-12-25"},
	])
	r := _report(inp)
	_state(r, "plc-01:tls:443") == "not_planned"
	r.shielded_components.expired == 1
	r.migration_progress.shielded_exception == 0
	some v in r.violations
	contains(v, "expired on 2026-12-25 (assessment date 2026-12-26, collector status active)")
	some w in r.violations
	contains(w, "says active, but its expiry 2026-12-25 against the assessment date 2026-12-26 makes it expired")
}

test_a_collector_status_of_expired_is_not_overridden if {
	inp := _patch(_active, [
		{"op": "replace", "path": "/pqc/crypto_inventory/1/shield_status", "value": "expired"},
		{"op": "replace", "path": "/pqc/shielded_components/0/status", "value": "expired"},
	])
	r := _report(inp)
	_state(r, "plc-01:tls:443") == "not_planned"
	r.shielded_components.expired == 1
	some w in r.violations
	contains(w, "says expired, but its expiry 2027-06-30 against the assessment date 2026-12-26 makes it active")
}

test_no_assessment_date_means_the_expiry_cannot_be_checked if {
	r := _report(json.remove(_active, ["pqc/assessment_date"]))
	_state(r, "plc-01:tls:443") == "not_planned"
	r.shielded_components.not_accepted == 1
	_status(r, "data.shielded_exception") == "evidence_missing"
	some v in r.violations
	startswith(v, "PQC Evidence missing — input.pqc.assessment_date not collected (YYYY-MM-DD): the expiry of the shield")
}

# ── an owner and an expiry are required ──────────────────────────────────────

_row_patch(field, value) := _patch(_active, [{"op": "replace", "path": sprintf("/pqc/crypto_inventory/1/%s", [field]), "value": value}])

_row_remove(field) := json.remove(_active, [sprintf("pqc/crypto_inventory/1/%s", [field])])

_not_accepted(inp, why) if {
	r := _report(inp)
	_state(r, "plc-01:tls:443") == "not_planned"
	r.shielded_components.not_accepted == 1
	r.shielded_components.active == 0
	_status(r, "data.shielded_exception") == "fail"
	some v in r.violations
	contains(v, "is not accepted as an exception")
	contains(v, why)
}

test_a_shield_without_an_owner_is_not_accepted if {
	_not_accepted(_row_patch("shield_owner", ""), "it has no owner")
	_not_accepted(_row_patch("shield_owner", "  "), "it has no owner")
	_not_accepted(_row_remove("shield_owner"), "it has no owner")
	_not_accepted(_row_patch("shield_owner", 7), "it has no owner")
}

test_a_shield_without_a_valid_expiry_is_not_accepted if {
	every bad in ["", "2027-02-30", "2027/06/30", "30 June 2027", 20270630, null] {
		_not_accepted(_row_patch("shield_expires", bad), "it has no expiry date")
	}
	_not_accepted(_row_remove("shield_expires"), "it has no expiry date")
}

test_a_shield_with_another_status_is_not_accepted if {
	_not_accepted(_row_patch("shield_status", "ACTIVE"), "shield_status is not active or expired")
	_not_accepted(_row_remove("shield_status"), "shield_status is not active or expired")
}

test_a_shield_without_a_gateway_is_not_accepted if {
	_not_accepted(_row_patch("shielded_by", ""), "shielded_by is missing or empty")
}

test_a_shield_with_no_record_is_not_accepted if {
	_not_accepted(_patch(_active, [{"op": "replace", "path": "/pqc/shielded_components", "value": []}]), "no input.pqc.shielded_components record names its shielded_by")
	_not_accepted(json.remove(_active, ["pqc/shielded_components"]), "no input.pqc.shielded_components record names its shielded_by")
}

# ── the records ──────────────────────────────────────────────────────────────

_record_finding(inp, text) if {
	r := _report(inp)
	_status(r, "data.shielded_exception") == "fail"
	some v in r.violations
	contains(v, text)
}

_rec_patch(field, value) := _patch(_active, [{"op": "replace", "path": sprintf("/pqc/shielded_components/0/%s", [field]), "value": value}])

test_records_must_be_a_list_of_objects if {
	_record_finding(_patch(_active, [{"op": "replace", "path": "/pqc/shielded_components", "value": {"a": 1}}]), "shielded_components must be an array of shield records")
	_record_finding(_patch(_active, [{"op": "add", "path": "/pqc/shielded_components/-", "value": "gw-02"}]), "shielded_components[1]: the record is not an object")
}

test_a_record_must_state_owner_expiry_and_that_the_component_is_not_pqc if {
	_record_finding(_rec_patch("owner", ""), "shielded_components[0]: it has no owner")
	_record_finding(_rec_patch("expires", "soon"), "it has no expiry date (expires must be YYYY-MM-DD)")
	_record_finding(_rec_patch("component_pqc", true), "component_pqc is not false (a shield never makes the component PQC)")
	_record_finding(json.remove(_active, ["pqc/shielded_components/0/component_pqc"]), "component_pqc is not false")
	_record_finding(_rec_patch("status", "on"), "status is not active or expired")
	_record_finding(_rec_patch("component", ""), "component is missing or empty")
	_record_finding(_rec_patch("matched_rows", 1.5), "matched_rows is not a whole number")
}

test_a_record_must_agree_with_the_rows if {
	_record_finding(_rec_patch("matched_rows", 3), "says it covers 3 rows; crypto_inventory has 1 rows shielded by it")
}

test_a_record_that_covers_no_row_is_reported if {
	inp := _patch(_active, [{"op": "add", "path": "/pqc/shielded_components/-", "value": object.union(_record, {"shielded_by": "gw-09:*:8443", "matched_rows": 0})}])
	_record_finding(inp, "covers no row of crypto_inventory")
}

# ── a shield on a row that is not quantum-vulnerable ─────────────────────────

# A post-quantum or hybrid row that names a shield contradicts it (component_pqc false): never credited as migrated.
test_a_shield_on_a_post_quantum_row_contradicts_it_and_is_never_migrated if {
	every alg in ["ML-KEM-768", "X25519MLKEM768"] {
		inp := _doc([object.union(object.union(_pq_row, {"algorithm": alg}), _shield)], [_record])
		r := _report(inp)
		_state(r, "api-gw") == "shielded_exception"
		r.inventory_assets_pqc == 0
		r.migration_progress.migrated == 0
		r.migration_progress.hybrid_deployed == 0
		r.migration_progress.shielded_exception == 1
		r.migration_complete == false
		r.shielded_components.post_quantum_rows_named_shielded == 1
		_status(r, "data.shielded_exception") == "fail"
		not r.compliant
		some v in r.violations
		contains(v, "contradicts it and is not credited as migrated")
	}
}

# A symmetric row on a shielded asset is not a public-key row and is not an exception.
test_a_symmetric_row_on_a_shielded_asset_is_left_alone if {
	inp := _doc([_pq_row, object.union({"asset": "plc-01:tls:443", "algorithm": "AES-256", "usage": "symmetric"}, _shield)], [_record])
	r := _report(inp)
	_state(r, "plc-01:tls:443") == "not_applicable"
	r.shielded_components.rows == 0
	_status(r, "data.shielded_exception") == "pass"
	r.compliant
}

# The row carries the record's expiry and owner; a row that disagrees is not accepted.
test_a_row_that_disagrees_with_its_record_is_not_accepted if {
	_not_accepted(_rec_patch("expires", "2026-12-26"), "differs from the record that names its shielded_by")
	_not_accepted(_rec_patch("owner", "someone else"), "differs from the record that names its shielded_by")
	inp := _patch(_active, [
		{"op": "replace", "path": "/pqc/crypto_inventory/1/shield_expires", "value": "2099-12-31"},
		{"op": "replace", "path": "/pqc/shielded_components/0/expires", "value": "2026-01-01"},
		{"op": "replace", "path": "/pqc/shielded_components/0/status", "value": "expired"},
	])
	_not_accepted(inp, "differs from the record")
}

# ── the per-control invariants hold with shield input ────────────────────────

_invariant_cases := [
	_active, _active_planned, json.remove(_active, ["pqc/assessment_date"]),
	_row_patch("shield_owner", ""), _rec_patch("matched_rows", 3),
	_patch(_active, [{"op": "replace", "path": "/pqc/shielded_components", "value": "x"}]),
	_patch(_active, [{"op": "replace", "path": "/pqc/crypto_inventory", "value": []}]),
]

test_invariant_cases_count if count(_invariant_cases) == 7

test_control_results_invariants_case_0 if cr._holds(_report(_invariant_cases[0]))

test_control_results_invariants_case_1 if cr._holds(_report(_invariant_cases[1]))

test_control_results_invariants_case_2 if cr._holds(_report(_invariant_cases[2]))

test_control_results_invariants_case_3 if cr._holds(_report(_invariant_cases[3]))

test_control_results_invariants_case_4 if cr._holds(_report(_invariant_cases[4]))

test_control_results_invariants_case_5 if cr._holds(_report(_invariant_cases[5]))

test_control_results_invariants_case_6 if cr._holds(_report(_invariant_cases[6]))

test_an_empty_inventory_with_shield_records_has_no_evidence_pass if {
	r := _report(_patch(_active, [{"op": "replace", "path": "/pqc/crypto_inventory", "value": []}]))
	_status(r, "data.shielded_exception") == "evidence_missing"
}
