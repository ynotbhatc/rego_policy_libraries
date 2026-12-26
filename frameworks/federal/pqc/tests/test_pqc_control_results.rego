# Per-control results of pqc.main: one row per control, passes included.
#
# Invariants, each checked across the three profiles, an absent and an unrecognised profile, with and without
# host evidence, on passing, failing, empty and missing inputs:
#   - the ids are exactly the module's control enumeration, in id order, with no duplicate
#   - the in-scope ids are evaluated_control_ids, and their number is total_controls
#   - the failing statuses (fail, evidence_missing, not_attested) are exactly failed_control_ids, their number is
#     failed_controls, the pass rows number passed_controls, and every failing row carries the findings that cite it
#   - an empty, missing or not-collected inventory gives no evidence-based pass; no input gives no pass at all
#   - control_result_counts counts every status
package pqc.control_results_test

import rego.v1

import data.pqc.main

_att := {"complete": true, "refreshed_within_year": true, "hndl_data_identified": true, "migration_plan_exists": true}

_agility := {"algorithms_replaceable": true, "library_inventory_maintained": true, "vendor_roadmaps_tracked": true}

_federal := {
	"key_establishment_migration_on_track": true, "signature_migration_on_track": true,
	"tls_endpoints_support_pqc_kem": true, "contractor_fips_pqc_required": true, "tls_1_3_supported": true,
}

_nss := {"sw_fw_signing_cnsa": true, "acquisitions_require_cnsa": true, "network_equipment_on_track": true, "symmetric_cnsa_compliant": true}

_pq_rows := [
	{"asset": "api-gw", "algorithm": "ML-KEM-1024", "usage": "key_establishment", "protocol": "tls", "criticality": "moderate"},
	{"asset": "fw-signer", "algorithm": "ML-DSA-87", "usage": "signature", "protocol": "tls", "criticality": "moderate"},
	{"asset": "db", "algorithm": "AES-256", "usage": "symmetric"},
]

_mixed_rows := array.concat(_pq_rows, [
	{"asset": "lb:tls:443", "algorithm": "X25519", "usage": "key_establishment", "pqc_migration_planned": false, "protocol": "tls", "criticality": "high", "client_offered_pqc": true},
	{"asset": "lb:cert", "algorithm": "RSA-1024", "usage": "signature", "pqc_migration_planned": true, "protocol": "x509", "criticality": "high"},
	{"asset": "bad", "algorithm": "RSA 2048", "usage": "signature"},
	{"asset": "weird", "algorithm": "FROBNICATE", "usage": "signature"},
])

_doc(profile, rows) := {"pqc": {
	"profile": profile, "assessment_date": "2026-12-04", "inventory": _att, "agility": _agility,
	"federal": _federal, "nss": _nss, "crypto_inventory": rows,
}}

_host := {"crypto_policy": "DEFAULT", "pqc_capable": true}

_with_host(d, h) := json.patch(d, [{"op": "add", "path": "/pqc/host", "value": h}])

_failing := {"fail", "evidence_missing", "not_attested"}

# Every id the module defines: the four profile sets and the host control.
_enumeration := {
	"inventory.complete", "inventory.refreshed_within_year", "inventory.hndl_data_identified",
	"inventory.migration_plan_exists", "agility.algorithms_replaceable", "agility.library_inventory_maintained",
	"agility.vendor_roadmaps_tracked", "data.input_contract_and_inventory_evidence", "data.unrecognised_algorithm",
	"data.quantum_vulnerable_migration", "data.undersized_public_key", "data.legacy_112_bit_hash",
	"data.disallowed_symmetric_or_hash", "data.deadline_passed", "federal.key_establishment_migration_on_track",
	"federal.signature_migration_on_track", "federal.tls_endpoints_support_pqc_kem",
	"federal.contractor_fips_pqc_required", "federal.tls_1_3_supported", "data.inventory_context",
	"data.nist_approved_only", "nss.sw_fw_signing_cnsa", "nss.acquisitions_require_cnsa",
	"nss.network_equipment_on_track", "nss.symmetric_cnsa_compliant", "data.cnsa_suite_algorithms",
	"host.pqc_not_disabled", "data.shielded_exception", "data.library_pqc_capability",
}

# Controls in scope only when their optional input is supplied, in every profile.
_conditional := {"host.pqc_not_disabled", "data.shielded_exception", "data.library_pqc_capability"}

# Host evidence, shield records and a library inventory: every conditional control in scope.
_with_optional(d) := json.patch(_with_host(d, _host), [
	{"op": "add", "path": "/pqc/shielded_components", "value": []},
	{"op": "add", "path": "/pqc/library_inventory", "value": []},
])

# The invariants on one report.
_holds(r) if {
	ids := [x.id | some x in r.control_results]
	ids == sort(ids)
	count(ids) == count({i | some i in ids})
	{i | some i in ids} == _enumeration
	in_scope := sort([x.id | some x in r.control_results; x.in_scope])
	in_scope == r.evaluated_control_ids
	count(in_scope) == r.total_controls
	failing := sort([x.id | some x in r.control_results; x.status in _failing])
	failing == r.failed_control_ids
	count(failing) == r.failed_controls
	count([x | some x in r.control_results; x.status == "pass"]) == r.passed_controls
	every x in r.control_results {
		x.status in {s | some s in main.CONTROL_STATUSES}
		x.in_scope == (x.status != "not_applicable")
		x.basis in {"evidence", "attestation"}
	}
	every x in r.control_results {
		_findings_agree(x, r.violations)
	}
	sum([n | some n in r.control_result_counts]) == count(r.control_results)
	every s in main.CONTROL_STATUSES {
		r.control_result_counts[s] == count([x | some x in r.control_results; x.status == s])
	}
}

# A failing evidence row with a finding, and every attested row that fails, carries the violations that cite it;
# a pass or not-applicable row carries none.
_findings_agree(x, _) if {
	not x.status in _failing
	x.findings == []
}

_findings_agree(x, violations) if {
	x.status in _failing
	_fail_has_findings(x)
	every m in x.findings {
		m in violations
	}
}

_fail_has_findings(x) if x.status != "fail"

_fail_has_findings(x) if {
	x.status == "fail"
	count(x.findings) > 0
}

_report(inp) := r if {
	r := main.compliance_report with input as inp
}

_cases := [
	_doc("general", _pq_rows),
	_doc("federal", _pq_rows),
	_doc("nss", _pq_rows),
	_doc("general", _mixed_rows),
	_doc("federal", _mixed_rows),
	_doc("nss", _mixed_rows),
	_doc("NSS", _mixed_rows),
	json.remove(_doc("general", _mixed_rows), ["pqc/profile"]),
	json.remove(_doc("federal", _mixed_rows), ["pqc/assessment_date"]),
	_doc("federal", []),
	_doc("general", {"not": "a list"}),
	json.remove(_doc("nss", _pq_rows), ["pqc/crypto_inventory"]),
	{},
	{"pqc": {}},
	{"pqc": {"profile": "federal", "inventory": {"complete": false, "refreshed_within_year": "yes"}, "crypto_inventory": _pq_rows}},
]

# One test per case, so no single test evaluates many reports.
test_invariants_hold_case_0 if _holds(_report(_cases[0]))

test_invariants_hold_case_1 if _holds(_report(_cases[1]))

test_invariants_hold_case_2 if _holds(_report(_cases[2]))

test_invariants_hold_case_3 if _holds(_report(_cases[3]))

test_invariants_hold_case_4 if _holds(_report(_cases[4]))

test_invariants_hold_case_5 if _holds(_report(_cases[5]))

test_invariants_hold_case_6 if _holds(_report(_cases[6]))

test_invariants_hold_case_7 if _holds(_report(_cases[7]))

test_invariants_hold_case_8 if _holds(_report(_cases[8]))

test_invariants_hold_case_9 if _holds(_report(_cases[9]))

test_invariants_hold_case_10 if _holds(_report(_cases[10]))

test_invariants_hold_case_11 if _holds(_report(_cases[11]))

test_invariants_hold_case_12 if _holds(_report(_cases[12]))

test_invariants_hold_case_13 if _holds(_report(_cases[13]))

test_invariants_hold_case_14 if _holds(_report(_cases[14]))

# The same cases with host evidence (all but {}, which has no pqc block to add it to).
_with_pqc := [inp | some inp in _cases; is_object(object.get(inp, "pqc", null))]

test_fourteen_cases_take_host_evidence if count(_with_pqc) == count(_cases) - 1

test_invariants_hold_with_host_case_0 if _holds(_report(_with_host(_with_pqc[0], _host)))

test_invariants_hold_with_host_case_1 if _holds(_report(_with_host(_with_pqc[1], _host)))

test_invariants_hold_with_host_case_2 if _holds(_report(_with_host(_with_pqc[2], _host)))

test_invariants_hold_with_host_case_3 if _holds(_report(_with_host(_with_pqc[3], _host)))

test_invariants_hold_with_host_case_4 if _holds(_report(_with_host(_with_pqc[4], _host)))

test_invariants_hold_with_host_case_5 if _holds(_report(_with_host(_with_pqc[5], _host)))

test_invariants_hold_with_host_case_6 if _holds(_report(_with_host(_with_pqc[6], _host)))

test_invariants_hold_with_host_case_7 if _holds(_report(_with_host(_with_pqc[7], _host)))

test_invariants_hold_with_host_case_8 if _holds(_report(_with_host(_with_pqc[8], _host)))

test_invariants_hold_with_host_case_9 if _holds(_report(_with_host(_with_pqc[9], _host)))

test_invariants_hold_with_host_case_10 if _holds(_report(_with_host(_with_pqc[10], _host)))

test_invariants_hold_with_host_case_11 if _holds(_report(_with_host(_with_pqc[11], _host)))

test_invariants_hold_with_host_case_12 if _holds(_report(_with_host(_with_pqc[12], _host)))

test_invariants_hold_with_host_case_13 if _holds(_report(_with_host(_with_pqc[13], _host)))

test_invariants_hold_with_other_host_blocks if {
	_holds(_report(_with_host(_doc("general", _pq_rows), {"crypto_policy": "DEFAULT:NO-PQ"})))
	_holds(_report(_with_host(_doc("general", _pq_rows), {"pqc_capable": true})))
	_holds(_report(_with_host(_doc("general", _pq_rows), "not an object")))
}

test_invariants_hold_with_no_input_document if {
	r := main.compliance_report
	_holds(r)
	r.control_result_counts.pass == 0
}

test_invariants_hold_with_a_non_object_input if {
	_holds(_report("not an object"))
	_report("not an object").control_result_counts.pass == 0
}

# ── status by case ───────────────────────────────────────────────────────────

_status(r, id) := s if {
	some x in r.control_results
	x.id == id
	s := x.status
}

test_all_pass_fixture_passes_every_control_in_scope if {
	r := _report(_doc("federal", _pq_rows))
	r.compliant
	r.control_result_counts.pass == r.total_controls
	r.control_result_counts.not_applicable == count(_enumeration) - r.total_controls
	_status(r, "nss.sw_fw_signing_cnsa") == "not_applicable"
	_status(r, "host.pqc_not_disabled") == "not_applicable"
}

test_empty_input_has_no_pass if {
	every inp in [{}, {"pqc": {}}] {
		r := _report(inp)
		r.control_result_counts.pass == 0
		r.control_result_counts.fail == 0
		_status(r, "inventory.complete") == "not_attested"
		_status(r, "data.input_contract_and_inventory_evidence") == "evidence_missing"
		_status(r, "data.quantum_vulnerable_migration") == "evidence_missing"
	}
}

# An inventory that is missing, empty (what the AAC collector sends when the collection is incomplete) or not a list
# assesses no row: no data-driven control passes. The attested facts are program records and keep their own result.
test_unusable_inventory_gives_no_evidence_pass if {
	every rows in [[], {"not": "a list"}, null] {
		r := _report(json.patch(_doc("federal", _pq_rows), [{"op": "replace", "path": "/pqc/crypto_inventory", "value": rows}]))
		count([x | some x in r.control_results; x.basis == "evidence"; x.in_scope; x.status == "pass"]) == 0
	}
	data_rows := [x | some x in _report(_doc("federal", [])).control_results; startswith(x.id, "data."); x.in_scope]
	count(data_rows) == 9
	every x in data_rows {
		x.status == "evidence_missing"
	}
}

test_inventory_object_is_a_contract_failure_and_rows_are_missing if {
	r := _report(_doc("general", {"not": "a list"}))
	_status(r, "data.input_contract_and_inventory_evidence") == "fail"
	_status(r, "data.quantum_vulnerable_migration") == "evidence_missing"
}

test_attested_false_fails_and_absent_or_mistyped_is_not_attested if {
	inp := json.patch(_doc("general", _pq_rows), [
		{"op": "replace", "path": "/pqc/inventory/complete", "value": false},
		{"op": "replace", "path": "/pqc/inventory/refreshed_within_year", "value": "yes"},
		{"op": "remove", "path": "/pqc/inventory/hndl_data_identified"},
		{"op": "replace", "path": "/pqc/agility/vendor_roadmaps_tracked", "value": null},
	])
	r := _report(inp)
	_status(r, "inventory.complete") == "fail"
	_status(r, "inventory.refreshed_within_year") == "not_attested"
	_status(r, "inventory.hndl_data_identified") == "not_attested"
	_status(r, "agility.vendor_roadmaps_tracked") == "not_attested"
	_status(r, "inventory.migration_plan_exists") == "pass"
}

# A measured finding fails the attested TLS control whatever the attestation says.
test_measured_tls_finding_fails_the_attested_control if {
	r := _report(_doc("federal", _mixed_rows))
	_status(r, "federal.tls_endpoints_support_pqc_kem") == "fail"
	r2 := _report(json.remove(_doc("federal", _mixed_rows), ["pqc/federal/tls_endpoints_support_pqc_kem"]))
	_status(r2, "federal.tls_endpoints_support_pqc_kem") == "fail"
	r3 := _report(json.remove(_doc("federal", _pq_rows), ["pqc/federal/tls_endpoints_support_pqc_kem"]))
	_status(r3, "federal.tls_endpoints_support_pqc_kem") == "not_attested"
}

test_failing_data_controls_are_fail_with_their_findings if {
	r := _report(_doc("general", _mixed_rows))
	_status(r, "data.undersized_public_key") == "fail"
	_status(r, "data.unrecognised_algorithm") == "fail"
	_status(r, "data.quantum_vulnerable_migration") == "fail"
	_status(r, "data.input_contract_and_inventory_evidence") == "fail"
	some x in r.control_results
	x.id == "data.unrecognised_algorithm"
	count(x.findings) == 1
	contains(x.findings[0], "FROBNICATE")
}

test_missing_profile_is_evidence_missing_and_only_the_general_set_is_in_scope if {
	r := _report(json.remove(_doc("general", _pq_rows), ["pqc/profile"]))
	_status(r, "data.input_contract_and_inventory_evidence") == "evidence_missing"
	_status(r, "data.nist_approved_only") == "not_applicable"
	r.total_controls == 14
}

test_missing_assessment_date_under_federal_is_evidence_missing if {
	r := _report(json.remove(_doc("federal", _pq_rows), ["pqc/assessment_date"]))
	_status(r, "data.input_contract_and_inventory_evidence") == "evidence_missing"
}

test_host_evidence if {
	_status(_report(_with_host(_doc("general", _pq_rows), _host)), "host.pqc_not_disabled") == "pass"
	_status(_report(_with_host(_doc("general", _pq_rows), {"crypto_policy": "DEFAULT:NO-PQ"})), "host.pqc_not_disabled") == "fail"
	_status(_report(_with_host(_doc("general", _pq_rows), {"pqc_capable": true})), "host.pqc_not_disabled") == "evidence_missing"
}

test_profile_lists_follow_the_profile_sets if {
	plain := {p: _report(_doc(p, _pq_rows)) | some p in ["general", "federal", "nss"]}
	optional := {p: _report(_with_optional(_doc(p, _pq_rows))) | some p in ["general", "federal", "nss"]}
	every x in main.CONTROL_INDEX {
		_profile_set_agrees(x, plain, optional)
	}
}

_scope(r, id) := s if {
	some row in r.control_results
	row.id == id
	s := row.in_scope
}

# A profile-gated control is in scope exactly in its profiles; an always-selected control is in scope in every
# profile, and a conditional one only when its optional input is supplied.
_profile_set_agrees(x, plain, _) if {
	not x.id in _conditional
	every p in ["general", "federal", "nss"] {
		_scope(plain[p], x.id) == (p in x.profile)
	}
}

_profile_set_agrees(x, plain, optional) if {
	x.id in _conditional
	x.profile == ["general", "federal", "nss"]
	every p in ["general", "federal", "nss"] {
		_scope(optional[p], x.id) == true
		_scope(plain[p], x.id) == false
	}
}
