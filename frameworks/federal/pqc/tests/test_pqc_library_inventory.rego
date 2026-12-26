# Cryptographic libraries read from SBOMs (input.pqc.library_inventory) in pqc.main: a not_capable library with no
# migration plan is a finding, an unknown one is evidence missing and never counted as capable, a required section
# that is absent decides like any other, malformed records are findings, and a complete, current inventory meets
# agility.library_inventory_maintained when it is not attested.
package pqc.library_inventory_test

import rego.v1

import data.pqc.control_results_test as cr
import data.pqc.main

_att := {"complete": true, "refreshed_within_year": true, "hndl_data_identified": true, "migration_plan_exists": true}

_agility := {"algorithms_replaceable": true, "vendor_roadmaps_tracked": true}

_rows := [{"asset": "api-gw", "algorithm": "ML-KEM-768", "usage": "key_establishment", "protocol": "tls", "criticality": "moderate"}]

_lib(component, version, capable) := {
	"asset": sprintf("app-01:sbom:payments-api:%s@%s", [component, version]), "library": component,
	"component": component, "version": version, "pqc_capable": capable, "pqc_bound_version": "3.5.0",
	"basis": "capable_from", "ecosystem": "github", "sbom": "payments-api",
	"purl": sprintf("pkg:github/%s/%s", [component, component]),
}

_capable := _lib("openssl", "3.5.1", "capable")

_not_capable := object.union(_lib("bouncycastle", "1.70", "not_capable"), {"basis": "not_capable_below", "ecosystem": "maven"})

_unknown := object.union(_lib("openssl-libs", "3.2.2", "unknown"), {"basis": "distribution_build", "ecosystem": "rpm"})

_doc(libs) := {
	"pqc": {
		"profile": "general", "assessment_date": "2026-12-26", "inventory": _att, "agility": _agility,
		"crypto_inventory": _rows, "library_inventory": libs,
	},
	"system_info": {"required_sections": ["certificates", "ssh_host_keys", "ssh_kex", "tls_listeners", "libraries"]},
}

_report(inp) := r if {
	r := main.compliance_report with input as inp
}

_status(r, id) := s if {
	some x in r.control_results
	x.id == id
	s := x.status
}

_basis(r, id) := b if {
	some x in r.control_results
	x.id == id
	b := x.basis
}

_has(r, text) if {
	some v in r.violations
	contains(v, text)
}

_agility_msg := "PQC Crypto-Agility: No maintained inventory of cryptographic libraries and their PQC support status"

# ── without library input nothing changes ────────────────────────────────────

test_without_library_input_the_control_is_not_in_scope if {
	inp := {"pqc": {"profile": "general", "assessment_date": "2026-12-26", "inventory": _att, "agility": _agility, "crypto_inventory": _rows}}
	r := _report(inp)
	not "data.library_pqc_capability" in r.evaluated_control_ids
	_status(r, "data.library_pqc_capability") == "not_applicable"
	_agility_msg in r.violations
	_status(r, "agility.library_inventory_maintained") == "not_attested"
	_basis(r, "agility.library_inventory_maintained") == "attestation"
	r.libraries.supplied == false
	r.libraries.required == false
	r.libraries.total == 0
}

# ── capability ───────────────────────────────────────────────────────────────

test_capable_libraries_pass_and_meet_the_agility_control if {
	r := _report(_doc([_capable]))
	_status(r, "data.library_pqc_capability") == "pass"
	_status(r, "agility.library_inventory_maintained") == "pass"
	_basis(r, "agility.library_inventory_maintained") == "evidence"
	not _agility_msg in r.violations
	r.compliant
	r.libraries.capable == 1
	r.libraries.complete_and_current == true
}

test_a_not_capable_library_without_a_plan_is_a_finding if {
	r := _report(_doc([_capable, _not_capable]))
	_status(r, "data.library_pqc_capability") == "fail"
	_has(r, "PQC cryptographic library: 'app-01:sbom:payments-api:bouncycastle@1.70' (bouncycastle 1.70, from SBOM payments-api) has no NIST-approved post-quantum algorithm in this release (not_capable_below; bound 3.5.0) and no migration is planned")
	not r.compliant
	r.libraries.not_capable == 1
	r.libraries.not_capable_not_planned == 1
}

test_a_not_capable_library_with_a_plan_is_not_a_finding if {
	r := _report(_doc([object.union(_not_capable, {"pqc_migration_planned": true})]))
	_status(r, "data.library_pqc_capability") == "pass"
	r.libraries.not_capable == 1
	r.libraries.not_capable_not_planned == 0
	some row in r.libraries.rows
	row.state == "not_capable_planned"
}

# A plan must be the boolean true: false does not count, a string is malformed.
test_only_a_boolean_true_plan_counts if {
	_status(_report(_doc([object.union(_not_capable, {"pqc_migration_planned": false})])), "data.library_pqc_capability") == "fail"
	r := _report(_doc([object.union(_not_capable, {"pqc_migration_planned": "true"})]))
	_has(r, "library_inventory[0]: pqc_migration_planned, when present, must be a boolean")
}

test_an_unknown_library_is_counted_apart_and_is_not_a_pass if {
	r := _report(_doc([_capable, _unknown]))
	_status(r, "data.library_pqc_capability") == "evidence_missing"
	_has(r, "PQC Evidence missing — the post-quantum capability of cryptographic library 'app-01:sbom:payments-api:openssl-libs@3.2.2'")
	not r.compliant
	r.libraries.unknown == 1
	r.libraries.capable == 1
}

test_an_unknown_library_with_a_plan_is_not_a_finding if {
	r := _report(_doc([object.union(_unknown, {"pqc_migration_planned": true})]))
	_status(r, "data.library_pqc_capability") == "pass"
	r.libraries.unknown == 1
	r.libraries.unknown_not_planned == 0
}

test_not_capable_and_unknown_together_fail if {
	_status(_report(_doc([_not_capable, _unknown])), "data.library_pqc_capability") == "fail"
}

# An SBOM that lists no cryptographic library is a reading that found none.
test_an_empty_list_is_a_reading_that_found_none if {
	r := _report(_doc([]))
	_status(r, "data.library_pqc_capability") == "pass"
	_status(r, "agility.library_inventory_maintained") == "pass"
	r.libraries.total == 0
}

# ── a required section that is absent decides ────────────────────────────────

test_a_required_library_section_that_is_absent_is_evidence_missing if {
	r := _report(json.remove(_doc([]), ["pqc/library_inventory"]))
	"data.library_pqc_capability" in r.evaluated_control_ids
	_status(r, "data.library_pqc_capability") == "evidence_missing"
	_has(r, "PQC Evidence missing — input.pqc.library_inventory not collected: system_info.required_sections names libraries")
	not r.compliant
	_agility_msg in r.violations
}

test_an_inventory_that_is_not_required_is_still_judged if {
	r := _report(json.remove(_doc([_not_capable]), ["system_info"]))
	_status(r, "data.library_pqc_capability") == "fail"
	r.libraries.required == false

	# not required, so not shown complete: the agility control is not met by it
	_agility_msg in r.violations
}

# ── malformed input is a finding, never skipped ──────────────────────────────

_malformed(libs, text) if {
	r := _report(_doc(libs))
	_status(r, "data.library_pqc_capability") == "fail"
	_has(r, text)
	_agility_msg in r.violations
}

test_malformed_library_input_is_a_finding if {
	_malformed({"openssl": "3.5.1"}, "library_inventory must be an array of library records")
	_malformed(["openssl"], "library_inventory[0]: the record is not an object")
	_malformed([object.remove(_capable, ["asset"])], "asset, library, component, sbom and basis must be non-empty strings")
	_malformed([object.union(_capable, {"library": ""})], "asset, library, component, sbom and basis must be non-empty strings")
	_malformed([object.union(_capable, {"pqc_capable": "yes"})], "pqc_capable must be capable, not_capable or unknown")
	_malformed([object.remove(_capable, ["pqc_capable"])], "pqc_capable must be capable, not_capable or unknown")
	_malformed([object.union(_capable, {"version": 3.5})], "version and ecosystem must be strings")
	_malformed([object.union(_capable, {"purl": 7})], "pqc_bound_version and purl, when present, must be strings")
}

test_a_malformed_record_is_counted_and_not_classified if {
	r := _report(_doc([_capable, object.union(_capable, {"pqc_capable": "maybe"})]))
	r.libraries.total == 2
	r.libraries.malformed == 1
	r.libraries.capable == 1
	r.libraries.complete_and_current == false
}

test_an_empty_version_is_a_string if {
	_status(_report(_doc([object.union(_capable, {"version": "", "ecosystem": ""})])), "data.library_pqc_capability") == "pass"
}

# ── the agility control: an attestation is not overridden ────────────────────

test_an_attested_false_is_not_overridden_by_the_inventory if {
	inp := json.patch(_doc([_capable]), [{"op": "add", "path": "/pqc/agility/library_inventory_maintained", "value": false}])
	r := _report(inp)
	_status(r, "agility.library_inventory_maintained") == "fail"
	_basis(r, "agility.library_inventory_maintained") == "attestation"
}

test_a_mistyped_attestation_is_not_overridden_by_the_inventory if {
	inp := json.patch(_doc([_capable]), [{"op": "add", "path": "/pqc/agility/library_inventory_maintained", "value": "yes"}])
	_status(_report(inp), "agility.library_inventory_maintained") == "not_attested"
}

test_an_inventory_without_an_assessment_date_is_not_current if {
	r := _report(json.remove(_doc([_capable]), ["pqc/assessment_date"]))
	_agility_msg in r.violations
	r.libraries.complete_and_current == false
}

# ── no crypto inventory: no evidence pass ────────────────────────────────────

test_an_empty_crypto_inventory_gives_no_library_pass if {
	r := _report(json.patch(_doc([_capable]), [{"op": "replace", "path": "/pqc/crypto_inventory", "value": []}]))
	_status(r, "data.library_pqc_capability") == "evidence_missing"
}

# ── the per-control invariants hold with library input ───────────────────────

_invariant_cases := [
	_doc([_capable]), _doc([_capable, _not_capable, _unknown]), _doc([]), _doc({"a": 1}), _doc(["x"]),
	json.remove(_doc([]), ["pqc/library_inventory"]),
	json.patch(_doc([_capable]), [{"op": "add", "path": "/pqc/agility/library_inventory_maintained", "value": false}]),
	json.patch(_doc([_capable]), [{"op": "replace", "path": "/pqc/crypto_inventory", "value": []}]),
]

test_invariant_cases_count if count(_invariant_cases) == 8

test_control_results_invariants_case_0 if cr._holds(_report(_invariant_cases[0]))

test_control_results_invariants_case_1 if cr._holds(_report(_invariant_cases[1]))

test_control_results_invariants_case_2 if cr._holds(_report(_invariant_cases[2]))

test_control_results_invariants_case_3 if cr._holds(_report(_invariant_cases[3]))

test_control_results_invariants_case_4 if cr._holds(_report(_invariant_cases[4]))

test_control_results_invariants_case_5 if cr._holds(_report(_invariant_cases[5]))

test_control_results_invariants_case_6 if cr._holds(_report(_invariant_cases[6]))

test_control_results_invariants_case_7 if cr._holds(_report(_invariant_cases[7]))
