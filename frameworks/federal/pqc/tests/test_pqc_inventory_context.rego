package pqc.context_test

import rego.v1

import data.pqc.main
import data.pqc.main_test.federal_base
import data.pqc.main_test.general_base

# v1.1: row context, the assessment date and deadlines, harvest-now-decrypt-later priority, measured TLS
# key establishment and host evidence.

_row(asset, alg, usage, extra) := object.union({"asset": asset, "algorithm": alg, "usage": usage, "pqc_migration_planned": true}, extra)

_ctx := {"protocol": "tls", "criticality": "high"}

_report(fixture, patch) := r if {
	r := main.compliance_report with input as {"pqc": object.union(fixture.pqc, patch)}
}

_hits(vs, needle) := count([v | some v in vs; contains(v, needle)])

# ── Row context ──────────────────────────────────────────────────────────────

test_federal_row_without_context_is_reported if {
	r := _report(federal_base, {"crypto_inventory": [_row("vpn", "RSA-3072", "key_establishment", {})]})
	r.compliant == false
	"data.inventory_context" in r.failed_control_ids
	_hits(r.violations, "does not state protocol or criticality") == 1
}

test_general_row_without_context_is_not_a_finding if {
	r := _report(general_base, {"crypto_inventory": [_row("vpn", "RSA-3072", "key_establishment", {})]})
	r.compliant == true
}

test_invalid_enum_and_types_are_reported if {
	rows := [_row("vpn", "RSA-3072", "key_establishment", {"protocol": "TLS", "criticality": "critical", "data_lifetime_years": "ten", "client_offered_pqc": "yes"})]
	r := _report(general_base, {"crypto_inventory": rows})
	_hits(r.violations, "evidence invalid") == 4
}

test_negative_lifetime_is_reported if {
	r := _report(general_base, {"crypto_inventory": [_row("vpn", "RSA-3072", "key_establishment", {"data_lifetime_years": -1})]})
	_hits(r.violations, "data_lifetime_years is negative") == 1
}

# ── Assessment date and deadlines ────────────────────────────────────────────

test_federal_requires_assessment_date if {
	r := main.compliance_report with input as {"pqc": object.remove(federal_base.pqc, {"assessment_date"})}
	_hits(r.violations, "input.pqc.assessment_date not collected") == 1
	r.assessment_date == "not supplied"
	every d in r.deadlines {
		d.status == "not evaluated"
	}
}

test_general_without_date_is_compliant_and_not_evaluated if {
	r := main.compliance_report with input as {"pqc": object.remove(general_base.pqc, {"assessment_date"})}
	r.compliant == true
	r.assessment_date == "not supplied"
}

test_invalid_date_is_reported_in_every_profile if {
	every bad in ["04/12/2026", "2026-13-40", 20261204] {
		r := _report(general_base, {"assessment_date": bad})
		_hits(r.violations, "is not a YYYY-MM-DD date") == 1
	}
}

test_plan_clears_before_the_deadline_and_not_after if {
	rows := [_row("vpn", "RSA-3072", "key_establishment", _ctx), _row("sign", "RSA-3072", "signature", _ctx)]
	before := _report(federal_base, {"crypto_inventory": rows, "assessment_date": "2030-12-31"})
	before.compliant == true
	after_kem := _report(federal_base, {"crypto_inventory": rows, "assessment_date": "2031-01-01"})
	after_kem.failed_control_ids == ["data.deadline_passed"]
	_hits(after_kem.violations, "after the 2030-12-31 date") == 1
	after_sig := _report(federal_base, {"crypto_inventory": rows, "assessment_date": "2032-01-01"})
	_hits(after_sig.violations, "EO 14412") == 2
}

test_federal_deadline_is_for_high_value_and_high_impact_only if {
	rows := [_row("vpn", "RSA-3072", "key_establishment", {"protocol": "tls", "criticality": "moderate"})]
	r := _report(federal_base, {"crypto_inventory": rows, "assessment_date": "2032-06-01"})
	r.compliant == true
}

test_disallowed_after_2035_in_every_profile if {
	rows := [_row("vpn", "RSA-3072", "key_establishment", {})]
	r := _report(general_base, {"crypto_inventory": rows, "assessment_date": "2036-01-01"})
	r.failed_control_ids == ["data.deadline_passed"]
	ok := _report(general_base, {"crypto_inventory": rows, "assessment_date": "2035-12-31"})
	ok.compliant == true
}

test_legacy_hash_disallowed_after_2030 if {
	rows := [_row("log", "SHA-224", "hashing", {})]
	r := _report(general_base, {"crypto_inventory": rows, "assessment_date": "2031-01-01"})
	_hits(r.violations, "112-bit-security hash") == 1
}

test_deadline_table_by_profile_and_days if {
	g := _report(general_base, {"assessment_date": "2026-12-04"})
	count(g.deadlines) == 2
	f := _report(federal_base, {})
	count(f.deadlines) == 5
	some d in f.deadlines
	d.date == "2030-01-02"
	d.status == "ahead"
	d.days_remaining == 1125
}

# ── Priority ─────────────────────────────────────────────────────────────────

test_priority_puts_key_establishment_first if {
	rows := [
		_row("hva-vpn", "ECDH-P384", "key_establishment", _ctx),
		_row("archive", "RSA-3072", "key_establishment", {"protocol": "tls", "criticality": "low", "data_lifetime_years": 10}),
		_row("web", "RSA-3072", "key_establishment", {"protocol": "tls", "criticality": "low", "data_lifetime_years": 1}),
		_row("sign", "RSA-3072", "signature", _ctx),
		_row("pq", "ML-KEM-768", "key_establishment", _ctx),
	]
	r := _report(federal_base, {"crypto_inventory": rows})
	r.migration_priority.tier_1_assets == ["archive", "hva-vpn"]
	r.migration_priority.tier_2_key_establishment == 1
	r.migration_priority.tier_3_signature_and_other == 1
	[c.migration_priority | some c in r.inventory_classification] == [1, 1, 2, 3, "not applicable"]
}

# ── Measured TLS ─────────────────────────────────────────────────────────────

test_measured_classical_tls_contradicts_the_attestation if {
	rows := [_row("web:443", "X25519", "key_establishment", object.union(_ctx, {"client_offered_pqc": true}))]
	r := _report(federal_base, {"crypto_inventory": rows})
	r.failed_control_ids == ["federal.tls_endpoints_support_pqc_kem"]
	r.tls_key_establishment_measured == {"endpoints": 1, "post_quantum_or_hybrid": 0, "quantum_vulnerable": 1}
}

test_classical_tls_without_a_pqc_offer_is_not_evidence_against if {
	rows := [_row("web:443", "X25519", "key_establishment", _ctx)]
	r := _report(federal_base, {"crypto_inventory": rows})
	r.compliant == true
}

test_measured_hybrid_tls_passes if {
	rows := [_row("web:443", "X25519MLKEM768", "key_establishment", object.union(_ctx, {"client_offered_pqc": true}))]
	r := _report(federal_base, {"crypto_inventory": rows})
	r.compliant == true
	r.tls_key_establishment_measured.post_quantum_or_hybrid == 1
}

# ── Host evidence ────────────────────────────────────────────────────────────

test_no_pq_subpolicy_is_a_finding if {
	every policy in ["DEFAULT:NO-PQ", "FIPS:no-pq", "FUTURE:AD-SUPPORT:NO-PQ"] {
		r := _report(general_base, {"host": {"crypto_policy": policy}})
		r.failed_control_ids == ["host.pqc_not_disabled"]
		r.total_controls == 15
	}
}

test_default_policy_passes_and_is_reported if {
	r := _report(general_base, {"host": {"crypto_policy": "DEFAULT", "pqc_capable": true, "openssl_version": "3.5.5"}})
	r.compliant == true
	r.host == {"crypto_policy": "DEFAULT", "pqc_capable": true, "openssl_version": "3.5.5"}
}

test_host_supplied_without_policy_is_evidence_missing if {
	r := _report(general_base, {"host": {"pqc_capable": false}})
	_hits(r.violations, "input.pqc.host.crypto_policy not collected") == 1
}

test_no_host_block_keeps_the_control_out_of_scope if {
	r := main.compliance_report with input as general_base
	r.total_controls == 14
	r.host.crypto_policy == "not collected"
}

test_host_wrong_types_are_reported if {
	r := _report(general_base, {"host": {"crypto_policy": "DEFAULT", "pqc_capable": "yes"}})
	_hits(r.violations, "host.pqc_capable is not a boolean") == 1
	bad := _report(general_base, {"host": "DEFAULT"})
	_hits(bad.violations, "host must be an object") == 1
}
