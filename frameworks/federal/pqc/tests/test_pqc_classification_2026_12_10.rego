# Tests for pqc.main v1.2 (2026-12-10): pre-standard and pending names in a class of their own and out of the
# post-quantum counts, hybrids counted beside pure post-quantum, DSA not NIST-approved (FIPS 186-5), the SHA-1
# status wording, and hybrids under nss reported as not judged against CNSA 2.0.
package pqc.classification_2026_12_10_test

import rego.v1

import data.pqc.main
import data.pqc.main_test.base
import data.pqc.main_test.federal_base
import data.pqc.main_test.general_base

_row(alg, usage) := {"asset": concat("", ["a-", alg]), "algorithm": alg, "usage": usage, "pqc_migration_planned": true, "protocol": "tls", "criticality": "moderate"}

_with(fixture, rows) := json.patch(fixture, [{"op": "add", "path": "/pqc/crypto_inventory", "value": rows}])

_hits(vs, needle) := count([v | some v in vs; contains(v, needle)])

_class_of(r, alg) := [c.class | some c in r.inventory_classification; c.algorithm == alg][0]

test_report_version_is_1_2 if {
	r := main.compliance_report with input as {}
	r.version == "1.2"
}

# ── Only a NIST-approved post-quantum algorithm is credited ─────────────────

_mixed := [
	_row("ML-KEM-768", "key_establishment"), _row("ML-DSA-65", "signature"),
	_row("X25519MLKEM768", "key_establishment"), _row("mlkem768x25519-sha256", "key_establishment"),
	_row("Kyber768", "key_establishment"), _row("Dilithium3", "signature"), _row("Falcon-512", "signature"),
	_row("HQC-128", "key_establishment"), _row("X25519Kyber768Draft00", "key_establishment"),
	_row("sntrup761x25519-sha512@openssh.com", "key_establishment"),
	_row("RSA-3072", "signature"), _row("AES-256", "symmetric"),
]

test_asset_counts_credit_approved_algorithms_only if {
	r := main.compliance_report with input as _with(general_base, _mixed)
	r.inventory_assets_total == 12
	r.inventory_assets_post_quantum == 2
	r.inventory_assets_hybrid == 2
	r.inventory_assets_pqc == 4
	r.inventory_assets_post_quantum_not_nist_approved == 6
	r.inventory_assets_hybrid_not_nist_approved == 1
	r.inventory_assets_hybrid_non_nist == 1
	r.inventory_assets_quantum_vulnerable == 1
	r.inventory_assets_symmetric_or_hash == 1

	# reported, not a violation, in the general profile
	r.compliant == true
}

test_classes_of_pre_standard_pending_and_hybrid_rows if {
	r := main.compliance_report with input as _with(general_base, _mixed)
	want := {
		"ML-KEM-768": "post_quantum", "ML-DSA-65": "post_quantum",
		"X25519MLKEM768": "hybrid", "mlkem768x25519-sha256": "hybrid",
		"Kyber768": "post_quantum_not_nist_approved", "Dilithium3": "post_quantum_not_nist_approved",
		"Falcon-512": "post_quantum_not_nist_approved", "HQC-128": "post_quantum_not_nist_approved",
		"X25519Kyber768Draft00": "hybrid_not_nist_approved",
		"sntrup761x25519-sha512@openssh.com": "hybrid_non_nist",
		"RSA-3072": "quantum_vulnerable", "AES-256": "symmetric_or_hash",
	}
	every alg, cls in want {
		_class_of(r, alg) == cls
	}
}

test_migration_percentages_are_split if {
	r := main.compliance_report with input as _with(general_base, _mixed)
	p := r.migration_progress

	# 11 public-key rows: 2 post-quantum, 2 hybrid, 6 not approved, 1 planned
	p.public_key_assets == 11
	p.migrated == 2
	p.hybrid_deployed == 2
	p.post_quantum_not_nist_approved == 6
	p.percent_post_quantum == 18.2
	p.percent_hybrid == 18.2
	p.percent_migrated == 36.4
	r.migration_complete == false
}

test_measured_tls_does_not_credit_a_pre_standard_hybrid if {
	rows := [_row("X25519MLKEM768", "key_establishment"), _row("X25519Kyber768Draft00", "key_establishment")]
	r := main.compliance_report with input as _with(general_base, rows)
	r.tls_key_establishment_measured == {"endpoints": 2, "post_quantum_or_hybrid": 1, "quantum_vulnerable": 0}
}

test_pre_standard_rows_still_fail_nist_approved_only_under_federal if {
	every alg in ["Kyber768", "Falcon-512", "HQC-128", "X25519Kyber768Draft00"] {
		usage := {"Falcon-512": "signature"}
		r := main.compliance_report with input as _with(federal_base, [_row(alg, object.get(usage, alg, "key_establishment"))])
		r.failed_control_ids == ["data.nist_approved_only"]
	}
}

# ── DSA: FIPS 186-5 no longer approves it for signature generation ──────────

test_dsa_is_not_nist_approved if {
	every alg in ["DSA", "DSA-2048", "DSA-3072", "ssh-dss", "dsaEncryption"] {
		rf := main.compliance_report with input as _with(federal_base, [_row(alg, "signature")])
		rf.failed_control_ids == ["data.nist_approved_only"]
		_hits(rf.violations, "FIPS 186-5 no longer approves for signature generation") == 1

		# still classical and under a plan: reported, not a violation, in the general profile
		rg := main.compliance_report with input as _with(general_base, [_row(alg, "signature")])
		rg.compliant == true
		_class_of(rg, alg) == "quantum_vulnerable"
		rg.inventory_assets_not_nist_approved == 1
	}
}

# SP 800-186 allows the Brainpool curves for interoperability and secp256k1 for blockchain-related applications.
test_curves_sp_800_186_allows_are_not_flagged if {
	every alg in ["brainpoolP256r1", "brainpoolP384r1", "secp256k1", "ECDSA-P256", "ecdsa-sha2-nistp384", "RSA-2048", "Ed25519"] {
		r := main.compliance_report with input as _with(federal_base, [_row(alg, "signature")])
		r.compliant == true
		r.inventory_assets_not_nist_approved == 0
	}
}

# ── SHA-1: deprecated now, disallowed after 2030; the control id is unchanged ─

test_sha1_message_states_deprecated_now_and_disallowed_after_2030 if {
	r := main.compliance_report with input as _with(general_base, [_row("ML-KEM-768", "key_establishment"), {"asset": "ci", "algorithm": "HMAC-SHA1", "usage": "hashing"}])
	r.failed_control_ids == ["data.disallowed_symmetric_or_hash"]
	_hits(r.violations, "deprecated now for all remaining applications and will be disallowed in FIPS-validated cryptographic modules after 2030") == 1
	_hits(r.violations, "it is not yet disallowed") == 1
}

# ── nss: a hybrid is not judged against CNSA 2.0, never a pass ──────────────

test_hybrid_under_nss_is_not_judged_and_not_a_pass if {
	every alg in ["SecP384r1MLKEM1024", "MLKEM1024-P384", "X25519MLKEM768", "X25519Kyber768Draft00", "sntrup761x25519-sha512"] {
		r := main.compliance_report with input as _with(base, [_row(alg, "key_establishment")])
		r.compliant == false
		"data.cnsa_suite_algorithms" in r.failed_control_ids
		_hits(r.violations, "not judged against CNSA 2.0 and is not a pass") == 1
		_hits(r.violations, "draft-becker-cnsa2-tls-profile-06 §7.2") == 1
	}
}

test_cnsa_algorithm_alone_passes_under_nss if {
	r := main.compliance_report with input as _with(base, [_row("ML-KEM-1024", "key_establishment"), _row("ML-DSA-87", "signature")])
	r.compliant == true
	_hits(r.violations, "not judged") == 0
}

test_hybrid_is_not_a_cnsa_finding_outside_nss if {
	rows := [_row("SecP384r1MLKEM1024", "key_establishment"), _row("X25519MLKEM768", "key_establishment")]
	main.compliant with input as _with(federal_base, rows)
	main.compliant with input as _with(general_base, rows)
}
