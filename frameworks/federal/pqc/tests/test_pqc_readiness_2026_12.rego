# Tests for the 2026-12-03 readiness review of pqc.main: the CNSA suite check on the inventory (nss), the
# required profile, TLS 1.3 (OMB M-26-15 Appendix A §4), usage of a post-quantum scheme, and OpenSSH names.

package pqc.readiness_2026_12_test

import rego.v1

import data.pqc.main
import data.pqc.main_test.base
import data.pqc.main_test.federal_base
import data.pqc.main_test.general_base

_row(alg, usage) := {"asset": concat("", ["a-", alg]), "algorithm": alg, "usage": usage, "pqc_migration_planned": true, "protocol": "tls", "criticality": "moderate"}

_with(fixture, rows) := json.patch(fixture, [{"op": "add", "path": "/pqc/crypto_inventory", "value": rows}])

_hits(vs, needle) := count([v | some v in vs; contains(v, needle)])

# ── CNSA suites on the inventory itself (nss) ───────────────────────────────

# The false pass this closes: every attested fact true and an inventory outside CNSA 2.0 was compliant.
test_nss_inventory_outside_cnsa_is_not_compliant if {
	rows := [
		_row("ML-KEM-512", "key_establishment"), _row("ML-KEM-768", "key_establishment"),
		_row("ML-DSA-44", "signature"), _row("SLH-DSA-SHA2-128s", "signature"),
		_row("AES-128", "symmetric"), _row("SHA-256", "hashing"),
	]
	r := main.compliance_report with input as _with(base, rows)
	r.compliant == false
	_hits(r.violations, "PQC CNSA (CNSS Policy 15)") == 6
	"data.cnsa_suite_algorithms" in r.failed_control_ids
}

test_cnsa_2_0_algorithms_pass if {
	rows := [
		_row("ML-KEM-1024", "key_establishment"), _row("ML-DSA-87", "signature"),
		_row("AES-256", "symmetric"), _row("AES-256-GCM", "symmetric"),
		_row("SHA-384", "hashing"), _row("SHA-512", "hashing"),
		_row("LMS_SHA256_M32_H10", "signature"), _row("XMSS-SHA2_10_256", "signature"),
		_row("TLS_AES_256_GCM_SHA384", "symmetric"), _row("MLKEM1024", "key_establishment"),
	]
	r := main.compliance_report with input as _with(base, rows)
	r.compliant == true
}

# CNSA 1.0 (Table II): RSA and DH of 3072 bits or more, ECDH / ECDSA on P-384.
test_cnsa_1_0_algorithms_pass_the_suite_check if {
	rows := [
		_row("RSA-3072", "signature"), _row("RSA-4096", "key_establishment"),
		_row("ECDSA-P384", "signature"), _row("ecdsa-sha2-nistp384", "signature"), _row("ECDH-P384", "key_establishment"),
		_row("DH-group15", "key_establishment"), _row("ffdhe3072", "key_establishment"),
		_row("diffie-hellman-group16-sha512", "key_establishment"),
	]
	r := main.compliance_report with input as _with(base, rows)
	_hits(r.violations, "PQC CNSA (CNSS Policy 15)") == 0
	r.compliant == true
}

test_classical_outside_cnsa_1_0_is_reported if {
	every alg in [
		"RSA-2048", "RSA", "sha256WithRSAEncryption", "ECDSA-P256", "ECDSA", "Ed25519", "X25519", "DSA-3072",
		"DH-group14", "ffdhe2048", "brainpoolP384r1", "secp256k1", "ElGamal-4096", "X25519MLKEM768",
		"SHA3-384", "HashML-DSA-87", "ML-KEM", "AES", "KMAC256",
	] {
		r := main.compliance_report with input as _with(base, [_row(alg, "signature")])
		_hits(r.violations, "PQC CNSA (CNSS Policy 15)") == 1
	}
}

test_suite_check_is_nss_only if {
	rows := [_row("ML-KEM-768", "key_establishment"), _row("AES-128", "symmetric"), _row("RSA-2048", "signature")]
	_hits(main.violations, "PQC CNSA") == 0 with input as _with(federal_base, rows)
	_hits(main.violations, "PQC CNSA") == 0 with input as _with(general_base, rows)
	main.compliant with input as _with(federal_base, rows)
}

# ── Profile must be stated ───────────────────────────────────────────────────

test_missing_or_null_profile_is_a_finding if {
	every p in [object.remove(general_base.pqc, {"profile"}), object.union(general_base.pqc, {"profile": null})] {
		r := main.compliance_report with input as {"pqc": p}
		r.compliant == false
		r.profile == "not stated"
		r.controls_evaluated == 14
		_hits(r.violations, "input.pqc.profile not collected") == 1
		r.violation_count == 1
	}
}

test_stated_profiles_have_no_profile_finding if {
	_hits(main.violations, "profile") == 0 with input as general_base
	_hits(main.violations, "profile") == 0 with input as federal_base
	_hits(main.violations, "profile") == 0 with input as base
}

# ── TLS 1.3 (OMB M-26-15 Appendix A §4), profile federal only ────────────────

test_tls_1_3_required_for_federal_only if {
	every bad in [false, null, "true", 1] {
		inp := json.patch(federal_base, [{"op": "add", "path": "/pqc/federal/tls_1_3_supported", "value": bad}])
		v := main.violations with input as inp
		count(v) == 1
		_hits(v, "OMB M-26-15 Appendix A §4: TLS endpoints do not all support TLS 1.3") == 1
	}

	# the memorandum does not apply to national security systems: the fact is not read under nss
	_hits(main.violations, "TLS 1.3") == 0 with input as json.patch(base, [{"op": "add", "path": "/pqc/federal", "value": {"tls_1_3_supported": false}}])
	_hits(main.violations, "TLS 1.3") == 0 with input as general_base
}

# ── Usage of a post-quantum scheme ───────────────────────────────────────────

test_post_quantum_scheme_under_the_wrong_usage_is_reported if {
	every pair in [["ML-KEM-1024", "signature"], ["ML-DSA-87", "key_establishment"], ["ML-KEM-768", "symmetric"], ["SLH-DSA-SHA2-128s", "hashing"], ["LMS_SHA256_M32_H10", "key_establishment"], ["X25519MLKEM768", "signature"]] {
		v := main.violations with input as _with(general_base, [_row(pair[0], pair[1])])
		_hits(v, "but its post-quantum part is a") == 1
	}
}

test_post_quantum_scheme_under_its_own_usage_is_not_reported if {
	every pair in [["ML-KEM-768", "key_establishment"], ["ML-DSA-65", "signature"], ["X25519MLKEM768", "key_establishment"], ["id-MLDSA65-RSA3072-PSS-SHA512", "signature"], ["RSA-3072", "key_establishment"], ["AES-256", "symmetric"]] {
		main.compliant with input as _with(general_base, [_row(pair[0], pair[1])])
	}
}

# ── OpenSSH names as sshd prints them ────────────────────────────────────────

_class(alg) := c if {
	r := main.compliance_report with input as _with(general_base, [_row(alg, "signature")])
	c := r.inventory_classification[0].class
}

test_openssh_names_classify if {
	every alg in ["ssh-ed25519", "ssh-rsa", "ssh-dss", "ssh-ed25519-cert-v01@openssh.com", "sk-ssh-ed25519@openssh.com", "rsa-sha2-512", "ecdsa-sha2-nistp256", "diffie-hellman-group14-sha256", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "curve25519-sha256@libssh.org"] {
		_class(alg) == "quantum_vulnerable"
	}
	_class("mlkem768x25519-sha256") == "hybrid"
	_class("sntrup761x25519-sha512@openssh.com") == "hybrid_non_nist"
}

# diffie-hellman-group1-sha1 is 768-bit MODP with SHA-1: both are reported, and a migration plan clears neither.
test_openssh_group1_sha1_is_undersized_and_sha1 if {
	v := main.violations with input as _with(general_base, [_row("diffie-hellman-group1-sha1", "key_establishment")])
	_hits(v, "below 112 bits of classical security") == 1
	_hits(v, "uses SHA-1") == 1
}

test_kmac_is_recognised if {
	r := main.compliance_report with input as _with(general_base, [_row("KMAC256", "hashing")])
	r.compliant == true
	r.inventory_classification[0].class == "symmetric_or_hash"
}

# ── Names Windows (Schannel) and network devices (IKE / IPsec / SSH) print ───

test_windows_and_network_names_classify if {
	every alg in [
		"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_RSA_WITH_AES_256_CBC_SHA", "NistP384", "curve25519", "ECDH_P384",
		"ecp256", "ecp384", "ecp521", "modp2048", "x509v3-ssh-rsa", "x509v3-ecdsa-sha2-nistp384",
	] {
		_class(alg) == "quantum_vulnerable"
	}
	every alg in ["aes256gcm16", "esp-aes256", "prf-sha384", "hmac-sha1-96", "hmac-sha2-256", "aes256-ctr"] {
		_class(alg) == "symmetric_or_hash"
	}
}

# A bare SHA is SHA-1: the TLS suite and the truncated MAC are both reported.
test_bare_sha_and_truncated_sha1_are_sha1 if {
	every alg in ["TLS_RSA_WITH_AES_256_CBC_SHA", "hmac-sha1-96", "esp-sha-hmac"] {
		v := main.violations with input as _with(general_base, [_row(alg, "symmetric")])
		_hits(v, "uses SHA-1") == 1
	}
	v2 := main.violations with input as _with(general_base, [_row("TLS_AES_256_GCM_SHA384", "symmetric")])
	_hits(v2, "SHA-1") == 0
	v3 := main.violations with input as _with(general_base, [_row("ecdsa-sha2-nistp256", "signature")])
	_hits(v3, "SHA-1") == 0
}

# IKE random ECP groups: ecp384 is the CNSA 1.0 curve; ecp256 and ecp521 are not (CNSS Policy 15 Table II: P-384).
test_ecp_groups_against_cnsa if {
	_hits(main.violations, "PQC CNSA") == 0 with input as _with(base, [_row("ecp384", "key_establishment")])
	_hits(main.violations, "PQC CNSA") == 1 with input as _with(base, [_row("ecp256", "key_establishment")])
	_hits(main.violations, "PQC CNSA") == 1 with input as _with(base, [_row("ecp521", "key_establishment")])
}

# 2026-12-25 validation: P-521 (ECDH, ECDSA, IKE group 21) is outside CNSA 1.0 under nss
test_p521_is_not_a_cnsa_1_0_curve if {
	every alg in ["ECDH-P521", "ECDSA-P521", "secp521r1", "DH-group21"] {
		_hits(main.violations, "PQC CNSA") == 1 with input as _with(base, [_row(alg, "key_establishment")])
	}
}

test_p384_is_a_cnsa_1_0_curve if {
	every alg in ["ECDH-P384", "ECDSA-P384", "secp384r1", "DH-group20"] {
		_hits(main.violations, "PQC CNSA") == 0 with input as _with(base, [_row(alg, "key_establishment")])
	}
}
