package fedramp.crypto_families_test

import rego.v1

# 2026-12-25 validation: disallowed algorithms are matched by family and size, not by exact spelling

_v(algs) := v if {
	v := data.fedramp.violation_crypto with input as {"cryptography": {"fips_140_validated": true, "algorithms_in_use": algs}}
}

_flagged(alg) if {
	some m in _v([alg])
	contains(m, "is not approved or is disallowed")
}

test_spellings_of_disallowed_families_are_flagged if {
	every alg in ["3DES-CBC", "RC4-128", "RSA-512", "DES-CBC", "TripleDES", "DSA-1024", "MD2", "des", "rsa 1024", "ECDSA-P192", "DH-1024"] {
		_flagged(alg)
	}
}

test_approved_algorithms_are_not_flagged if {
	every alg in ["AES-256", "AES-128-GCM", "RSA-2048", "RSA-3072", "ECDSA-P256", "ECDH-P384", "SHA-256", "DH-2048", "HMAC-SHA256"] {
		not _flagged(alg)
	}
}
