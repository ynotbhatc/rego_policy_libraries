package cra.crypto_evidence_names_test

import rego.v1

# Review 2026-12-16 (defect 1). The two checks of Annex I Part I (2)(e) compared protocol and cipher names with
# the exact strings "SSLv2", "SSLv3", "TLS1.0", "TLS1.1" and "DES", "3DES", "RC4", "MD5", "SHA1", "RC2", "EXPORT".
# Any other spelling passed, and so did any other string. Names are normalised now, a weak algorithm is found
# as a token inside a suite name, and a name that is neither deprecated or weak nor recognised is evidence
# invalid.

_report(protocols, ciphers) := r if {
	r := data.cra.crypto_evidence.compliance_report with input as {"cryptography": {"protocols_in_use": protocols, "ciphers_in_use": ciphers}}
}

_deprecated(name) := sprintf("CRA Annex I Part I (2)(e): Deprecated transport protocol '%s' in use — not state-of-the-art for transmission confidentiality", [name])

_weak(name) := sprintf("CRA Annex I Part I (2)(e): Weak cipher '%s' in use — not state-of-the-art for transmission confidentiality", [name])

# The reproducing input of the review: no finding and compliant: true before the fix.
test_review_input_is_not_compliant if {
	r := _report(["TLSv1.0", "SSL 3.0", "tls1.1"], ["rc4", "3des-cbc", "DES-CBC3-SHA"])
	r.compliant == false
	r.violations == {
		_deprecated("TLSv1.0"), _deprecated("SSL 3.0"), _deprecated("tls1.1"),
		_weak("rc4"), _weak("3des-cbc"), _weak("DES-CBC3-SHA"),
	}
}

test_good_names_pass_in_their_common_spellings if {
	protocols := ["TLS1.2", "TLS 1.2", "TLSv1.2", "tlsv1.2", "TLS_1_2", "tls1_2", "Tls12", "TLS-1.2", "TLS1.3", "TLS 1.3", "TLSv1.3", "Tls13", "DTLSv1.2", "DTLS 1.3"]
	ciphers := [
		"AES-256-GCM", "AES256-GCM-SHA384", "AES128-GCM-SHA256", "CHACHA20-POLY1305",
		"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
		"TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_8_SHA256",
		"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
		"ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-CHACHA20-POLY1305",
		"DHE-RSA-AES128-GCM-SHA256", "ecdhe-ecdsa-aes256-gcm-sha384",
	]
	r := _report(protocols, ciphers)
	r.compliant == true
	r.violation_count == 0
	every p in protocols {
		_report([p], ["AES-256-GCM"]).compliant == true
	}
	every c in ciphers {
		_report(["TLS1.3"], [c]).compliant == true
	}
}

test_deprecated_protocols_are_found_in_every_spelling if {
	every p in ["SSLv2", "SSLv3", "TLS1.0", "TLS1.1", "SSL 2.0", "SSL 3.0", "sslv3", "SSL3", "SSL", "TLSv1", "TLSv1.0", "TLS 1.0", "tls1_0", "Tls10", "TLSv1.1", "tls1.1", "TLS_1_1", "Tls11", "DTLSv1.0", "DTLS 1.0"] {
		r := _report(["TLS1.3", p], ["AES-256-GCM"])
		r.compliant == false
		r.violations == {_deprecated(p)}
	}
}

test_weak_ciphers_are_found_as_tokens if {
	every c in [
		"DES", "3DES", "RC4", "MD5", "SHA1", "RC2", "EXPORT", "rc4", "des", "3des", "3des-cbc", "des-ede3-cbc",
		"DES-CBC3-SHA", "ECDHE-RSA-DES-CBC3-SHA", "RC4-SHA", "RC4-MD5", "arcfour", "arcfour256", "RC2-CBC-MD5",
		"IDEA-CBC-SHA", "EXP-RC4-MD5", "NULL-SHA256", "ADH-AES128-GCM-SHA256", "AES128-SHA", "ECDHE-RSA-AES128-SHA",
		"TLS_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_RSA_WITH_RC4_128_MD5", "TLS_RSA_WITH_RC4_128_SHA",
		"TLS_RSA_EXPORT_WITH_RC4_40_MD5", "TLS_RSA_WITH_NULL_SHA256", "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
		"TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_RSA_WITH_DES_CBC_SHA",
	] {
		r := _report(["TLS1.3"], ["AES-256-GCM", c])
		r.compliant == false
		r.violations == {_weak(c)}
	}
}

# A weak algorithm is a token, never a part of another word: none of these holds one.
test_strong_names_hold_no_weak_token if {
	every c in ["AES256-GCM-SHA384", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE-ECDSA-CHACHA20-POLY1305", "TLS_AES_128_GCM_SHA256"] {
		v := data.cra.crypto_evidence.violation with input as {"cryptography": {"protocols_in_use": ["TLS1.3"], "ciphers_in_use": [c]}}
		v == set()
	}
}

# A name that is not recognised does not pass: it is evidence invalid and the finding names it.
test_unrecognised_names_are_evidence_invalid if {
	every p in ["TLS", "tls", "TLS 2.0", "TLS1.2+", "HTTPS", "QUIC", "secure", "", " ", "1.3", "TLS1.3,TLS1.2"] {
		r := _report([p], ["AES-256-GCM"])
		r.compliant == false
		r.violation_count == 1
		some v in r.violations
		startswith(v, sprintf("CRA Annex I Part I (2)(e): evidence invalid: cryptography.protocols_in_use holds '%s', which is not a recognised protocol name", [p]))
	}
	every c in ["strong", "", "AES", "GCM", "AES-256", "AES-256-CBC", "ECDHE-RSA-AES256-SHA384", "TLS_RSA_WITH_AES_128_CBC_SHA256", "AES-192-GCM", "FOO-GCM", "HIGH", "modern"] {
		r := _report(["TLS1.3"], [c])
		r.compliant == false
		r.violation_count == 1
		some v in r.violations
		startswith(v, sprintf("CRA Annex I Part I (2)(e): evidence invalid: cryptography.ciphers_in_use holds '%s', which is not a recognised cipher name", [c]))
	}
}

# One bad name among good ones is enough, and a list that is not a list of names is still "evidence missing".
test_one_bad_name_fails_the_list if {
	r := _report(["TLS1.3", "TLS1.2", "TLSv1.0"], ["AES-256-GCM", "CHACHA20-POLY1305", "rc4"])
	r.compliant == false
	r.violations == {_deprecated("TLSv1.0"), _weak("rc4")}
	mixed := _report(["TLS1.3", 12, "SSLv3"], ["AES-256-GCM"])
	mixed.compliant == false
	_deprecated("SSLv3") in mixed.violations
	"CRA Annex I Part I (2)(e): evidence missing — cryptography.protocols_in_use is not a non-empty list of protocol names; transmission confidentiality cannot be verified" in mixed.violations
}

test_bad_document_shapes_do_not_pass if {
	every doc in [{}, null, [], "x", {"cryptography": null}, {"cryptography": {"protocols_in_use": "TLS1.3", "ciphers_in_use": "AES-256-GCM"}}] {
		r := data.cra.crypto_evidence.compliance_report with input as doc
		r.compliant == false
		r.violation_count == 2
	}
}

# Review 2026-12-16: "applicability not determined" on the hardware-backed key storage check is a note, not a
# check. It was in `good_practice`, so `good_practice_count` was 12 on an empty document against 11 checks.
test_applicability_note_is_not_counted_as_a_check if {
	r := data.cra.crypto_evidence.compliance_report with input as {}
	r.good_practice_evaluated == 11
	r.good_practice_count == 10
	r.good_practice_count <= r.good_practice_evaluated
	r.good_practice_applicability == {"Good practice (not a requirement of the regulation): applicability not determined — evidence missing: cryptography.signing.in_use not collected"}
	r.good_practice_met == false
	every g in r.good_practice {
		not contains(g, "applicability not determined")
	}
	stated := data.cra.crypto_evidence.compliance_report with input as {"cryptography": {"signing": {"in_use": true}}}
	stated.good_practice_count == 11
	stated.good_practice_applicability == set()
}
