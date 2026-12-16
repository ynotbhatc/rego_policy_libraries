package cra.crypto_evidence_test

import rego.v1

# Generated smoke test for frameworks/compliance/cra/crypto_evidence/cra_crypto_evidence.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_cra_crypto_evidence_loads_on_empty_input if {
	m := data.cra.crypto_evidence with input as {}
	is_object(m)
}

test_cra_crypto_evidence_report_wellformed_on_empty_input if {
	report := data.cra.crypto_evidence.compliance_report with input as {}
	is_object(report)
	count(report) > 0
}

test_cra_crypto_evidence_fail_closed_on_empty_input if {
	report := data.cra.crypto_evidence.compliance_report with input as {}
	not object.get(report, "compliant", false) == true
}

# Owner decision 2026-12-16: eleven of the thirteen checks name mechanisms the regulation does not (a
# cryptographic policy, the ISO key life cycle, disk and database encryption, anti-rollback, hardware-backed
# keys, FIPS validation). They cited Annex I Part I (2)(d)/(e)/(f) or Art.13(1) and decided `compliant`; they are
# reported in `good_practice` now. The two that test "state of the art" encryption stay with the regulation.
_lists := {"cryptography": {"protocols_in_use": ["TLS1.3"], "ciphers_in_use": ["AES-256-GCM"]}}

test_cra_crypto_named_mechanisms_are_good_practice if {
	report := data.cra.crypto_evidence.compliance_report with input as _lists
	report.compliant == true
	report.violation_count == 0
	report.controls_evaluated == 2
	report.good_practice_evaluated == 11
	report.good_practice_met == false
	some g in report.good_practice
	startswith(g, "Good practice (not a requirement of the regulation): Cryptographic modules used for authentication are not FIPS 140-2/3 validated")
	every p in report.good_practice {
		startswith(p, "Good practice (not a requirement of the regulation)")
		not contains(p, "Annex")
		not contains(p, "Art.")
	}
}

test_cra_crypto_deprecated_protocol_is_still_a_violation if {
	i := {"cryptography": {"protocols_in_use": ["TLS1.3", "SSLv3"], "ciphers_in_use": ["AES-256-GCM"]}}
	v := data.cra.crypto_evidence.violation with input as i
	"CRA Annex I Part I (2)(e): Deprecated transport protocol 'SSLv3' in use — not state-of-the-art for transmission confidentiality" in v
}

# Bad input never passes: a missing, null, empty or mistyped list is a violation, not "nothing deprecated".
test_cra_crypto_lists_missing_or_mistyped_fail if {
	every bad in [null, [], "TLS1.3", 13, [1.3], {}] {
		i := {"cryptography": {"protocols_in_use": bad, "ciphers_in_use": ["AES-256-GCM"]}}
		r := data.cra.crypto_evidence.compliance_report with input as i
		r.compliant == false
		j := {"cryptography": {"protocols_in_use": ["TLS1.3"], "ciphers_in_use": bad}}
		r2 := data.cra.crypto_evidence.compliance_report with input as j
		r2.compliant == false
	}
	r3 := data.cra.crypto_evidence.compliance_report with input as {"cryptography": {}}
	r3.violation_count == 2
}
