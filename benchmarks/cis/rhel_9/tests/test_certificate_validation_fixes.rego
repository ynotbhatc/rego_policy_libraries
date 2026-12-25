package cis_rhel9.certificate_validation_test

import rego.v1

# Validation fixes 2026-10-17: certificate records missing expiry / key size are violations.

base := {"certificates": {"ca_bundle_intact": true, "crypto_policy": "DEFAULT", "system_certs": [{"subject": "CN=a", "days_until_expiry": 365, "key_type": "RSA", "key_bits": 4096, "signature_algorithm": "sha256WithRSAEncryption"}]}}

test_cert_good_input_compliant if {
	data.cis_rhel9.certificate_validation.compliant with input as base
}

test_cert_missing_expiry_is_violation if {
	i := json.remove(base, ["/certificates/system_certs/0/days_until_expiry"])
	not data.cis_rhel9.certificate_validation.compliant with input as i
}

test_cert_missing_key_bits_is_violation if {
	i := json.remove(base, ["/certificates/system_certs/0/key_bits"])
	not data.cis_rhel9.certificate_validation.compliant with input as i
}

# #300 type traps: a non-number days_until_expiry is evidence missing; real numbers keep their behaviour.
test_days_until_expiry_number_type_traps if {
	msg := "NIST IA-5: evidence missing — certificate 'c1' days_until_expiry is not a number"
	msg in data.cis_rhel9.certificate_validation.violations with input as {"certificates": {"system_certs": [{"subject": "c1", "days_until_expiry": "01"}]}}
	msg in data.cis_rhel9.certificate_validation.violations with input as {"certificates": {"system_certs": [{"subject": "c1", "days_until_expiry": null}]}}
	msg in data.cis_rhel9.certificate_validation.violations with input as {"certificates": {"system_certs": [{"subject": "c1", "days_until_expiry": "soon"}]}}
	not msg in data.cis_rhel9.certificate_validation.violations with input as {"certificates": {"system_certs": [{"subject": "c1", "days_until_expiry": 400}]}}
	"NIST IA-5: Certificate 'c1' EXPIRED 3 days ago — replace immediately" in data.cis_rhel9.certificate_validation.violations with input as {"certificates": {"system_certs": [{"subject": "c1", "days_until_expiry": -3}]}}
}

# a key algorithm outside the known ones takes the certificate out of every strength rule: it is a finding
_with_key_type(t, bits) := json.patch(base, [
	{"op": "replace", "path": "/certificates/system_certs/0/key_type", "value": t},
	{"op": "replace", "path": "/certificates/system_certs/0/key_bits", "value": bits},
])

test_cert_unknown_key_type_is_a_finding if {
	every t in ["banana", "rsa", "unparsable"] {
		some v in data.cis_rhel9.certificate_validation.violations with input as _with_key_type(t, 4096)
		contains(v, "is not a known key algorithm")
	}
}

test_cert_known_key_types_pass if {
	every c in [["RSA", 4096], ["rsassaPss", 3072], ["EC", 384], ["ED25519", 256], ["ED448", 456]] {
		data.cis_rhel9.certificate_validation.compliant with input as _with_key_type(c[0], c[1])
	}
}

test_cert_short_rsa_pss_key_is_weak if {
	some v in data.cis_rhel9.certificate_validation.violations with input as _with_key_type("rsassaPss", 1024)
	contains(v, "uses weak rsassaPss key")
}
