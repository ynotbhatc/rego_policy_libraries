package pci_dss_tests.data_protection.requirement_4_parameters_test

import rego.v1

import data.pci_dss.data_protection.requirement_4 as r4

# Threshold review 2026-12-04 (fail-closed class): the TLS minimum version was compared as a string with
# `>= "1.2"`, which "SSLv3", "TLSv1.0", "TLSv1.1" and "none" all satisfy.

_tls(v) := {"pci": {"cryptography": {"tls": {
	"minimum_version": v,
	"tls_1_0": {"disabled": true},
	"tls_1_1": {"disabled": true},
	"weak_cipher_suites": {"disabled": true},
	"strong_cipher_suites": {"configured": true},
}}}}

_api(v) := {"pci": {"api": {
	"tls_required": true,
	"minimum_tls_version": v,
	"certificate_pinning": {"implemented": true},
	"payload": {"pan_not_in_url": true, "pan_not_in_logs": true},
}}}

test_tls_1_2_and_1_3_forms_pass if {
	every v in ["1.2", "1.3", "TLSv1.2", "TLS 1.3", "TLSv1_2", "tls1.2", 1.2, 1.3] {
		r4.accepted_cryptography_standards with input as _tls(v)
		r4.api_transmission_encrypted with input as _api(v)
	}
}

test_old_or_unreadable_versions_do_not_pass if {
	every v in ["SSLv3", "SSLv3.0", "TLSv1.0", "TLSv1.1", "1.0", "1.1", "none", "x", "", "3.0", "TLS 1.2 or SSLv3", 1.0, 1.1, 3, 0, -1, null, true] {
		not r4.accepted_cryptography_standards with input as _tls(v)
		not r4.api_transmission_encrypted with input as _api(v)
	}
}

test_missing_version_does_not_pass if {
	not r4.accepted_cryptography_standards with input as json.remove(_tls("1.2"), ["/pci/cryptography/tls/minimum_version"])
	not r4.api_transmission_encrypted with input as json.remove(_api("1.2"), ["/pci/api/minimum_tls_version"])
}
