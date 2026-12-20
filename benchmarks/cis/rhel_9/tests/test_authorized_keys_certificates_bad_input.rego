package cis_rhel9_keys_certs_bad_input_test

# (top-level package name on purpose: the smoke tests evaluate everything under data.cis_rhel9)
#
# Bad evidence in the two hand-written RHEL 9 modules (bad-input backlog, 2026-12): what each reports with no
# input document, with its section or a list of the wrong type, and with a flag or a number sent as a string.

import rego.v1

ak := data.cis_rhel9.authorized_keys

ak_good := data.cis_rhel9.authorized_keys_test.good

cv := data.cis_rhel9.certificate_validation

cv_good := data.cis_rhel9.certificate_validation_test.base

fail_closed := "CIS: FAIL-CLOSED - facts 'input.authorized_keys' were not supplied; this module cannot be evaluated and is reported non-compliant"

# ── authorized_keys ──

# (no `with input as`: the query runs with input undefined)
test_authorized_keys_no_input_document_is_defined_and_fails if {
	r := ak.compliance_report
	r.compliant == false
	r.violations == {fail_closed}
	r.files_checked == 0
	r.total_keys == 0
	r.unapproved_keys == 0
}

test_authorized_keys_section_absent_null_or_false_fails_closed if {
	some i in [{}, {"authorized_keys": null}, {"authorized_keys": false}]
	r := ak.compliance_report with input as i
	r.compliant == false
	r.violations == {fail_closed}
}

test_authorized_keys_section_of_wrong_type_fails if {
	some [bad, type] in [["true", "string"], ["1", "string"], [true, "boolean"], [1, "number"], [[], "array"]]
	r := ak.compliance_report with input as {"authorized_keys": bad}
	r.compliant == false
	r.violations == {sprintf("CIS 5.1 (extension): evidence missing — authorized_keys is not an object (got %s)", [type])}
}

test_authorized_keys_lists_must_be_lists if {
	some [key, msg] in [
		["files", "CIS 5.1 (extension): evidence missing — authorized_keys.files not collected"],
		["ssh_dirs", "CIS 5.1 (extension): evidence missing — authorized_keys.ssh_dirs not collected"],
	]
	some bad in [null, "x", true, 1]
	r := ak.compliance_report with input as json.patch(ak_good, [{"op": "replace", "path": sprintf("/authorized_keys/%s", [key]), "value": bad}])
	r.compliant == false
	msg in r.violations
}

# an all-pass input with an RSA key: the key size is read for ssh-rsa only
authorized_keys_rsa := json.patch(ak_good, [
	{"op": "replace", "path": "/authorized_keys/files/0/keys/0/type", "value": "ssh-rsa"},
	{"op": "replace", "path": "/authorized_keys/files/0/keys/0/bits", "value": 4096},
])

test_authorized_keys_rsa_fixture_passes if ak.compliance_report.compliant with input as authorized_keys_rsa

test_rsa_key_bits_must_be_a_number_of_at_least_2048 if {
	str := ak.compliance_report with input as json.patch(authorized_keys_rsa, [{"op": "replace", "path": "/authorized_keys/files/0/keys/0/bits", "value": "4096 bits"}])
	"NIST SC-13: evidence missing — RSA key bits in /home/a/.ssh/authorized_keys is not a number (user: a)" in str.violations
	small := ak.compliance_report with input as json.patch(authorized_keys_rsa, [{"op": "replace", "path": "/authorized_keys/files/0/keys/0/bits", "value": 1024}])
	"NIST SC-13: RSA key in /home/a/.ssh/authorized_keys is 1024 bits (user: a) — NIST SP 800-131A minimum is 2048 bits" in small.violations
}

test_key_age_must_be_a_number_when_sent if {
	some [bad, type] in [["5", "string"], [true, "boolean"], [null, "null"]]
	r := ak.compliance_report with input as json.patch(ak_good, [{"op": "replace", "path": "/authorized_keys/files/0/keys/0/age_minutes", "value": bad}])
	r.compliant == false
	sprintf("NIST IA-3: evidence missing — key age_minutes in /home/a/.ssh/authorized_keys is not a number (got %s) (user: a)", [type]) in r.violations
}

test_approved_fingerprints_must_be_a_list_when_sent if {
	some [bad, type] in [[null, "null"], ["SHA256:x", "string"], [true, "boolean"]]
	r := ak.compliance_report with input as json.patch(ak_good, [{"op": "add", "path": "/authorized_keys/approved_fingerprints", "value": bad}])
	r.compliant == false
	sprintf("CIS 5.1 (extension): evidence missing — authorized_keys.approved_fingerprints is not a list (got %s)", [type]) in r.violations
}

test_recent_key_threshold_must_be_a_number_when_sent if {
	r := ak.compliance_report with input as json.patch(ak_good, [{"op": "add", "path": "/authorized_keys/recent_key_threshold_minutes", "value": "60m"}])
	r.compliant == false
	"NIST IA-3: evidence missing — authorized_keys.recent_key_threshold_minutes is not a number (got string)" in r.violations
}

# ── certificate_validation ──

test_certificates_good_passes if cv.compliance_report.compliant with input as cv_good

test_certificates_no_input_document_is_defined_and_fails if {
	r := cv.compliance_report
	e := cv.compliance_report with input as {}
	r.compliant == false
	r == e
	r.violations == {
		"NIST SC-17: evidence missing — certificates.ca_bundle_intact not collected",
		"NIST IA-5: evidence missing — certificates.system_certs not collected",
		"CIS 1.8.1: evidence missing — certificates.crypto_policy not collected",
	}
	r.total_certs == 0
}

test_system_certs_is_a_required_list if {
	gone := cv.compliance_report with input as json.remove(cv_good, ["/certificates/system_certs"])
	gone.violations == {"NIST IA-5: evidence missing — certificates.system_certs not collected"}
	null_ := cv.compliance_report with input as json.patch(cv_good, [{"op": "replace", "path": "/certificates/system_certs", "value": null}])
	null_.violations == {"NIST IA-5: evidence missing — certificates.system_certs not collected"}
	null_.total_certs == 0
	some [bad, type] in [["none", "string"], [true, "boolean"], [0, "number"]]
	r := cv.compliance_report with input as json.patch(cv_good, [{"op": "replace", "path": "/certificates/system_certs", "value": bad}])
	r.violations == {sprintf("NIST IA-5: evidence missing — certificates.system_certs is not a list (got %s)", [type])}

	# an empty inventory is an answer
	cv.compliance_report.compliant with input as json.patch(cv_good, [{"op": "replace", "path": "/certificates/system_certs", "value": []}])
}

test_trust_store_lists_are_lists_when_sent if {
	some key in ["trust_store_certs", "unexpected_cas"]
	r := cv.compliance_report with input as json.patch(cv_good, [{"op": "add", "path": sprintf("/certificates/%s", [key]), "value": "none"}])
	r.violations == {sprintf("NIST SC-17: evidence missing — certificates.%s is not a list (got string)", [key])}
	cv.compliance_report.compliant with input as json.patch(cv_good, [{"op": "add", "path": sprintf("/certificates/%s", [key]), "value": []}])
}

test_crypto_policy_is_required_text if {
	gone := cv.compliance_report with input as json.remove(cv_good, ["/certificates/crypto_policy"])
	gone.violations == {"CIS 1.8.1: evidence missing — certificates.crypto_policy not collected"}
	null_ := cv.compliance_report with input as json.patch(cv_good, [{"op": "replace", "path": "/certificates/crypto_policy", "value": null}])
	null_.violations == {"CIS 1.8.1: evidence missing — certificates.crypto_policy not collected"}
	bool := cv.compliance_report with input as json.patch(cv_good, [{"op": "replace", "path": "/certificates/crypto_policy", "value": true}])
	bool.violations == {"CIS 1.8.1: evidence missing — certificates.crypto_policy is not a string (got boolean)"}
	blank := cv.compliance_report with input as json.patch(cv_good, [{"op": "replace", "path": "/certificates/crypto_policy", "value": " "}])
	blank.violations == {"CIS 1.8.1: evidence missing — certificates.crypto_policy is empty"}
}

test_legacy_crypto_policy_fails_with_or_without_subpolicy if {
	some p in ["LEGACY", "LEGACY:AD-SUPPORT", "legacy"]
	r := cv.compliance_report with input as json.patch(cv_good, [{"op": "replace", "path": "/certificates/crypto_policy", "value": p}])
	r.violations == {"CIS 1.8.1: System crypto policy is LEGACY — permits MD5, RC4, and DES. Upgrade to DEFAULT or FUTURE."}
	every ok in ["DEFAULT", "FUTURE", "FIPS", "DEFAULT:NO-SHA1"] {
		cv.compliance_report.compliant with input as json.patch(cv_good, [{"op": "replace", "path": "/certificates/crypto_policy", "value": ok}])
	}
}

trust_row(self_signed, trusted) := json.patch(cv_good, [{
	"op": "add", "path": "/certificates/trust_store_certs",
	"value": [{"subject": "CN=lab", "issuer": "CN=lab", "self_signed": self_signed, "explicitly_trusted": trusted}],
}])

unapproved := "NIST SC-17: Self-signed certificate 'CN=lab' in trust store has not been explicitly approved"

test_self_signed_certificate_is_approved_only_by_boolean_true if {
	cv.compliance_report.compliant with input as trust_row(true, true)
	cv.compliance_report.compliant with input as trust_row(false, false)
	no := cv.compliance_report with input as trust_row(true, false)
	no.violations == {unapproved}
	some [bad, type] in [["true", "string"], ["false", "string"], ["no", "string"], [1, "number"]]
	r := cv.compliance_report with input as trust_row(true, bad)
	r.violations == {unapproved, sprintf("NIST SC-17: evidence missing — certificates.trust_store_certs[0].explicitly_trusted is not a boolean (got %s)", [type])}
}

test_self_signed_flag_must_be_a_boolean if {
	some [bad, type] in [["true", "string"], ["false", "string"], [0, "number"]]
	r := cv.compliance_report with input as trust_row(bad, true)
	r.compliant == false
	sprintf("NIST SC-17: evidence missing — certificates.trust_store_certs[0].self_signed is not a boolean (got %s)", [type]) in r.violations
}
