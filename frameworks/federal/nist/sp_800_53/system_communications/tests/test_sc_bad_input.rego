package nist.sp800_53.system_communications_logic_test

# Bad evidence on the SC facts the section scan of 2026-11-28 listed (issue #301). Each case changes one fact of
# the all-pass fixture (_pass, test_sc_controls.rego) and asserts the exact finding.
#
# SC-8 and SC-28 are either-or: the organisation's mechanism (`protected`) or the cryptographic fact that
# SC-8(1) / SC-28(1) require. On the all-pass fixture the cryptographic fact is true, so an absent or false
# `protected` decides nothing (accepted in scripts/bad_input_accepted.txt for the absent case). A `protected`
# that is present and not a boolean is not evidence and is reported.

import rego.v1

_sc_set(path, value) := json.patch(_pass, [{"op": "add", "path": path, "value": value}])

_sc_bad_values := ["true", "false", "no", 1, null]

test_sc8_protected_confidentiality_not_boolean_is_invalid if {
	every bad in _sc_bad_values {
		r := data.nist.sp800_53.system_communications.compliance_report with input as _sc_set("/sc_controls/transmission_confidentiality/protected", bad)
		r.compliant == false
		r.violations == {sprintf("NIST SC-8: evidence invalid — input.sc_controls.transmission_confidentiality.protected is not a boolean (got %s)", [type_name(bad)])}
	}
}

test_sc8_protected_integrity_not_boolean_is_invalid if {
	every bad in _sc_bad_values {
		r := data.nist.sp800_53.system_communications.compliance_report with input as _sc_set("/sc_controls/transmission_integrity/protected", bad)
		r.compliant == false
		r.violations == {sprintf("NIST SC-8: evidence invalid — input.sc_controls.transmission_integrity.protected is not a boolean (got %s)", [type_name(bad)])}
	}
}

# The either-or itself is unchanged: with the cryptographic fact true, `protected` absent or false is not a finding.
test_sc8_protected_absent_or_false_with_crypto_passes if {
	absent := json.remove(_pass, ["/sc_controls/transmission_confidentiality/protected", "/sc_controls/transmission_integrity/protected"])
	data.nist.sp800_53.system_communications.compliant with input as absent
	data.nist.sp800_53.system_communications.compliant with input as _sc_set("/sc_controls/transmission_integrity/protected", false)
}

# One finding per id: when SC-8 already fails, the invalid value is not a second SC-8 finding.
test_sc8_invalid_protected_adds_no_second_finding if {
	inp := json.patch(_pass, [
		{"op": "add", "path": "/sc_controls/transmission_integrity/protected", "value": "true"},
		{"op": "add", "path": "/sc_controls/transmission_integrity/cryptographic", "value": false},
	])
	r := data.nist.sp800_53.system_communications.compliance_report with input as inp
	count(_finding(r.violations, "SC-8")) == 1
	count(_finding(r.violations, "SC-8(1)")) == 1
}

# A property the organisation did not select is not required, so its `protected` fact is not judged.
test_sc8_unselected_property_not_judged if {
	inp := json.patch(_pass, [
		{"op": "add", "path": "/sc_controls/transmission_protection", "value": {"odp": {"properties": ["integrity"]}}},
		{"op": "add", "path": "/sc_controls/transmission_confidentiality/protected", "value": "true"},
	])
	r := data.nist.sp800_53.system_communications.compliance_report with input as inp
	count(_finding(r.violations, "SC-8")) == 0
}

test_sc28_protected_not_boolean_is_invalid if {
	every bad in _sc_bad_values {
		r := data.nist.sp800_53.system_communications.compliance_report with input as _sc_set("/sc_controls/protection_of_info_at_rest/protected", bad)
		r.compliant == false
		r.violations == {sprintf("NIST SC-28: evidence invalid — input.sc_controls.protection_of_info_at_rest.protected is not a boolean (got %s)", [type_name(bad)])}
	}
}

test_sc28_protected_absent_or_false_with_encryption_passes if {
	data.nist.sp800_53.system_communications.compliant with input as json.remove(_pass, ["/sc_controls/protection_of_info_at_rest/protected"])
	data.nist.sp800_53.system_communications.compliant with input as _sc_set("/sc_controls/protection_of_info_at_rest/protected", false)
}

# A fact group that is null where an object belongs reads as an empty group (object.get on null is an error and
# the finding used to vanish).
test_sc13_group_null_is_evidence_missing if {
	r := data.nist.sp800_53.system_communications.compliance_report with input as _sc_set("/sc_controls/cryptographic_protection", null)
	r.compliant == false
	r.violations == {"NIST SC-13: evidence missing — input.sc_controls.cryptographic_protection.odp.required_standards (organization-defined types of cryptography), input.sc_controls.cryptographic_protection.standards_implemented not collected"}
}

test_sc28_group_null_is_evidence_missing if {
	r := data.nist.sp800_53.system_communications.compliance_report with input as _sc_set("/sc_controls/protection_of_info_at_rest", null)
	r.compliant == false
	count(_finding(r.violations, "SC-28")) == 1
	count(_finding(r.violations, "SC-28(1)")) == 1
	r.violation_count == 2
}

test_sc_controls_null_reads_as_empty_input if {
	r := data.nist.sp800_53.system_communications.compliance_report with input as {"sc_controls": null}
	empty := data.nist.sp800_53.system_communications.compliance_report with input as {}
	r.violations == empty.violations
}
