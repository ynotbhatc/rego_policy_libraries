package iso27001_cryptography_report_test

import rego.v1

# The section report (data.iso27001.cryptography.compliance_report). One all-pass input; one fact
# changed at a time. A scored yes/no fact counts only as the boolean true: absent, false, "false", "true",
# 1 and null each fail the check that reads it, and the report names exactly that check. An advisory fact
# changes `advisory_checks` and nothing else.

report := data.iso27001.cryptography.compliance_report

green := data.iso27001_annex_a_test._green

_ptr(path) := concat("/", array.concat([""], split(path, ".")))

_set(path, value) := json.patch(green, [{"op": "replace", "path": _ptr(path), "value": value}])

_bad_values := [false, "false", "true", "no", 1, null]

# every bad form of one fact: removed, or holding one of _bad_values
_mutations(path) := array.concat([json.remove(green, [_ptr(path)])], [_set(path, v) | some v in _bad_values])

_only(path, msg) if {
	every doc in _mutations(path) {
		r := report with input as doc
		r.compliant == false
		r.violations == [msg]
		r.violation_count == 1
		r.failed_controls == 1
	}
}

_advisory_only(path, check) if {
	every doc in _mutations(path) {
		r := report with input as doc
		r.compliant == true
		r.violations == []
		r.advisory_checks[check] == false
		check in r.advisory_checks_not_met
	}
}

test_green_input_passes_with_every_check_true if {
	r := report with input as green
	r.compliant == true
	r.violations == []
	r.violation_count == 0
	r.failed_controls == 0
	r.total_controls == 6
	every _, ok in r.checks {
		ok == true
	}
	every _, ok in r.advisory_checks {
		ok == true
	}
	r.advisory_checks_not_met == []
}

test_report_is_defined_and_fails_on_empty_null_and_missing_input if {
	every doc in [{}, {"cryptography": null, "key_management": null, "iso27001": null}] {
		r := report with input as doc
		r.compliant == false
		r.violation_count == 6
		count(r.advisory_checks_not_met) == count(r.advisory_checks)
	}
}

test_report_fails_on_non_object_input if {
	every doc in [null, "true", 1, []] {
		r := report with input as doc
		r.compliant == false
		r.violation_count == 6
	}
}

test_cryptographic_policy_facts_must_be_boolean_true if {
	msg := "ISO/IEC 27001:2022 A.8.24: fact check failed — data.iso27001.cryptography.cryptographic_policy (2013 A.10.1.1)"
	every path in [
		"cryptography.policy.documented",
		"cryptography.policy.approved",
		"cryptography.policy.communicated",
		"cryptography.policy.regularly_reviewed",
		"cryptography.policy.key_management_addressed",
		"cryptography.policy.encryption_requirements",
	] {
		_only(path, msg)
	}
}

test_key_generation_secure_facts_must_be_boolean_true if {
	msg := "ISO/IEC 27001:2022 A.8.24: fact check failed — data.iso27001.cryptography.key_generation_secure (2013 A.10.1.2)"
	every path in [
		"key_management.generation.random_source_secure",
		"key_management.generation.approved_algorithms",
		"key_management.generation.sufficient_entropy",
		"key_management.generation.documented_process",
	] {
		_only(path, msg)
	}
}

test_key_distribution_secure_facts_must_be_boolean_true if {
	msg := "ISO/IEC 27001:2022 A.8.24: fact check failed — data.iso27001.cryptography.key_distribution_secure (2013 A.10.1.2)"
	every path in [
		"key_management.distribution.encrypted_channels",
		"key_management.distribution.authentication_required",
		"key_management.distribution.integrity_protected",
		"key_management.storage.access_controlled",
	] {
		_only(path, msg)
	}
}

test_key_usage_controlled_facts_must_be_boolean_true if {
	msg := "ISO/IEC 27001:2022 A.8.24: fact check failed — data.iso27001.cryptography.key_usage_controlled (2013 A.10.1.2)"
	every path in [
		"key_management.usage.purpose_specific",
		"key_management.usage.access_restricted",
		"key_management.rotation.regular_schedule",
		"key_management.rotation.emergency_procedures",
	] {
		_only(path, msg)
	}
}

test_key_destruction_secure_facts_must_be_boolean_true if {
	msg := "ISO/IEC 27001:2022 A.8.24: fact check failed — data.iso27001.cryptography.key_destruction_secure (2013 A.10.1.2)"
	every path in [
		"key_management.destruction.secure_deletion",
		"key_management.destruction.verification_required",
		"key_management.destruction.documented_process",
	] {
		_only(path, msg)
	}
}

test_advisory_quantum_resistance_planned_facts_never_change_the_verdict if {
	every path in [
		"cryptography.quantum_resistance.assessment_completed",
		"cryptography.quantum_resistance.migration_plan",
		"cryptography.quantum_resistance.timeline_defined",
	] {
		_advisory_only(path, "quantum_resistance_planned")
	}
}

test_advisory_key_management_mechanisms_facts_never_change_the_verdict if {
	every path in [
		"key_management.storage.hardware_security_modules",
		"key_management.storage.audit_logged",
		"key_management.storage.backup_encrypted",
		"key_management.usage.audit_logged",
		"key_management.rotation.automated_process",
	] {
		_advisory_only(path, "key_management_mechanisms")
	}
}

test_advisory_data_at_rest_encrypted_facts_never_change_the_verdict if {
	every path in [
		"encryption.data_at_rest.enabled",
		"encryption.data_at_rest.strong_algorithms",
		"encryption.data_at_rest.key_management_integrated",
		"encryption.filesystem.full_disk_encryption",
		"encryption.filesystem.secure_boot",
		"encryption.application_data.sensitive_fields",
		"encryption.application_data.configuration_files",
	] {
		_advisory_only(path, "data_at_rest_encrypted")
	}
}

test_advisory_network_protocols_secure_facts_never_change_the_verdict if {
	every path in [
		"network.ssh.strong_ciphers",
		"network.ssh.key_based_auth",
		"network.https.enforced",
		"network.https.hsts_enabled",
		"network.https.secure_cookies",
		"network.vpn.strong_encryption",
		"network.vpn.certificate_based",
	] {
		_advisory_only(path, "network_protocols_secure")
	}
}

test_advisory_api_encryption_enforced_facts_never_change_the_verdict if {
	every path in [
		"api.tls_required",
		"api.token_encryption",
		"api.payload_encryption",
		"api.certificate_pinning",
	] {
		_advisory_only(path, "api_encryption_enforced")
	}
}

test_advisory_database_encryption_enabled_facts_never_change_the_verdict if {
	every path in [
		"database.encryption.at_rest",
		"database.encryption.in_transit",
		"database.encryption.key_rotation",
		"database.encryption.transparent_encryption",
		"database.connections.ssl_required",
		"database.connections.certificate_validation",
	] {
		_advisory_only(path, "database_encryption_enabled")
	}
}

test_advisory_backup_encryption_enabled_facts_never_change_the_verdict if {
	every path in [
		"backup.encryption.enabled",
		"backup.encryption.separate_keys",
		"backup.encryption.key_escrow",
		"backup.encryption.integrity_verification",
	] {
		_advisory_only(path, "backup_encryption_enabled")
	}
}

test_advisory_certificate_management_secure_facts_never_change_the_verdict if {
	every path in [
		"certificates.trusted_ca_only",
		"certificates.regular_renewal",
		"certificates.revocation_checking",
		"certificates.secure_storage",
		"certificates.lifecycle.automated_renewal",
		"certificates.lifecycle.expiry_monitoring",
		"certificates.lifecycle.secure_generation",
	] {
		_advisory_only(path, "certificate_management_secure")
	}
}

test_advisory_digital_signature_implementation_facts_never_change_the_verdict if {
	every path in [
		"digital_signatures.code_signing",
		"digital_signatures.document_signing",
		"digital_signatures.timestamp_verification",
		"digital_signatures.non_repudiation",
	] {
		_advisory_only(path, "digital_signature_implementation")
	}
}

test_advisory_pki_implementation_facts_never_change_the_verdict if {
	every path in [
		"pki.certificate_authority.trusted",
		"pki.certificate_authority.audited",
		"pki.certificate_policies.documented",
		"pki.certificate_revocation.crl_available",
		"pki.certificate_revocation.ocsp_enabled",
	] {
		_advisory_only(path, "pki_implementation")
	}
}

test_advisory_hsm_usage_facts_never_change_the_verdict if {
	every path in [
		"hsm.available",
		"hsm.key_generation",
		"hsm.key_storage",
		"hsm.cryptographic_operations",
		"hsm.tamper_protection",
	] {
		_advisory_only(path, "hsm_usage")
	}
}

# data_in_transit_encrypted also needs network_protocols_secure and api_encryption_enforced
test_advisory_data_in_transit_facts_never_change_the_verdict if {
	every path in [
		"encryption.data_in_transit.tls_enforced",
		"encryption.data_in_transit.certificate_validation",
		"encryption.data_in_transit.perfect_forward_secrecy",
	] {
		_advisory_only(path, "data_in_transit_encrypted")
	}
}

_usage := "ISO/IEC 27001:2022 A.8.24: fact check failed — data.iso27001.cryptography.key_usage_controlled (2013 A.10.1.2)"

_algs := "ISO/IEC 27001:2022 A.8.24: fact check failed — data.iso27001.cryptography.algorithm_compliance"

# numbers must be numbers: the key lifetime and the organisation's own maximum
test_key_lifetime_values_must_be_numbers if {
	every path in ["key_management.rotation.max_lifetime_days", "iso27001.org_defined.max_key_lifetime_days"] {
		every doc in array.concat([json.remove(green, [_ptr(path)])], [_set(path, v) | some v in ["365", "x", true, null, [365]]]) {
			r := report with input as doc
			r.compliant == false
			r.violations == [_usage]
		}
	}
}

test_key_lifetime_above_the_organisations_maximum_fails if {
	r := report with input as _set("key_management.rotation.max_lifetime_days", 366)
	r.violations == [_usage]
}

# lists must be lists, and not empty
test_algorithm_lists_must_be_non_empty_lists if {
	every path in ["cryptography.algorithms_in_use", "cryptography.approved_algorithms"] {
		every doc in array.concat([json.remove(green, [_ptr(path)])], [_set(path, v) | some v in ["AES", {"AES": true}, true, null, []]]) {
			r := report with input as doc
			r.compliant == false
			_algs in r.violations
		}
	}
}

test_algorithm_not_on_the_approved_list_fails if {
	r := report with input as _set("cryptography.algorithms_in_use", ["AES", "DES"])
	r.violations == [_algs]
}

test_policy_approved_algorithms_must_be_a_non_empty_list if {
	every v in ["AES", true, null, []] {
		r := report with input as _set("cryptography.policy.approved_algorithms", v)
		r.violations == ["ISO/IEC 27001:2022 A.8.24: fact check failed — data.iso27001.cryptography.cryptographic_policy (2013 A.10.1.1)"]
	}
}

test_key_specifications_must_be_a_non_empty_collection if {
	every v in ["AES", true, null, [], {}] {
		r := report with input as _set("key_management.key_specifications", v)
		r.violations == ["ISO/IEC 27001:2022 A.8.24: fact check failed — data.iso27001.cryptography.key_generation_secure (2013 A.10.1.2)"]
	}
}

# advisory numbers: a string or a low value fails the advisory check only
test_advisory_numbers_never_change_the_verdict if {
	every c in [["hsm.fips_140_2_level", "hsm_usage"], ["network.ssh.protocol_version", "network_protocols_secure"]] {
		every v in ["3", 1, null, true] {
			r := report with input as _set(c[0], v)
			r.compliant == true
			r.violations == []
			r.advisory_checks[c[1]] == false
		}
	}
}

test_weak_algorithm_is_an_advisory_when_the_organisation_approves_it if {
	doc := json.patch(green, [
		{"op": "replace", "path": "/cryptography/algorithms_in_use", "value": ["AES", "MD5"]},
		{"op": "replace", "path": "/cryptography/approved_algorithms", "value": ["AES", "MD5"]},
	])
	r := report with input as doc
	r.compliant == true
	r.advisory_checks.weak_algorithms_disabled == false
}
