package iso27001_system_acquisition_maintenance_report_test

import rego.v1

# The section report (data.iso27001.system_acquisition_maintenance.compliance_report). One all-pass input; one fact
# changed at a time. A scored yes/no fact counts only as the boolean true: absent, false, "false", "true",
# 1 and null each fail the check that reads it, and the report names exactly that check. An advisory fact
# changes `advisory_checks` and nothing else.

report := data.iso27001.system_acquisition_maintenance.compliance_report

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
	r.total_controls == 13
	every _, ok in r.checks {
		ok == true
	}
	every _, ok in r.advisory_checks {
		ok == true
	}
	r.advisory_checks_not_met == []
}

test_report_is_defined_and_fails_on_empty_null_and_missing_input if {
	every doc in [{}, {"system_requirements": null, "development": null, "test_data": null, "iso27001": null}] {
		r := report with input as doc
		r.compliant == false
		r.violation_count == 13
		count(r.advisory_checks_not_met) == count(r.advisory_checks)
	}
}

test_report_fails_on_non_object_input if {
	every doc in [null, "true", 1, []] {
		r := report with input as doc
		r.compliant == false
		r.violation_count == 13
	}
}

test_security_requirements_defined_facts_must_be_boolean_true if {
	msg := "ISO/IEC 27001:2022 A.5.8: fact check failed — data.iso27001.system_acquisition_maintenance.security_requirements_defined (2013 A.14.1.1)"
	every path in [
		"system_requirements.security_requirements.documented",
		"system_requirements.security_requirements.included_in_specifications",
		"system_requirements.security_requirements.reviewed_before_procurement",
		"system_requirements.security_requirements.stakeholders_approved",
		"system_requirements.categorization.data_classification_considered",
		"system_requirements.categorization.regulatory_requirements_mapped",
		"system_requirements.categorization.risk_assessment_performed",
	] {
		_only(path, msg)
	}
}

test_public_network_services_secure_facts_must_be_boolean_true if {
	msg := "ISO/IEC 27001:2022 A.8.26: fact check failed — data.iso27001.system_acquisition_maintenance.public_network_services_secure (2013 A.14.1.2)"
	every path in [
		"public_services.authentication.strong_auth_required",
		"public_services.authentication.multi_factor_enabled",
		"public_services.encryption.tls_enforced",
		"public_services.integrity.message_signing",
		"public_services.integrity.transaction_verification",
		"public_services.fraud_prevention.controls_implemented",
		"public_services.input_validation.enabled",
		"public_services.input_validation.sanitization",
		"public_services.input_validation.parameterized_queries",
	] {
		_only(path, msg)
	}
}

test_transaction_protection_facts_must_be_boolean_true if {
	msg := "ISO/IEC 27001:2022 A.8.26: fact check failed — data.iso27001.system_acquisition_maintenance.transaction_protection (2013 A.14.1.3)"
	every path in [
		"transactions.integrity_verification",
		"transactions.non_repudiation",
		"transactions.confidentiality_protected",
		"transactions.routing_security",
		"transactions.audit_trail",
		"transactions.error_handling_secure",
		"transactions.timeout_configured",
	] {
		_only(path, msg)
	}
}

test_secure_development_policy_facts_must_be_boolean_true if {
	msg := "ISO/IEC 27001:2022 A.8.25: fact check failed — data.iso27001.system_acquisition_maintenance.secure_development_policy (2013 A.14.2.1)"
	every path in [
		"development.policy.documented",
		"development.policy.approved",
		"development.policy.communicated",
		"development.policy.enforced",
		"development.policy.covers.coding_standards",
		"development.policy.covers.security_training",
		"development.policy.covers.secure_coding_guidelines",
		"development.policy.covers.vulnerability_testing",
		"development.policy.covers.peer_code_review",
	] {
		_only(path, msg)
	}
}

test_change_control_procedures_facts_must_be_boolean_true if {
	msg := "ISO/IEC 27001:2022 A.8.32: fact check failed — data.iso27001.system_acquisition_maintenance.change_control_procedures (2013 A.14.2.2)"
	every path in [
		"change_control.formal_process",
		"change_control.documentation_required",
		"change_control.impact_assessment",
		"change_control.approval_required",
		"change_control.testing_required",
		"change_control.rollback_plan",
		"change_control.post_change_review",
		"change_control.version_control.mandatory",
		"change_control.version_control.all_changes_tracked",
		"change_control.version_control.branch_protection",
	] {
		_only(path, msg)
	}
}

test_os_change_review_facts_must_be_boolean_true if {
	msg := "ISO/IEC 27001:2022 A.8.32: fact check failed — data.iso27001.system_acquisition_maintenance.os_change_review (2013 A.14.2.3)"
	every path in [
		"os_change_review.procedure_defined",
		"os_change_review.applications_tested_after_os_change",
		"os_change_review.compatibility_verified",
		"os_change_review.security_posture_validated",
		"os_change_review.change_management_notified",
	] {
		_only(path, msg)
	}
}

test_software_package_control_facts_must_be_boolean_true if {
	msg := "ISO/IEC 27001:2022 A.8.32: fact check failed — data.iso27001.system_acquisition_maintenance.software_package_control (2013 A.14.2.4)"
	every path in [
		"software_packages.modification_restricted",
		"software_packages.vendor_packages_preferred",
		"software_packages.modifications_tested",
		"software_packages.modifications_documented",
		"software_packages.vendor_notification_when_modified",
	] {
		_only(path, msg)
	}
}

test_secure_engineering_principles_facts_must_be_boolean_true if {
	msg := "ISO/IEC 27001:2022 A.8.27: fact check failed — data.iso27001.system_acquisition_maintenance.secure_engineering_principles (2013 A.14.2.5)"
	every path in [
		"secure_engineering.threat_modeling",
		"secure_engineering.security_architecture_review",
		"secure_engineering.defense_in_depth",
		"secure_engineering.least_privilege",
		"secure_engineering.fail_secure",
		"secure_engineering.separation_of_duties",
		"secure_engineering.owasp_top10_mitigated",
		"secure_engineering.input_validation_implemented",
		"secure_engineering.output_encoding_implemented",
		"secure_engineering.authentication_centralized",
		"secure_engineering.session_management_secure",
	] {
		_only(path, msg)
	}
}

test_secure_development_environment_facts_must_be_boolean_true if {
	msg := "ISO/IEC 27001:2022 A.8.31: fact check failed — data.iso27001.system_acquisition_maintenance.secure_development_environment (2013 A.14.2.6)"
	every path in [
		"dev_environment.access_restricted",
		"dev_environment.separated_from_production",
		"dev_environment.security_controls_applied",
		"dev_environment.code_repository_protected",
		"dev_environment.secrets_management_implemented",
		"dev_environment.workstations.full_disk_encryption",
		"dev_environment.workstations.antivirus_deployed",
		"dev_environment.workstations.screen_lock_configured",
		"dev_environment.workstations.patching_current",
	] {
		_only(path, msg)
	}
}

test_security_testing_facts_must_be_boolean_true if {
	msg := "ISO/IEC 27001:2022 A.8.29: fact check failed — data.iso27001.system_acquisition_maintenance.security_testing (2013 A.14.2.8)"
	every path in [
		"security_testing.policy.defined",
		"security_testing.types.unit_testing",
		"security_testing.types.integration_testing",
		"security_testing.types.penetration_testing",
		"security_testing.types.vulnerability_scanning",
		"security_testing.types.static_analysis",
		"security_testing.sast.enabled",
		"security_testing.sast.integrated_in_pipeline",
		"security_testing.dast.enabled",
		"security_testing.dependency_scanning.enabled",
		"security_testing.dependency_scanning.blocking_on_critical",
	] {
		_only(path, msg)
	}
}

test_acceptance_testing_facts_must_be_boolean_true if {
	msg := "ISO/IEC 27001:2022 A.8.29: fact check failed — data.iso27001.system_acquisition_maintenance.acceptance_testing (2013 A.14.2.9)"
	every path in [
		"acceptance_testing.criteria_defined",
		"acceptance_testing.security_criteria_included",
		"acceptance_testing.formal_sign_off",
		"acceptance_testing.documentation_complete",
		"acceptance_testing.stakeholders_signed_off",
	] {
		_only(path, msg)
	}
}

test_data_protection_control_facts_must_be_boolean_true if {
	msg := "ISO/IEC 27001:2022 A.8.33: fact check failed — data.iso27001.system_acquisition_maintenance.data_protection_control (2013 A.14.3.1)"
	every path in [
		"test_data.production_data_not_used_for_testing",
	] {
		_only(path, msg)
	}
}

test_advisory_data_generation_control_facts_never_change_the_verdict if {
	every path in [
		"test_data.synthetic_data.available",
		"test_data.synthetic_data.realistic_for_testing",
		"test_data.generators.approved_tools",
	] {
		_advisory_only(path, "data_generation_control")
	}
}

test_advisory_cicd_security_facts_never_change_the_verdict if {
	every path in [
		"cicd.pipeline_as_code",
		"cicd.access_controlled",
		"cicd.secrets_management.vault_used",
		"cicd.secrets_management.no_plaintext_secrets",
		"cicd.artifact_signing",
		"cicd.container_scanning",
		"cicd.infrastructure_as_code_scanning",
		"cicd.gates.security_scan_required",
		"cicd.gates.quality_checks_required",
		"cicd.gates.approval_required_for_production",
	] {
		_advisory_only(path, "cicd_security")
	}
}

test_advisory_sca_controls_facts_never_change_the_verdict if {
	every path in [
		"sca.enabled",
		"sca.sbom_generated",
		"sca.license_compliance_checked",
		"sca.known_vulnerabilities_flagged",
		"sca.policy_enforcement",
	] {
		_advisory_only(path, "sca_controls")
	}
}

_outsourced := "ISO/IEC 27001:2022 A.8.30: fact check failed — data.iso27001.system_acquisition_maintenance.outsourced_development (2013 A.14.2.7)"

_test_data := "ISO/IEC 27001:2022 A.8.33: fact check failed — data.iso27001.system_acquisition_maintenance.data_protection_control (2013 A.14.3.1)"

_contracts := {
	"contracts": {"security_requirements": true, "code_ownership_defined": true, "escrow_arrangements": true, "audit_rights": true},
	"code_review": {"performed": true, "security_focused": true},
	"background_checks": {"developers": true},
	"ip_protection": true,
}

# Either-or: outsourcing is stated as not used (the boolean false), or it is used and every contract fact is true.
test_outsourcing_must_be_stated_or_fully_evidenced if {
	every doc in array.concat([json.remove(green, ["/outsourced_development/used"])], [_set("outsourced_development.used", v) | some v in [true, "false", "true", 0, null]]) {
		r := report with input as doc
		r.violations == [_outsourced]
	}
}

# second all-pass input: outsourcing in use, with its controls
green_outsourced := json.patch(green, [{"op": "replace", "path": "/outsourced_development", "value": object.union(_contracts, {"used": true})}])

test_outsourcing_in_use_passes_only_with_every_contract_fact_true if {
	r := report with input as green_outsourced
	r.compliant == true
	every path in [
		"outsourced_development.contracts.security_requirements",
		"outsourced_development.contracts.code_ownership_defined",
		"outsourced_development.contracts.escrow_arrangements",
		"outsourced_development.contracts.audit_rights",
		"outsourced_development.code_review.performed",
		"outsourced_development.code_review.security_focused",
		"outsourced_development.background_checks.developers",
		"outsourced_development.ip_protection",
	] {
		every doc in array.concat(
			[json.remove(green_outsourced, [_ptr(path)])],
			[json.patch(green_outsourced, [{"op": "replace", "path": _ptr(path), "value": v}]) | some v in _bad_values],
		) {
			bad := report with input as doc
			bad.compliant == false
			bad.violations == [_outsourced]
		}
	}
}

# Either-or: production data is stated as not used for testing (the boolean false), or it is used with every control.
test_production_data_use_must_be_stated if {
	every doc in array.concat([json.remove(green, ["/test_data/production_data_used"])], [_set("test_data.production_data_used", v) | some v in ["false", "true", 0, null]]) {
		r := report with input as doc
		r.violations == [_test_data]
	}
}

_tls := "ISO/IEC 27001:2022 A.8.26: fact check failed — data.iso27001.system_acquisition_maintenance.public_network_services_secure (2013 A.14.1.2)"

test_public_services_tls_version_must_be_1_2_or_1_3 if {
	every v in ["SSLv3", "TLSv1.0", "1.1", 1, true, null] {
		r := report with input as _set("public_services.encryption.minimum_tls_version", v)
		r.violations == [_tls]
	}
	r := report with input as json.remove(green, ["/public_services/encryption/minimum_tls_version"])
	r.violations == [_tls]
}

_testing := "ISO/IEC 27001:2022 A.8.29: fact check failed — data.iso27001.system_acquisition_maintenance.security_testing (2013 A.14.2.8)"

# numbers must be numbers: the penetration-test interval and the organisation's own maximum
test_penetration_test_interval_values_must_be_numbers if {
	every path in ["security_testing.penetration_testing.frequency_days", "iso27001.org_defined.penetration_test_interval_days"] {
		every doc in array.concat([json.remove(green, [_ptr(path)])], [_set(path, v) | some v in ["365", "x", true, null, [365]]]) {
			r := report with input as doc
			r.compliant == false
			r.violations == [_testing]
		}
	}
	late := report with input as _set("security_testing.penetration_testing.frequency_days", 366)
	late.violations == [_testing]
}
