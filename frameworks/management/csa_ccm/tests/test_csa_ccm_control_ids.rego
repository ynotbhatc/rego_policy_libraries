package csa_ccm.control_ids_test

import rego.v1

# Locks the control id of every CSA CCM check to the fact it reads (audit 2026-11-30). Before this, the ids were
# attached to the wrong requirements (password checks under IAM-11, MFA under IAM-03, the logging section shifted).
# The ids are those of CCM v4.0 (197 controls in 17 domains; this library has no check for the datacenter security
# domain). A check sits under the control whose subject it tests. To move a check to another control, change the
# id in the module, in this table and in the CHANGELOG together; an id cannot drift without this test failing.
#
# Eleven checks have a subject that no CCM v4.0 control title in the repository matches (audit 2026-12-14). They are
# filed under library ids ("LIB-..."), which are not CCM control ids: they are in this table so each fact is
# locked to its id, but every count of CCM controls below leaves them out (_ccm_ids).
#
# Each entry is "<domain module>.<fact group>.<fact>". The id is the literal prefix of the finding message, which
# is what failed_control_ids and the exporters key on.

_ids := {
	"LIB-CCMON": [
		"audit_assurance.continuous_monitoring.monitoring_program_exists",
		"audit_assurance.continuous_monitoring.automated_controls_monitored",
		"audit_assurance.continuous_monitoring.alerts_configured",
		"audit_assurance.continuous_monitoring.results_reviewed_regularly",
	],
	"LIB-FED": ["identity_access.federated_identity.federation_implemented"],
	"LIB-LOCKOUT": [
		"identity_access.account_lockout.lockout_policy_configured",
		"identity_access.account_lockout.lockout_threshold_appropriate",
	],
	"LIB-MANAGED-ID": ["identity_access.service_accounts.managed_identities_preferred"],
	"LIB-SSO": [
		"identity_access.sso.sso_implemented",
		"identity_access.sso.sso_uses_federated_identity",
		"identity_access.sso.sso_session_timeout_configured",
	],
	"A&A-02": [
		"audit_assurance.independent_audit.program_established",
		"audit_assurance.independent_audit.auditor_independence_confirmed",
		"audit_assurance.independent_audit.cloud_scope_included",
		"audit_assurance.internal_audit.function_exists",
		"audit_assurance.internal_audit.charter_documented",
		"audit_assurance.internal_audit.independence_maintained",
	],
	"A&A-03": [
		"audit_assurance.audit_scope.scope_documented",
		"audit_assurance.audit_scope.frequency_defined",
		"audit_assurance.audit_scope.methodology_documented",
		"audit_assurance.audit_scope.risk_based_approach",
	],
	"A&A-05": [
		"audit_assurance.reporting.reports_communicated",
		"audit_assurance.reporting.executive_distribution",
		"audit_assurance.reporting.board_notification",
		"audit_assurance.reporting.timely_issuance",
		"audit_assurance.evidence_retention.retention_policy_defined",
		"audit_assurance.evidence_retention.evidence_stored_securely",
		"audit_assurance.evidence_retention.retention_period_met",
		"audit_assurance.evidence_retention.disposal_process_defined",
	],
	"A&A-06": [
		"audit_assurance.findings_tracking.remediation_tracked",
		"audit_assurance.findings_tracking.owners_assigned",
		"audit_assurance.findings_tracking.due_dates_set",
		"audit_assurance.findings_tracking.overdue_escalation_process",
	],
	"AIS-01": [
		"application_security.appsec_policy.policy_established",
		"application_security.appsec_policy.policy_reviewed_annually",
		"application_security.appsec_policy.developer_acknowledgement",
		"application_security.appsec_policy.cloud_app_scope_included",
	],
	"AIS-02": ["application_security.sdlc.security_requirements_defined"],
	"AIS-04": [
		"application_security.sdlc.lifecycle_implemented",
		"application_security.sdlc.threat_modeling_performed",
		"application_security.sdlc.security_training_for_developers",
		"application_security.input_validation.input_validation_implemented",
		"application_security.input_validation.output_encoding_implemented",
		"application_security.input_validation.sql_injection_prevented",
		"application_security.input_validation.xss_prevented",
		"application_security.api_security.authentication_required",
		"application_security.api_security.authorization_enforced",
		"application_security.api_security.rate_limiting_implemented",
		"application_security.api_security.api_inventory_maintained",
		"application_security.api_security.transport_encryption_enforced",
		"application_security.code_review.review_process_established",
		"application_security.code_review.peer_review_required",
		"application_security.code_review.security_focused_review",
		"application_security.code_review.automated_review_integrated",
	],
	"AIS-05": [
		"application_security.testing.sast_conducted",
		"application_security.testing.dast_conducted",
		"application_security.testing.pentest_conducted",
		"application_security.testing.pre_release_testing_required",
	],
	"AIS-06": [
		"application_security.sdlc.security_gates_in_cicd",
		"supply_chain.software_supply_chain.build_pipeline_integrity",
	],
	"AIS-07": ["application_security.testing.findings_remediated"],
	"BCR-01": [
		"business_continuity.bcm_policy.policy_established",
		"business_continuity.bcm_policy.executive_approved",
		"business_continuity.bcm_policy.cloud_services_included",
		"business_continuity.bcm_policy.reviewed_annually",
	],
	"BCR-02": [
		"business_continuity.bia.bia_conducted",
		"business_continuity.bia.critical_processes_identified",
		"business_continuity.bia.cloud_dependency_mapped",
		"business_continuity.bia.reviewed_after_significant_change",
		"business_continuity.dependencies.critical_dependencies_identified",
		"business_continuity.dependencies.third_party_dependencies_mapped",
	],
	"BCR-03": [
		"business_continuity.rto_rpo.rto_defined",
		"business_continuity.rto_rpo.rpo_defined",
		"business_continuity.rto_rpo.rto_rpo_validated",
		"business_continuity.rto_rpo.business_approved",
	],
	"BCR-04": [
		"business_continuity.bcp.plans_documented",
		"business_continuity.bcp.plans_maintained",
		"business_continuity.bcp.roles_assigned",
		"business_continuity.bcp.contact_lists_current",
		"business_continuity.bcp.activation_criteria_defined",
		"business_continuity.lessons_learned.process_defined",
		"business_continuity.lessons_learned.findings_incorporated_into_plans",
		"business_continuity.lessons_learned.review_conducted_after_events",
	],
	"BCR-06": [
		"business_continuity.bcp_testing.plans_tested",
		"business_continuity.bcp_testing.test_frequency_met",
		"business_continuity.bcp_testing.test_results_documented",
		"business_continuity.bcp_testing.deficiencies_remediated",
	],
	"BCR-07": [
		"business_continuity.crisis_communication.plan_established",
		"business_continuity.crisis_communication.stakeholder_notifications_defined",
		"business_continuity.crisis_communication.media_response_defined",
		"business_continuity.crisis_communication.regulatory_notification_included",
	],
	"BCR-08": [
		"business_continuity.backup.procedures_implemented",
		"business_continuity.backup.backup_frequency_meets_rpo",
		"business_continuity.backup.backups_tested",
		"business_continuity.backup.offsite_or_cloud_storage",
		"business_continuity.backup.encryption_applied",
	],
	"BCR-09": [
		"business_continuity.drp.plans_documented",
		"business_continuity.drp.recovery_procedures_defined",
		"business_continuity.drp.alternate_site_defined",
		"business_continuity.drp.data_recovery_procedures_included",
	],
	"BCR-10": [
		"business_continuity.drp_testing.drp_tested_annually",
		"business_continuity.drp_testing.failover_tested",
		"business_continuity.drp_testing.test_results_documented",
	],
	"BCR-11": ["business_continuity.dependencies.single_points_of_failure_addressed"],
	"CCC-01": [
		"change_control.change_policy.policy_established",
		"change_control.change_policy.cloud_changes_in_scope",
		"change_control.change_policy.policy_reviewed_annually",
		"change_control.change_policy.roles_defined",
	],
	"CCC-02": [
		"change_control.post_implementation_review.review_conducted",
		"change_control.post_implementation_review.objectives_validated",
		"change_control.post_implementation_review.unintended_effects_assessed",
		"change_control.post_implementation_review.lessons_captured",
	],
	"CCC-03": [
		"change_control.change_approval.documentation_required",
		"change_control.change_approval.review_required",
		"change_control.change_approval.approval_required",
		"change_control.change_approval.change_records_maintained",
		"change_control.change_approval.impact_assessment_required",
		"change_control.config_tracking.changes_tracked",
		"change_control.config_tracking.audit_trail_maintained",
		"change_control.config_tracking.version_control_used",
	],
	"CCC-04": [
		"change_control.separation_of_duties.sod_enforced",
		"change_control.separation_of_duties.developer_prod_access_restricted",
		"change_control.separation_of_duties.approvals_auditable",
	],
	"CCC-06": [
		"change_control.config_baseline.baseline_established",
		"change_control.config_baseline.baseline_documented",
		"change_control.config_baseline.baseline_reviewed_regularly",
		"change_control.config_baseline.security_hardening_included",
	],
	"CCC-07": [
		"change_control.unauthorized_change_detection.detection_controls_exist",
		"change_control.unauthorized_change_detection.alerts_configured",
		"change_control.unauthorized_change_detection.drift_detection_automated",
		"change_control.unauthorized_change_detection.response_procedure_defined",
	],
	"CCC-08": [
		"change_control.emergency_change.procedure_defined",
		"change_control.emergency_change.post_approval_required",
		"change_control.emergency_change.emergency_changes_tracked",
		"change_control.emergency_change.retrospective_review_conducted",
	],
	"CCC-09": [
		"change_control.rollback.rollback_procedure_defined",
		"change_control.rollback.success_criteria_defined",
		"change_control.rollback.rollback_tested",
	],
	"CEK-01": [
		"cryptography.crypto_policy.policy_established",
		"cryptography.crypto_policy.approved_algorithms_listed",
		"cryptography.crypto_policy.key_management_procedures_defined",
		"cryptography.crypto_policy.policy_reviewed_annually",
		"cryptography.key_storage.hsm_or_equivalent_used",
		"cryptography.key_storage.keys_never_stored_in_plaintext",
		"cryptography.key_storage.key_access_restricted",
		"cryptography.key_storage.key_access_logged",
	],
	"CEK-03": [
		"cryptography.encryption_at_rest.sensitive_data_encrypted",
		"cryptography.encryption_at_rest.database_encryption_enabled",
		"cryptography.encryption_at_rest.storage_encryption_enabled",
		"cryptography.encryption_at_rest.backup_encryption_enabled",
		"cryptography.encryption_in_transit.tls_enforced",
		"cryptography.encryption_in_transit.minimum_tls_version_met",
		"cryptography.encryption_in_transit.weak_ciphers_disabled",
		"cryptography.encryption_in_transit.certificate_validity_enforced",
	],
	"CEK-04": ["cryptography.crypto_review.deprecated_crypto_identified"],
	"CEK-06": [
		"cryptography.crypto_review.standards_review_process",
		"cryptography.crypto_review.migration_plan_when_deprecated",
	],
	"CEK-10": [
		"cryptography.key_generation.approved_algorithms_used",
		"cryptography.key_generation.key_length_meets_standard",
		"cryptography.key_generation.random_number_generator_validated",
		"cryptography.key_generation.weak_keys_prohibited",
	],
	"CEK-12": [
		"cryptography.key_rotation.rotation_schedule_defined",
		"cryptography.key_rotation.rotation_enforced",
		"cryptography.key_rotation.emergency_rotation_procedure",
		"cryptography.key_rotation.rotation_logged",
	],
	"CEK-13": ["cryptography.key_destruction.revocation_timely"],
	"CEK-14": [
		"cryptography.key_destruction.destruction_procedure_defined",
		"cryptography.key_destruction.destroyed_keys_irrecoverable",
	],
	"CEK-21": [
		"cryptography.certificate_management.lifecycle_management_implemented",
		"cryptography.certificate_management.expiry_monitoring_enabled",
		"cryptography.certificate_management.certificate_inventory_maintained",
		"cryptography.certificate_management.crl_or_ocsp_implemented",
	],
	"DSP-01": [
		"data_security.classification.policy_established",
		"data_security.classification.cloud_data_in_scope",
		"data_security.classification.policy_reviewed_annually",
	],
	"DSP-02": [
		"data_security.disposal.disposal_procedures_defined",
		"data_security.disposal.secure_deletion_used",
		"data_security.disposal.cloud_data_deletion_verified",
		"data_security.disposal.disposal_records_maintained",
	],
	"DSP-03": [
		"data_security.data_inventory.inventory_maintained",
		"data_security.data_inventory.inventory_reviewed_regularly",
	],
	"DSP-04": [
		"data_security.classification.classification_scheme_defined",
		"data_security.labeling.labeling_implemented",
		"data_security.labeling.sensitive_data_labeled",
		"data_security.labeling.labeling_enforced_at_creation",
	],
	"DSP-05": [
		"data_security.data_flows.data_flows_mapped",
		"data_security.data_flows.data_flow_diagrams_maintained",
		"data_security.data_flows.unauthorized_flows_detected",
	],
	"DSP-06": ["data_security.data_inventory.data_owners_assigned"],
	"DSP-09": ["data_security.privacy.privacy_impact_assessments_conducted"],
	"DSP-10": [
		"data_security.cross_border.transfer_restrictions_assessed",
		"data_security.cross_border.transfer_mechanisms_documented",
	],
	"DSP-11": ["data_security.privacy.data_subject_rights_honored"],
	"DSP-12": [
		"data_security.privacy.privacy_notice_provided",
		"data_security.privacy.consent_mechanism_implemented",
	],
	"DSP-16": [
		"data_security.retention.retention_policy_defined",
		"data_security.retention.retention_schedules_documented",
		"data_security.retention.retention_enforced_technically",
		"data_security.retention.legal_hold_process_defined",
	],
	"DSP-17": [
		"data_security.dlp.dlp_controls_implemented",
		"data_security.dlp.egress_monitoring_enabled",
		"data_security.dlp.dlp_policies_cover_cloud",
		"data_security.dlp.dlp_alerts_reviewed",
		"data_security.access_to_data.access_based_on_classification",
		"data_security.access_to_data.least_privilege_enforced",
		"data_security.access_to_data.privileged_data_access_logged",
	],
	"DSP-19": ["data_security.cross_border.cloud_region_data_residency_enforced"],
	"GRC-01": [
		"governance.executive_approval.policies_executive_approved",
		"governance.executive_approval.cloud_strategy_approved",
		"governance.executive_approval.security_budget_allocated",
		"governance.executive_approval.board_oversight_exists",
	],
	"GRC-02": [
		"governance.risk_management.risk_program_exists",
		"governance.risk_management.risk_register_maintained",
		"governance.risk_management.risk_treatment_plans_defined",
		"governance.risk_management.risk_review_cadence",
		"governance.risk_management.risk_aligned_to_business_objectives",
	],
	"GRC-03": ["governance.security_framework.reviewed_annually"],
	"GRC-05": [
		"governance.security_framework.framework_established",
		"governance.security_framework.cloud_governance_included",
		"governance.security_framework.framework_aligned_to_standard",
		"governance.security_framework.framework_documented",
		"governance.metrics.metrics_defined",
		"governance.metrics.metrics_reported_to_leadership",
		"governance.metrics.metrics_actionable",
		"governance.metrics.metrics_reviewed_regularly",
	],
	"GRC-06": [
		"governance.roles_responsibilities.ciso_or_equivalent_defined",
		"governance.roles_responsibilities.cloud_security_roles_documented",
		"governance.roles_responsibilities.accountability_assigned",
		"governance.roles_responsibilities.raci_or_equivalent_defined",
	],
	"GRC-07": [
		"governance.compliance_obligations.obligations_inventoried",
		"governance.compliance_obligations.obligations_tracked",
		"governance.compliance_obligations.gaps_identified_and_remediated",
		"governance.compliance_obligations.regulatory_change_monitoring",
	],
	"HRS-01": [
		"human_resources.background_checks.policy_established",
		"human_resources.background_checks.checks_conducted_pre_hire",
		"human_resources.background_checks.checks_commensurate_with_access",
		"human_resources.background_checks.contractors_included",
	],
	"HRS-02": [
		"human_resources.acceptable_use.policy_established",
		"human_resources.acceptable_use.employees_acknowledged",
		"human_resources.acceptable_use.policy_reviewed_annually",
		"human_resources.acceptable_use.violations_enforced",
	],
	"HRS-05": ["human_resources.termination.asset_return_verified"],
	"HRS-06": [
		"human_resources.termination.termination_procedure_defined",
		"human_resources.termination.access_revoked_timely",
		"human_resources.termination.privileged_access_revoked_immediately",
		"human_resources.termination.exit_process_documented",
		"human_resources.role_based_access_removal.access_tied_to_role",
		"human_resources.role_based_access_removal.access_updated_on_role_change",
		"human_resources.role_based_access_removal.periodic_access_reviews_conducted",
		"human_resources.role_based_access_removal.orphaned_accounts_removed",
	],
	"HRS-09": [
		"human_resources.insider_threat.program_exists",
		"human_resources.insider_threat.monitoring_implemented",
		"human_resources.insider_threat.reporting_mechanism_exists",
		"human_resources.insider_threat.high_risk_personnel_controls",
		"human_resources.security_roles.security_responsibilities_documented",
		"human_resources.third_party_personnel.security_requirements_communicated",
		"human_resources.third_party_personnel.access_limited_to_required",
		"human_resources.third_party_personnel.access_reviewed_regularly",
	],
	"HRS-10": [
		"human_resources.nda.nda_required",
		"human_resources.nda.nda_signed_before_access",
		"human_resources.nda.nda_covers_cloud_data",
		"human_resources.nda.nda_records_maintained",
	],
	"HRS-11": [
		"human_resources.security_awareness.training_program_established",
		"human_resources.security_awareness.training_conducted_at_hire",
		"human_resources.security_awareness.annual_training_required",
		"human_resources.security_awareness.cloud_security_topics_included",
		"human_resources.security_awareness.completion_tracked",
		"human_resources.security_roles.specialized_training_provided",
		"human_resources.security_roles.certifications_encouraged",
	],
	"IAM-01": [
		"identity_access.iam_policy.policy_established",
		"identity_access.iam_policy.cloud_identities_in_scope",
		"identity_access.iam_policy.policy_reviewed_annually",
	],
	"IAM-02": [
		"identity_access.password_policy.password_policy_enforced",
		"identity_access.password_policy.minimum_length_enforced",
		"identity_access.password_policy.breached_password_detection",
	],
	"IAM-03": ["identity_access.service_accounts.service_accounts_inventoried"],
	"IAM-05": [
		"identity_access.iam_policy.least_privilege_principle_adopted",
		"identity_access.service_accounts.service_account_permissions_minimal",
		"identity_access.rbac.excessive_role_assignments_detected",
		"identity_access.privileged_identity.global_admin_accounts_minimized",
	],
	"IAM-06": [
		"identity_access.identity_lifecycle.provisioning_process_defined",
		"identity_access.identity_lifecycle.identity_verified_before_provisioning",
	],
	"IAM-07": [
		"identity_access.identity_lifecycle.deprovisioning_process_defined",
		"identity_access.access_reviews.inappropriate_access_revoked",
		"identity_access.federated_identity.terminated_users_deprovisioned_automatically",
		"identity_access.federated_identity.directory_sync_operational",
	],
	"IAM-08": [
		"identity_access.access_reviews.reviews_conducted",
		"identity_access.access_reviews.privileged_access_reviewed_frequently",
		"identity_access.access_reviews.review_results_documented",
	],
	"IAM-10": [
		"identity_access.privileged_access.pam_solution_deployed",
		"identity_access.privileged_access.privileged_accounts_inventoried",
		"identity_access.privileged_access.privileged_sessions_recorded",
		"identity_access.privileged_access.standing_privilege_minimized",
		"identity_access.privileged_access.break_glass_procedure_defined",
		"identity_access.jit_access.jit_implemented_for_privileged",
		"identity_access.jit_access.access_requests_approved",
		"identity_access.jit_access.jit_access_time_limited",
		"identity_access.privileged_identity.privileged_identity_governance_defined",
		"identity_access.privileged_identity.admin_accounts_separate_from_user_accounts",
	],
	"IAM-13": ["identity_access.identity_lifecycle.unique_identities_enforced"],
	"IAM-14": [
		"identity_access.mfa.mfa_enforced",
		"identity_access.mfa.mfa_on_privileged_accounts",
		"identity_access.mfa.mfa_on_remote_access",
		"identity_access.mfa.phishing_resistant_mfa_for_admins",
	],
	"IAM-15": ["identity_access.service_accounts.service_account_credentials_rotated"],
	"IAM-16": [
		"identity_access.rbac.rbac_implemented",
		"identity_access.rbac.roles_defined_per_job_function",
		"identity_access.zero_trust.network_implicit_trust_eliminated",
		"identity_access.zero_trust.continuous_verification_implemented",
	],
	"IPY-01": [
		"interoperability.exit_plan.exit_plan_established",
		"interoperability.exit_plan.data_migration_procedure_defined",
		"interoperability.exit_plan.business_continuity_during_migration",
		"interoperability.exit_plan.exit_plan_reviewed_regularly",
		"interoperability.exit_plan.transition_timelines_defined",
		"interoperability.data_format_standards.open_standards_preferred",
		"interoperability.data_format_standards.vendor_lock_in_assessed",
		"interoperability.data_format_standards.format_standards_documented",
	],
	"IPY-02": ["interoperability.api_standards.apis_documented"],
	"IPY-03": [
		"interoperability.api_standards.standard_protocols_used",
		"interoperability.api_standards.api_versioning_managed",
		"interoperability.api_standards.api_dependency_inventory",
		"interoperability.portability_testing.portability_tested",
		"interoperability.portability_testing.test_results_documented",
		"interoperability.portability_testing.deficiencies_remediated",
	],
	"IPY-04": [
		"interoperability.data_portability.requirements_documented",
		"interoperability.data_portability.export_capability_verified",
		"interoperability.data_portability.portability_sla_in_contracts",
		"interoperability.data_portability.data_formats_documented",
	],
	"IVS-02": [
		"infrastructure.resource_management.unused_resources_identified",
		"infrastructure.resource_management.resource_inventory_maintained",
		"infrastructure.resource_management.resource_tagging_enforced",
	],
	"IVS-03": [
		"infrastructure.network_security_groups.security_groups_configured",
		"infrastructure.network_security_groups.default_deny_implemented",
		"infrastructure.network_security_groups.overly_permissive_rules_detected",
		"infrastructure.network_security_groups.security_group_review_conducted",
	],
	"IVS-04": [
		"infrastructure.hypervisor.hypervisor_hardened",
		"infrastructure.hypervisor.hypervisor_patched_regularly",
		"infrastructure.hypervisor.hypervisor_access_restricted",
		"infrastructure.container_security.container_images_scanned",
		"infrastructure.container_security.trusted_registries_enforced",
		"infrastructure.container_security.containers_run_as_non_root",
		"infrastructure.container_security.runtime_security_monitoring",
		"infrastructure.container_security.image_signing_enforced",
		"infrastructure.host_hardening.hardening_standards_applied",
		"infrastructure.host_hardening.cis_benchmark_or_stig_followed",
		"infrastructure.host_hardening.hardening_compliance_verified",
	],
	"IVS-06": [
		"identity_access.zero_trust.microsegmentation_applied",
		"infrastructure.network_segmentation.segmentation_implemented",
		"infrastructure.network_segmentation.micro_segmentation_applied",
		"infrastructure.network_segmentation.dmz_implemented",
		"infrastructure.network_segmentation.segmentation_validated",
		"infrastructure.vm_isolation.vm_isolation_enforced",
		"infrastructure.vm_isolation.vm_breakout_controls_implemented",
		"infrastructure.vm_isolation.multi_tenant_isolation_verified",
	],
	"IVS-09": [
		"infrastructure.workload_protection.workload_protection_deployed",
		"infrastructure.workload_protection.cloud_security_posture_managed",
		"infrastructure.workload_protection.cloud_workload_protection_active",
		"infrastructure.network_monitoring.network_traffic_monitored",
		"infrastructure.network_monitoring.flow_logs_enabled",
		"infrastructure.network_monitoring.ids_ips_deployed",
	],
	"LOG-01": [
		"logging_monitoring.audit_logging.logging_policy_established",
		"logging_monitoring.monitoring_program.program_reviewed_annually",
		"logging_monitoring.monitoring_program.coverage_gaps_identified",
	],
	"LOG-02": [
		"logging_monitoring.log_retention.retention_policy_defined",
		"logging_monitoring.log_retention.retention_period_enforced",
		"logging_monitoring.log_retention.minimum_retention_met",
		"logging_monitoring.log_retention.archived_logs_protected",
	],
	"LOG-03": [
		"logging_monitoring.centralized_logging.siem_deployed",
		"logging_monitoring.centralized_logging.cloud_logs_forwarded",
		"logging_monitoring.centralized_logging.all_critical_sources_onboarded",
		"logging_monitoring.centralized_logging.log_parsing_configured",
		"logging_monitoring.real_time_alerting.alerting_configured",
		"logging_monitoring.real_time_alerting.alert_rules_defined",
		"logging_monitoring.real_time_alerting.alert_response_times_defined",
		"logging_monitoring.incident_detection.detection_use_cases_defined",
		"logging_monitoring.incident_detection.detection_rules_tuned",
		"logging_monitoring.data_access_logging.bulk_data_access_alerted",
		"logging_monitoring.metrics_dashboards.security_dashboards_operational",
		"logging_monitoring.metrics_dashboards.kpi_metrics_tracked",
		"logging_monitoring.monitoring_coverage.network_monitoring_active",
	],
	"LOG-04": ["logging_monitoring.log_integrity.log_access_controlled"],
	"LOG-05": [
		"logging_monitoring.real_time_alerting.alerts_reviewed_and_actioned",
		"logging_monitoring.anomaly_detection.anomaly_detection_implemented",
		"logging_monitoring.anomaly_detection.ueba_or_equivalent",
		"logging_monitoring.anomaly_detection.cloud_anomalies_detected",
	],
	"LOG-06": [
		"logging_monitoring.ntp.time_synchronization_configured",
		"logging_monitoring.ntp.single_time_source_used",
		"logging_monitoring.ntp.time_drift_monitored",
	],
	"LOG-07": [
		"logging_monitoring.audit_logging.cloud_api_logging_enabled",
		"logging_monitoring.audit_logging.log_coverage_verified",
		"logging_monitoring.monitoring_coverage.all_environments_monitored",
		"logging_monitoring.monitoring_coverage.application_logging_enabled",
		"logging_monitoring.data_access_logging.sensitive_data_access_logged",
	],
	"LOG-08": [
		"logging_monitoring.privileged_access_logging.privileged_actions_logged",
		"logging_monitoring.privileged_access_logging.privileged_session_content_captured",
		"logging_monitoring.audit_logging.audit_logging_enabled",
	],
	"LOG-09": [
		"logging_monitoring.privileged_access_logging.privileged_log_tampering_prevented",
		"logging_monitoring.log_integrity.logs_protected_from_tampering",
		"logging_monitoring.log_integrity.immutable_log_storage_used",
		"logging_monitoring.log_integrity.log_integrity_verified",
	],
	"SEF-01": [
		"incident_management.ir_policy.policy_established",
		"incident_management.ir_policy.cloud_incidents_in_scope",
		"incident_management.ir_policy.roles_defined",
		"incident_management.ir_policy.policy_reviewed_annually",
	],
	"SEF-03": [
		"incident_management.ir_policy.ir_plan_exists",
		"incident_management.escalation.escalation_procedures_defined",
		"incident_management.escalation.management_notification_thresholds",
		"incident_management.escalation.on_call_rotation_established",
		"incident_management.forensic_readiness.forensic_readiness_plan_exists",
		"incident_management.forensic_readiness.cloud_forensics_capability",
		"incident_management.forensic_readiness.evidence_preservation_procedure",
		"incident_management.forensic_readiness.legal_hold_integrated_with_ir",
		"incident_management.forensic_readiness.log_retention_sufficient_for_forensics",
		"incident_management.ediscovery.ediscovery_capability_defined",
		"incident_management.ediscovery.cloud_data_searchable",
		"supply_chain.incident_response.vendor_ir_coordination_defined",
	],
	"SEF-04": [
		"incident_management.post_incident_review.review_conducted",
		"incident_management.post_incident_review.root_cause_analysis_performed",
		"incident_management.post_incident_review.lessons_learned_documented",
		"incident_management.post_incident_review.process_improvements_tracked",
		"incident_management.ir_testing.ir_plan_tested",
	],
	"SEF-05": [
		"incident_management.metrics.incident_metrics_tracked",
		"incident_management.metrics.metrics_reported_to_management",
		"incident_management.metrics.trend_analysis_conducted",
	],
	"SEF-06": [
		"incident_management.classification.classification_scheme_defined",
		"incident_management.classification.severity_levels_documented",
		"incident_management.classification.triage_procedure_defined",
		"incident_management.classification.cloud_specific_classification_included",
	],
	"SEF-07": [
		"incident_management.notification.customer_notification_procedure",
		"incident_management.notification.regulatory_notification_timeframes",
		"incident_management.notification.notification_templates_prepared",
		"incident_management.notification.notifications_sent_within_sla",
		"supply_chain.incident_response.vendor_notification_requirements_enforced",
	],
	"SEF-08": [
		"incident_management.escalation.escalation_contacts_maintained",
		"incident_management.ediscovery.legal_team_engaged_in_planning",
	],
	"STA-01": [
		"supply_chain.supplier_policy.policy_established",
		"supply_chain.supplier_policy.cloud_suppliers_in_scope",
		"supply_chain.supplier_policy.policy_reviewed_annually",
	],
	"STA-05": ["supply_chain.transparency.csp_shared_responsibility_understood"],
	"STA-07": [
		"supply_chain.subprocessor_inventory.inventory_maintained",
		"supply_chain.subprocessor_inventory.data_sharing_documented",
		"supply_chain.subprocessor_inventory.subprocessor_changes_managed",
		"supply_chain.subprocessor_inventory.subprocessors_assessed",
		"supply_chain.software_supply_chain.sbom_maintained",
	],
	"STA-08": [
		"supply_chain.third_party_risk.risk_management_program_exists",
		"supply_chain.third_party_risk.risk_register_includes_vendors",
		"supply_chain.third_party_risk.critical_vendors_identified",
		"supply_chain.third_party_risk.vendor_risk_monitoring_ongoing",
	],
	"STA-09": [
		"supply_chain.contract_requirements.security_requirements_in_contracts",
		"supply_chain.contract_requirements.right_to_audit_included",
		"supply_chain.contract_requirements.incident_notification_sla_included",
		"supply_chain.contract_requirements.data_handling_requirements_specified",
		"supply_chain.contract_requirements.termination_provisions_included",
		"supply_chain.offboarding.vendor_offboarding_procedure_defined",
		"supply_chain.offboarding.data_retrieved_or_deleted_on_exit",
		"supply_chain.offboarding.access_revoked_on_termination",
	],
	"STA-13": [
		"supply_chain.transparency.csp_transparency_report_reviewed",
		"supply_chain.transparency.csp_security_posture_reviewed",
	],
	"STA-14": [
		"supply_chain.supplier_assessments.assessments_conducted",
		"supply_chain.supplier_assessments.risk_tiering_applied",
		"supply_chain.supplier_assessments.reassessments_conducted_periodically",
		"supply_chain.supplier_assessments.questionnaires_or_audits_used",
		"supply_chain.supplier_assessments.certifications_reviewed",
	],
	"TVM-01": [
		"threat_vulnerability.tvm_policy.policy_established",
		"threat_vulnerability.tvm_policy.cloud_assets_in_scope",
		"threat_vulnerability.tvm_policy.policy_reviewed_annually",
	],
	"TVM-03": [
		"infrastructure.patch_management.infrastructure_patches_applied",
		"infrastructure.patch_management.critical_patches_applied_timely",
		"infrastructure.patch_management.patch_compliance_monitored",
		"threat_vulnerability.tvm_policy.remediation_slas_defined",
		"threat_vulnerability.patch_critical.critical_patches_applied_within_sla",
		"threat_vulnerability.patch_critical.zero_day_response_process_defined",
		"threat_vulnerability.patch_critical.patch_exemption_process_defined",
		"threat_vulnerability.patch_high.high_patches_applied_within_sla",
		"threat_vulnerability.zero_day_response.process_defined",
		"threat_vulnerability.zero_day_response.emergency_patching_capability",
		"threat_vulnerability.zero_day_response.workarounds_applied_when_patch_unavailable",
		"threat_vulnerability.zero_day_response.csp_advisories_monitored",
	],
	"TVM-04": [
		"threat_vulnerability.threat_intel.threat_intel_feeds_subscribed",
		"threat_vulnerability.threat_intel.threat_intel_operationalized",
		"threat_vulnerability.threat_intel.cloud_specific_threat_intel_consumed",
	],
	"TVM-05": [
		"application_security.dependencies.inventory_maintained",
		"application_security.dependencies.vulnerability_scanning",
		"application_security.dependencies.sca_tool_in_use",
		"application_security.dependencies.outdated_components_remediated",
		"supply_chain.software_supply_chain.third_party_code_reviewed",
	],
	"TVM-06": [
		"threat_vulnerability.penetration_testing.pentest_conducted",
		"threat_vulnerability.penetration_testing.pentest_frequency_met",
		"threat_vulnerability.penetration_testing.cloud_specific_testing_performed",
		"threat_vulnerability.penetration_testing.findings_remediated",
		"threat_vulnerability.penetration_testing.qualified_testers_used",
	],
	"TVM-07": [
		"infrastructure.vulnerability_scanning.infrastructure_scanned",
		"infrastructure.vulnerability_scanning.scan_frequency_defined",
		"infrastructure.vulnerability_scanning.findings_tracked_to_remediation",
		"infrastructure.vulnerability_scanning.authenticated_scans_used",
		"threat_vulnerability.internal_scanning.internal_scans_conducted",
		"threat_vulnerability.internal_scanning.scan_frequency_defined",
		"threat_vulnerability.internal_scanning.authenticated_scans_used",
		"threat_vulnerability.internal_scanning.all_assets_covered",
		"threat_vulnerability.external_scanning.external_scans_conducted",
		"threat_vulnerability.external_scanning.external_scan_frequency_defined",
		"threat_vulnerability.external_scanning.external_attack_surface_inventoried",
	],
	"TVM-08": [
		"threat_vulnerability.cvss_scoring.cvss_scoring_used",
		"threat_vulnerability.cvss_scoring.exploitability_considered",
		"threat_vulnerability.cvss_scoring.business_context_applied",
	],
	"TVM-09": [
		"threat_vulnerability.remediation_tracking.all_findings_tracked",
		"threat_vulnerability.remediation_tracking.overdue_vulns_escalated",
		"threat_vulnerability.remediation_tracking.remediation_effectiveness_verified",
	],
	"TVM-10": [
		"threat_vulnerability.patch_high.patch_compliance_rate_monitored",
		"threat_vulnerability.remediation_tracking.metrics_reported_to_management",
	],
	"UEM-01": [
		"endpoint_management.uem_policy.policy_established",
		"endpoint_management.uem_policy.byod_policy_defined",
		"endpoint_management.uem_policy.policy_reviewed_annually",
		"endpoint_management.uem_policy.all_device_types_in_scope",
	],
	"UEM-02": [
		"endpoint_management.application_control.application_allowlisting_implemented",
		"endpoint_management.application_control.unauthorized_apps_blocked",
	],
	"UEM-04": ["endpoint_management.mdm_deployment.device_inventory_maintained"],
	"UEM-05": [
		"endpoint_management.mdm_deployment.mdm_uem_solution_deployed",
		"endpoint_management.mdm_deployment.all_managed_devices_enrolled",
		"endpoint_management.mdm_deployment.compliance_policies_enforced",
		"endpoint_management.removable_media.removable_media_policy_defined",
		"endpoint_management.removable_media.unauthorized_media_blocked",
		"endpoint_management.removable_media.media_scanning_enforced",
		"endpoint_management.configuration_baseline.endpoint_hardening_standards_applied",
		"endpoint_management.configuration_baseline.baseline_drift_detected",
		"endpoint_management.configuration_baseline.new_devices_hardened_before_deployment",
		"endpoint_management.network_access_control.nac_implemented",
		"endpoint_management.network_access_control.non_compliant_devices_quarantined",
		"endpoint_management.network_access_control.guest_network_segregated",
	],
	"UEM-06": [
		"endpoint_management.screen_lock.screen_lock_enforced",
		"endpoint_management.screen_lock.screen_lock_timeout_appropriate",
	],
	"UEM-07": [
		"endpoint_management.byod.minimum_os_version_enforced",
		"endpoint_management.endpoint_patching.patch_management_implemented",
		"endpoint_management.endpoint_patching.critical_patches_applied_timely",
		"endpoint_management.endpoint_patching.patch_compliance_monitored",
		"endpoint_management.endpoint_patching.patch_testing_before_deployment",
	],
	"UEM-08": [
		"endpoint_management.device_encryption.encryption_enforced",
		"endpoint_management.device_encryption.encryption_compliance_monitored",
		"endpoint_management.device_encryption.mobile_device_encryption_enforced",
	],
	"UEM-09": [
		"endpoint_management.edr.edr_solution_deployed",
		"endpoint_management.edr.edr_coverage_complete",
		"endpoint_management.edr.edr_alerts_monitored",
		"endpoint_management.edr.automated_response_enabled",
	],
	"UEM-13": [
		"endpoint_management.remote_wipe.remote_wipe_capability_enabled",
		"endpoint_management.remote_wipe.remote_wipe_procedure_defined",
		"endpoint_management.remote_wipe.selective_wipe_for_byod",
	],
	"UEM-14": [
		"endpoint_management.byod.byod_policy_enforced",
		"endpoint_management.byod.containerization_or_mam_implemented",
		"endpoint_management.byod.jailbroken_rooted_devices_blocked",
	],
}

# Every (id, domain, group, fact) of the table.
# The CCM controls of the table: the library ids (LIB-) are not controls.
_ccm_ids := {id: paths | some id, paths in _ids; not startswith(id, "LIB-")}

_entries := [{"id": id, "domain": p[0], "group": p[1], "fact": p[2]} |
	some id, paths in _ids
	some path in paths
	p := split(path, ".")
]

# The fixture: every fact of the table, boolean true.
_all_true := object.union_n([{"csa_ccm": {e.domain: {e.group: {e.fact: true}}}} | some e in _entries])

# The merge above must build exactly the table: every entry's fact is there and true, and there is no leaf that
# is not an entry. Both are checked in one pass over the table. (Comparing with the same document built by three
# nested comprehensions took over 30 s on OPA 1.10.0 and crossed the CI test timeout.)
test_the_fixture_holds_every_entry if {
	every e in _entries {
		_all_true.csa_ccm[e.domain][e.group][e.fact] == true
	}
}

test_the_fixture_holds_nothing_else if {
	leaves := count([1 | some d, groups in _all_true.csa_ccm; some g, facts in groups; some f, _ in facts])
	leaves == count({[e.domain, e.group, e.fact] | some e in _entries})
}

_slice(xs, i, n) := [x | some j, x in xs; j % n == i]

# One failing fact fails exactly one check, and that check carries the locked id.
_one_fact_names_its_id(e) if {
	inp := json.patch(_all_true, [{"op": "replace", "path": sprintf("/csa_ccm/%s/%s/%s", [e.domain, e.group, e.fact]), "value": null}])
	v := data.csa_ccm[e.domain].violations with input as inp
	count(v) == 1
	some msg in v
	startswith(msg, concat("", [e.id, ": "]))
	contains(msg, sprintf("input.csa_ccm.%s.%s.%s not collected", [e.domain, e.group, e.fact]))
}

test_every_fact_is_filed_under_its_locked_id_0 if every e in _slice(_entries, 0, 6) {
	_one_fact_names_its_id(e)
}

test_every_fact_is_filed_under_its_locked_id_1 if every e in _slice(_entries, 1, 6) {
	_one_fact_names_its_id(e)
}

test_every_fact_is_filed_under_its_locked_id_2 if every e in _slice(_entries, 2, 6) {
	_one_fact_names_its_id(e)
}

test_every_fact_is_filed_under_its_locked_id_3 if every e in _slice(_entries, 3, 6) {
	_one_fact_names_its_id(e)
}

test_every_fact_is_filed_under_its_locked_id_4 if every e in _slice(_entries, 4, 6) {
	_one_fact_names_its_id(e)
}

test_every_fact_is_filed_under_its_locked_id_5 if every e in _slice(_entries, 5, 6) {
	_one_fact_names_its_id(e)
}

test_the_slices_cover_the_entries if {
	sum([count(_slice(_entries, i, 6)) | some i in numbers.range(0, 5)]) == count(_entries)
}

# The table is complete: the fixture of its facts passes every module, so no module reads a fact the table lacks,
# and the table holds every check (549 facts, 126 distinct CCM control ids and 5 library ids).
test_the_table_covers_every_check if {
	count(_entries) == 549
	count(_ccm_ids) == 126
	count(_ids) == 131
	every d in {e.domain | some e in _entries} {
		v := data.csa_ccm[d].violations with input as _all_true
		count(v) == 0
		r := data.csa_ccm[d].compliance_report with input as _all_true
		r.checks_total == count([1 | some e in _entries; e.domain == d])
	}
}

# The main report counts distinct controls, and every id the table lists is one of the 197 CCM v4.0 ids' domains.
test_main_counts_the_distinct_ids if {
	r := data.csa_ccm.main.compliance_report with input as _all_true
	r.controls_checked == count(_ccm_ids)
	r.checked_control_ids == sort([id | some id, _ in _ccm_ids])
	r.passed_controls + r.controls_not_checked == r.total_controls
}

# No id outside the domains of CCM v4.0 (the infrastructure domain is IVS in v4.0, I&S only from v4.1).
test_ids_belong_to_ccm_v4_0_domains if {
	domains := {"A&A", "AIS", "BCR", "CCC", "CEK", "DCS", "DSP", "GRC", "HRS", "IAM", "IPY", "IVS", "LOG", "SEF", "STA", "TVM", "UEM"}
	every id, _ in _ccm_ids {
		split(id, "-")[0] in domains
	}
}

# Highest control number per domain in v4.0: ids above these do not exist (A&A-07, IVS-10 and LOG-13+ were such).
test_ids_exist_in_ccm_v4_0 if {
	max := {"A&A": 6, "AIS": 7, "BCR": 11, "CCC": 9, "CEK": 21, "DSP": 19, "GRC": 8, "HRS": 13, "IAM": 16, "IPY": 4, "IVS": 9, "LOG": 13, "SEF": 8, "STA": 14, "TVM": 10, "UEM": 14}
	every id, _ in _ccm_ids {
		parts := split(id, "-")
		to_number(parts[1]) >= 1
		to_number(parts[1]) <= max[parts[0]]
	}
}

# A library id is not a CCM control: it is listed apart, and the subjects of IAM-14 and A&A-04 are no longer filed
# under those controls (audit 2026-12-14).
test_library_findings_are_not_controls if {
	r := data.csa_ccm.main.compliance_report with input as {}
	r.library_finding_ids == ["LIB-CCMON", "LIB-FED", "LIB-LOCKOUT", "LIB-MANAGED-ID", "LIB-SSO"]
	every id in r.failed_control_ids {
		not startswith(id, "LIB-")
		id in r.checked_control_ids
	}
	not "A&A-04" in r.checked_control_ids
	every msg in r.violations {
		not startswith(msg, "A&A-04: ")
	}
}

test_iam_14_holds_only_authentication_checks if {
	v := data.csa_ccm.identity_access.violations with input as {}
	r := data.csa_ccm.identity_access.compliance_report with input as {}
	r.library_finding_ids == ["LIB-FED", "LIB-LOCKOUT", "LIB-MANAGED-ID", "LIB-SSO"]
	iam14 := {msg | some msg in v; startswith(msg, "IAM-14: ")}
	count(iam14) == 4
	every msg in iam14 {
		not contains(msg, "SSO")
		not contains(msg, "lockout")
		not contains(msg, "Federated identity not implemented")
		not contains(msg, "Managed identities")
	}
}
