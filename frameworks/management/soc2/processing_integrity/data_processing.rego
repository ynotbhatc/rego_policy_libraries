# SOC 2 Trust Services Criteria - Processing Integrity category: category-level checks (not scored by criterion)
# Category-level checks: the section headings below are this module's own grouping, not AICPA
# criterion ids (several headings here used ids such as P1.2, P1.3 or C1.3, which are not the
# criteria of those numbers or do not exist). data.soc2.main reports this category as one
# category-level verdict that is advisory only; data.soc2.main scores this category's criteria from its own checks. Several checks here hard-code parameter
# values the criteria do not fix.
# Data Processing Integrity and Validation

# METADATA
# title: "SOC 2 Trust Services Criteria - Processing Integrity category, category-level checks (not scored by criterion)"
# custom:
#   class: compliance
#   framework: soc2
#   source: aicpa
#   domains: [assurance]
#   coverage:
#     checks: 17
#     cited: 0
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.4.2
package soc2.processing_integrity.data_processing

import rego.v1

# =================================================================
# Processing Integrity - Data Processing is Complete and Accurate
# =================================================================

# Input validation controls are implemented
default input_validation_implemented := false

input_validation_implemented if {
	input.data_processing.input_validation.enabled == true
	input.data_processing.input_validation.data_type_checking == true
	input.data_processing.input_validation.range_checking == true
	input.data_processing.input_validation.format_validation == true
}

# Data integrity checks are performed
default data_integrity_checks_active := false

data_integrity_checks_active if {
	input.data_processing.integrity_checks.checksums.enabled == true
	input.data_processing.integrity_checks.digital_signatures.enabled == true
	input.data_processing.integrity_checks.hash_verification == true
}

# Error handling and logging is comprehensive
default error_handling_comprehensive := false

error_handling_comprehensive if {
	input.data_processing.error_handling.logging.enabled == true
	input.data_processing.error_handling.logging.detailed == true
	input.data_processing.error_handling.alerts.configured == true
	input.data_processing.error_handling.recovery_procedures.documented == true
}

# =================================================================
# Processing Integrity - Data Processing is Authorized
# =================================================================

# Processing authorization is required
default processing_authorization_required := false

processing_authorization_required if {
	input.data_processing.authorization.required == true
	input.data_processing.authorization.approval_workflow == true
	input.data_processing.authorization.audit_trail == true
}

# System access for processing is controlled
default processing_access_controlled := false

processing_access_controlled if {
	input.data_processing.access_controls.role_based == true
	input.data_processing.access_controls.least_privilege == true
	input.data_processing.access_controls.regular_reviews == true
}

# Processing activities are monitored
default processing_activities_monitored := false

processing_activities_monitored if {
	input.data_processing.monitoring.real_time == true
	input.data_processing.monitoring.anomaly_detection == true
	input.data_processing.monitoring.threshold_alerts == true
}

# =================================================================
# Processing Integrity - Data Processing is Complete
# =================================================================

# Transaction completeness is verified
default transaction_completeness_verified := false

transaction_completeness_verified if {
	input.data_processing.transactions.sequence_checking == true
	input.data_processing.transactions.batch_totals == true
	input.data_processing.transactions.reconciliation.enabled == true
	is_number(input.data_processing.transactions.reconciliation.frequency_hours)
	input.data_processing.transactions.reconciliation.frequency_hours > 0
	input.data_processing.transactions.reconciliation.frequency_hours <= 24
}

# Data transmission integrity is maintained
default data_transmission_integrity := false

data_transmission_integrity if {
	input.data_processing.transmission.encryption_in_transit == true
	input.data_processing.transmission.message_authentication == true
	input.data_processing.transmission.delivery_confirmation == true
}

# Processing queues are monitored
default processing_queues_monitored := false

processing_queues_monitored if {
	input.data_processing.queues.monitoring.enabled == true
	input.data_processing.queues.dead_letter_handling == true
	input.data_processing.queues.retention_policies.defined == true
}

# =================================================================
# OpenShift/Kubernetes Processing Controls
# =================================================================

# Container workload integrity is maintained
default container_workload_integrity := false

container_workload_integrity if {
	input.openshift.workloads.image_verification.enabled == true
	input.openshift.workloads.admission_controllers.configured == true
	input.openshift.workloads.security_policies.enforced == true
}

# Data processing pipelines are secured
default data_pipelines_secured := false

data_pipelines_secured if {
	input.openshift.pipelines.rbac_enabled == true
	input.openshift.pipelines.secrets_management.enabled == true
	input.openshift.pipelines.audit_logging == true
	input.openshift.pipelines.approval_gates.required == true
}

# Service mesh integrity controls
default service_mesh_integrity := false

service_mesh_integrity if {
	input.openshift.service_mesh.enabled == true
	input.openshift.service_mesh.mtls_enabled == true
	input.openshift.service_mesh.traffic_policies.enforced == true
	input.openshift.service_mesh.observability.enabled == true
}

# =================================================================
# Application-Level Controls
# =================================================================

# API integrity controls are implemented
default api_integrity_controls := false

api_integrity_controls if {
	input.applications.apis.input_validation == true
	input.applications.apis.rate_limiting == true
	input.applications.apis.authentication_required == true
	input.applications.apis.response_validation == true
}

# Database transaction integrity
default database_transaction_integrity := false

database_transaction_integrity if {
	input.databases.transactions.acid_compliance == true
	input.databases.transactions.rollback_capability == true
	input.databases.transactions.deadlock_detection == true
	input.databases.integrity_constraints.enforced == true
}

# Message processing integrity
default message_processing_integrity := false

message_processing_integrity if {
	input.messaging.exactly_once_delivery.enabled == true
	input.messaging.message_ordering.maintained == true
	input.messaging.duplicate_detection.enabled == true
	input.messaging.poison_message_handling == true
}

# =================================================================
# Data Quality and Validation
# =================================================================

# Data quality checks are performed
default data_quality_checks_active := false

data_quality_checks_active if {
	input.data_quality.completeness_checks == true
	input.data_quality.consistency_checks == true
	input.data_quality.accuracy_validation == true
	input.data_quality.timeliness_validation == true
}

# Data lineage is tracked
default data_lineage_tracked := false

data_lineage_tracked if {
	input.data_lineage.tracking.enabled == true
	input.data_lineage.transformation_logging == true
	input.data_lineage.source_attribution == true
}

# =================================================================
# Overall Processing Integrity Assessment
# =================================================================

default processing_integrity_controls_compliant := false

processing_integrity_controls_compliant if {
	input_validation_implemented
	data_integrity_checks_active
	error_handling_comprehensive
	processing_authorization_required
	processing_access_controlled
	processing_activities_monitored
	transaction_completeness_verified
	data_transmission_integrity
	processing_queues_monitored
}

default openshift_processing_compliant := false

openshift_processing_compliant if {
	container_workload_integrity
	data_pipelines_secured
	service_mesh_integrity
}

default application_controls_compliant := false

application_controls_compliant if {
	api_integrity_controls
	database_transaction_integrity
	message_processing_integrity
}

default data_quality_compliant := false

data_quality_compliant if {
	data_quality_checks_active
	data_lineage_tracked
}

default overall_processing_integrity_compliant := false

overall_processing_integrity_compliant if {
	processing_integrity_controls_compliant
	openshift_processing_compliant
	application_controls_compliant
	data_quality_compliant
}

# =================================================================
# Processing Integrity Score Calculation
# =================================================================

processing_integrity_score := score if {
	controls := [
		input_validation_implemented,
		data_integrity_checks_active,
		error_handling_comprehensive,
		processing_authorization_required,
		processing_access_controlled,
		processing_activities_monitored,
		transaction_completeness_verified,
		data_transmission_integrity,
		processing_queues_monitored,
		container_workload_integrity,
		data_pipelines_secured,
		service_mesh_integrity,
		api_integrity_controls,
		database_transaction_integrity,
		message_processing_integrity,
		data_quality_checks_active,
		data_lineage_tracked,
	]

	passed := count([control | control := controls[_]; control == true])
	total := count(controls)
	score := (passed / total) * 100
}

# =================================================================
# Detailed Findings
# =================================================================

processing_integrity_findings := findings if {
	findings := {
		"input_validation_implemented": input_validation_implemented,
		"data_integrity_checks_active": data_integrity_checks_active,
		"error_handling_comprehensive": error_handling_comprehensive,
		"processing_authorization_required": processing_authorization_required,
		"processing_access_controlled": processing_access_controlled,
		"processing_activities_monitored": processing_activities_monitored,
		"transaction_completeness_verified": transaction_completeness_verified,
		"data_transmission_integrity": data_transmission_integrity,
		"processing_queues_monitored": processing_queues_monitored,
		"container_workload_integrity": container_workload_integrity,
		"data_pipelines_secured": data_pipelines_secured,
		"service_mesh_integrity": service_mesh_integrity,
		"api_integrity_controls": api_integrity_controls,
		"database_transaction_integrity": database_transaction_integrity,
		"message_processing_integrity": message_processing_integrity,
		"data_quality_checks_active": data_quality_checks_active,
		"data_lineage_tracked": data_lineage_tracked,
		"overall_score": processing_integrity_score,
	}
}
