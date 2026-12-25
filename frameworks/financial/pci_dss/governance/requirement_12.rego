# PCI DSS v4.0.1 Requirement 12 - Support Information Security with Organizational
# Policies and Programs

# METADATA
# title: "PCI DSS v4.0.1 Requirement 12 - Support Information Security with Organizational"
# custom:
#   class: compliance
#   framework: pci_dss
#   source: pci-ssc
#   domains: [financial, payment-cards]
#   coverage:
#     checks: 20
#     cited: 9
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.6.0
package pci_dss.governance.requirement_12

import rego.v1

# =================================================================
# 12.1 - Comprehensive information security policy established, published, maintained
# =================================================================

information_security_policy if {
	input.pci.security_policy.documented == true
	input.pci.security_policy.approved_by_management == true
	input.pci.security_policy.published == true
	input.pci.security_policy.communicated_to_all_users == true
	input.pci.security_policy.reviewed_annually == true
	input.pci.security_policy.updated_when_environment_changes == true
}

# Information security roles and responsibilities defined
security_roles_defined if {
	input.pci.security_roles.ciso_or_equivalent.assigned == true
	input.pci.security_roles.responsibilities.documented == true
	input.pci.security_roles.accountability.established == true
	input.pci.security_roles.executive_management.accountability == true
}

# =================================================================
# 12.2 - Acceptable use policies established for all end users
# =================================================================

# 12.2.1 asks for explicit approval, the acceptable uses and the list of approved products; it sets no review
# interval (the annual policy review is 12.1.2). `aup.updated_annually` is no longer read (validation 2026-12-25).

acceptable_use_policy if {
	input.pci.aup.documented == true
	input.pci.aup.approved == true
	input.pci.aup.explicit_approval_required == true
	input.pci.aup.covers.technologies == true
	input.pci.aup.covers.cardholder_data == true
	input.pci.aup.covers.internet_usage == true
	input.pci.aup.covers.removable_media == true
}

# =================================================================
# 12.3 - Risks to the cardholder data environment managed
# =================================================================

risk_management_program if {
	input.pci.risk_management.annual_risk_assessment.performed == true
	input.pci.risk_management.methodology.documented == true
	input.pci.risk_management.risk_register.maintained == true
	input.pci.risk_management.treatment_plans.documented == true
	input.pci.risk_management.management_review.conducted == true
	input.pci.risk_management.threats_vulnerabilities.considered == true
	input.pci.risk_management.residual_risk.accepted_by_management == true
}

# Targeted risk analysis for technology usage
targeted_risk_analysis if {
	input.pci.targeted_risk_analysis.performed == true
	input.pci.targeted_risk_analysis.frequency.defined == true
	input.pci.targeted_risk_analysis.documents.what_is_being_protected == true
	input.pci.targeted_risk_analysis.documents.threat_actors == true
	input.pci.targeted_risk_analysis.documents.likelihood_and_impact == true
}

# 12.3.3 - Cryptographic cipher suites and protocols in use are documented and reviewed at least once every
# 12 months (required since 31 March 2025). The requirement names three elements; each is read here:
#   an up-to-date inventory, with purpose and where used   input.pqc.crypto_inventory: a non-empty list whose
#                                                           rows each state asset (where used), algorithm and
#                                                           usage (purpose), and input.pqc.inventory.reviewed_date
#                                                           not more than 12 months before input.pqc.assessment_date
#   active monitoring of industry trends on viability      input.pci.cryptography_review.industry_trends_monitored
#   a documented plan to respond to anticipated changes    input.pqc.inventory.migration_plan_exists
#   in cryptographic vulnerabilities
# The inventory, its dates and the plan are the evidence the PQC readiness module (pqc.main) reads, so one
# cryptographic inventory serves both reports. Fail closed: an absent, empty or malformed inventory, a missing
# or unparseable date, a review older than 12 months or dated after the assessment, and anything but the
# boolean true on the two attested facts all fail the check. The policy never reads the clock.
# Verified against PCI DSS v4.0.1 (June 2024), Requirements and Testing Procedures, requirement 12.3.3.
cryptographic_suites_reviewed if {
	_crypto_inventory_listed(input.pqc.crypto_inventory)
	_reviewed_within_12_months(input.pqc.inventory.reviewed_date, input.pqc.assessment_date)
	input.pqc.inventory.migration_plan_exists == true
	input.pci.cryptography_review.industry_trends_monitored == true
}

# A cryptographic inventory that can be read: a non-empty array whose every row names the asset, the
# algorithm and the usage.
_crypto_inventory_listed(rows) if {
	is_array(rows)
	count(rows) > 0
	every row in rows {
		_nonblank(row.asset)
		_nonblank(row.algorithm)
		_nonblank(row.usage)
	}
}

_nonblank(v) if {
	is_string(v)
	trim_space(v) != ""
}

_is_date(v) if {
	is_string(v)
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`, v)
	time.parse_ns("2006-01-02", v) > 0
}

# The review is dated on or before the assessment and not more than 12 calendar months before it.
_reviewed_within_12_months(reviewed, assessed) if {
	_is_date(reviewed)
	_is_date(assessed)
	r := time.parse_ns("2006-01-02", reviewed)
	a := time.parse_ns("2006-01-02", assessed)
	r <= a
	time.add_date(r, 0, 12, 0) >= a
}

# 12.3.4 - Hardware and software technologies reviewed annually
technology_review if {
	input.pci.technology_review.hardware.annual == true
	input.pci.technology_review.software.annual == true
	input.pci.technology_review.end_of_life.identified == true
	input.pci.technology_review.end_of_life.plan.documented == true
}

# =================================================================
# 12.4 - PCI DSS compliance is managed
# =================================================================

# 12.4.1 (executive responsibility and charter) and 12.4.2 / 12.4.2.1 (reviews at least once every three months)
# are additional requirements for service providers only: a merchant (input.pci.entity.service_provider == false)
# passes; an absent entity type fails closed (validation 2026-12-25).
pci_compliance_management if input.pci.entity.service_provider == false

pci_compliance_management if {
	input.pci.entity.service_provider == true
	input.pci.compliance_management.executive_responsibility.established == true
	input.pci.compliance_management.charter.defined == true
	input.pci.compliance_management.quarterly_review.performed == true
	input.pci.compliance_management.review.operational_security_controls == true
	input.pci.compliance_management.review.failures_reviewed == true
}

# Roles and responsibilities for PCI DSS activities
pci_responsibilities_assigned if {
	input.pci.responsibilities.all_activities.assigned == true
	input.pci.responsibilities.documented == true
	input.pci.responsibilities.communicated == true
}

# =================================================================
# 12.5 - PCI DSS scope is documented and validated
# =================================================================

pci_scope_documented if {
	input.pci.scope.cde.documented == true
	input.pci.scope.all_system_components.identified == true
	input.pci.scope.connected_systems.identified == true
	input.pci.scope.network_diagrams.current == true
	input.pci.scope.data_flow_diagrams.current == true
	input.pci.scope.validation.annual == true
	input.pci.scope.validation.after_significant_changes == true
}

# 12.5.2.1 (service providers only): scope confirmed at least once every six months and after a significant change
# to the organizational structure.
service_provider_scope_semiannual if input.pci.entity.service_provider == false

service_provider_scope_semiannual if {
	input.pci.entity.service_provider == true
	input.pci.scope.validation.every_six_months == true
	input.pci.scope.validation.after_organizational_changes == true
}

# PAN stored, processed, or transmitted — locations identified
pan_data_locations if {
	input.pci.pan_locations.all_identified == true
	input.pci.pan_locations.storage.verified_limited == true
	input.pci.pan_locations.review.annual == true
}

# =================================================================
# 12.6 - Security awareness education implemented
# =================================================================

security_awareness_program if {
	input.pci.security_awareness.program.implemented == true
	input.pci.security_awareness.new_hires.training_upon_hire == true
	input.pci.security_awareness.frequency.at_least_annually == true
	input.pci.security_awareness.topics.security_policies == true
	input.pci.security_awareness.topics.phishing == true
	input.pci.security_awareness.topics.cardholder_data_handling == true
	input.pci.security_awareness.completion.tracked == true
	input.pci.security_awareness.acknowledgment.required == true
}

# Specific training for personnel in high-risk roles
targeted_security_training if {
	input.pci.targeted_training.high_risk_roles.identified == true
	input.pci.targeted_training.additional_training.provided == true
	input.pci.targeted_training.completion.tracked == true
}

# =================================================================
# 12.7 - Personnel screened to minimize risks of insider attacks
# =================================================================

personnel_screening if {
	input.pci.personnel_screening.background_checks.conducted == true
	input.pci.personnel_screening.before_access.to_cde == true
	input.pci.personnel_screening.local_laws.complied_with == true
}

# =================================================================
# 12.8 - Risk posed by third parties managed
# =================================================================

third_party_risk_management if {
	input.pci.third_party.inventory.maintained == true
	input.pci.third_party.inventory.pci_impact.documented == true
	input.pci.third_party.due_diligence.conducted == true
	input.pci.third_party.agreements.include_pci_compliance == true
	input.pci.third_party.agreements.security_requirements == true
	input.pci.third_party.monitoring.program == true
	input.pci.third_party.compliance_status.tracked == true
}

# Third parties acknowledge their responsibility for PCI DSS security
third_party_acknowledgment if {
	input.pci.third_party.acknowledgment.pci_compliance_responsibility == true
	input.pci.third_party.acknowledgment.documented == true
}

# 12.8.1 list of TPSPs, 12.8.4 their compliance status monitored at least annually, 12.8.5 which requirements
# each TPSP and the entity manage. These apply to every entity that uses TPSPs (this check was labelled 12.9).
tpsp_accountability if {
	input.pci.tpsp.list.maintained == true
	input.pci.tpsp.compliance.pci_dss_compliant == true
	input.pci.tpsp.responsibilities.documented == true
	input.pci.tpsp.aoc.obtained == true
}

# =================================================================
# 12.9 - Third-party service providers support their customers' PCI DSS compliance (service providers only)
# =================================================================

# 12.9.1 written acknowledgment to customers of responsibility for the account data the TPSP handles; 12.9.2
# information supporting customers' 12.8.4 and 12.8.5 requests. A merchant passes.
tpsp_customer_support if input.pci.entity.service_provider == false

tpsp_customer_support if {
	input.pci.entity.service_provider == true
	input.pci.tpsp_customer_support.written_acknowledgment_to_customers == true
	input.pci.tpsp_customer_support.information_provided_on_request == true
}

# =================================================================
# 12.10 - Suspected and confirmed security incidents responded to immediately
# =================================================================

incident_response_plan if {
	input.pci.incident_response.plan.documented == true
	input.pci.incident_response.plan.approved == true
	input.pci.incident_response.plan.tested.annual == true
	input.pci.incident_response.roles.designated == true
	input.pci.incident_response.training.conducted == true
	input.pci.incident_response.monitoring.for_alerts == true
	input.pci.incident_response.alerts.addressed_timely == true
}

# Incident response procedures cover all required scenarios
incident_response_scope if {
	input.pci.incident_response.scenarios.chd_compromise == true
	input.pci.incident_response.scenarios.system_compromise == true
	input.pci.incident_response.scenarios.phishing_attack == true
	input.pci.incident_response.scenarios.insider_threat == true
	input.pci.incident_response.scenarios.ransomware == true
}

# Communication plan
incident_response_communication if {
	input.pci.incident_response.communication.card_brands.notification_procedures == true
	input.pci.incident_response.communication.acquirer.notification_procedures == true
	input.pci.incident_response.communication.legal.counsel_included == true
	input.pci.incident_response.communication.pr.procedures_defined == true
}

# Forensic readiness
forensic_readiness if {
	input.pci.forensic_readiness.evidence_preservation.procedures == true
	input.pci.forensic_readiness.forensic_firm.on_retainer == true
	input.pci.forensic_readiness.chain_of_custody.procedures == true
}

# Every control referenced by the score, findings and roll-up has a default so a failing
# control reports false instead of making the whole score/findings undefined.
default information_security_policy := false

default security_roles_defined := false

default acceptable_use_policy := false

default risk_management_program := false

default targeted_risk_analysis := false

default technology_review := false

default cryptographic_suites_reviewed := false

default pci_compliance_management := false

default pci_responsibilities_assigned := false

default pci_scope_documented := false

default pan_data_locations := false

default security_awareness_program := false

default targeted_security_training := false

default personnel_screening := false

default third_party_risk_management := false

default third_party_acknowledgment := false

default tpsp_accountability := false

default tpsp_customer_support := false

default service_provider_scope_semiannual := false

default incident_response_plan := false

default incident_response_scope := false

default incident_response_communication := false

default forensic_readiness := false

default pci_requirement_12_compliant := false

# =================================================================
# Scoring
# =================================================================

pci_requirement_12_compliant if {
	information_security_policy
	security_roles_defined
	acceptable_use_policy
	risk_management_program
	targeted_risk_analysis
	cryptographic_suites_reviewed
	technology_review
	pci_compliance_management
	pci_responsibilities_assigned
	pci_scope_documented
	service_provider_scope_semiannual
	pan_data_locations
	security_awareness_program
	targeted_security_training
	personnel_screening
	third_party_risk_management
	third_party_acknowledgment
	tpsp_accountability
	tpsp_customer_support
	incident_response_plan
	incident_response_scope
	incident_response_communication
	forensic_readiness
}

default pci_requirement_12_score := 0

default pci_requirement_12_findings := {}

pci_requirement_12_score := score if {
	controls := [
		information_security_policy,
		security_roles_defined,
		acceptable_use_policy,
		risk_management_program,
		targeted_risk_analysis,
		cryptographic_suites_reviewed,
		technology_review,
		pci_compliance_management,
		pci_responsibilities_assigned,
		pci_scope_documented,
		service_provider_scope_semiannual,
		pan_data_locations,
		security_awareness_program,
		targeted_security_training,
		personnel_screening,
		third_party_risk_management,
		third_party_acknowledgment,
		tpsp_accountability,
		tpsp_customer_support,
		incident_response_plan,
		incident_response_scope,
		incident_response_communication,
		forensic_readiness,
	]
	passed := count([c | some c in controls; c == true])
	total := count(controls)
	score := (passed / total) * 100
}

pci_requirement_12_findings := {
	"requirement_12_1": {
		"information_security_policy": information_security_policy,
		"security_roles_defined": security_roles_defined,
	},
	"requirement_12_2": {"acceptable_use_policy": acceptable_use_policy},
	"requirement_12_3": {
		"risk_management": risk_management_program,
		"targeted_risk_analysis": targeted_risk_analysis,
		"cryptographic_suites_reviewed": cryptographic_suites_reviewed,
		"technology_review": technology_review,
	},
	"requirement_12_4": {
		"pci_compliance_management": pci_compliance_management,
		"responsibilities_assigned": pci_responsibilities_assigned,
	},
	"requirement_12_5": {
		"scope_documented": pci_scope_documented,
		"service_provider_scope_semiannual": service_provider_scope_semiannual,
		"pan_locations": pan_data_locations,
	},
	"requirement_12_6": {
		"awareness_program": security_awareness_program,
		"targeted_training": targeted_security_training,
	},
	"requirement_12_7": {"personnel_screening": personnel_screening},
	"requirement_12_8_9": {
		"third_party_risk": third_party_risk_management,
		"third_party_acknowledgment": third_party_acknowledgment,
		"tpsp_accountability": tpsp_accountability,
		"tpsp_customer_support_12_9": tpsp_customer_support,
	},
	"requirement_12_10": {
		"incident_response_plan": incident_response_plan,
		"incident_scope": incident_response_scope,
		"communication_plan": incident_response_communication,
		"forensic_readiness": forensic_readiness,
	},
	"overall_score": pci_requirement_12_score,
	"overall_compliant": pci_requirement_12_compliant,
}

# BEGIN evidence_spec (generated by scripts/gen_pci_dss_evidence_spec.py; do not edit by hand)
# The facts each check that gates pci_requirement_12_compliant reads, for pci_dss.main: a failing check is
# "evidence missing" when no alternative holds a present, non-compliant fact and some fact is absent or of
# the wrong type. Term tests are described in the generator's docstring.
evidence_spec := {
	"information_security_policy": {
		"passed": information_security_policy,
		"alternatives": [
			[["pci.security_policy.documented", "true"], ["pci.security_policy.approved_by_management", "true"], ["pci.security_policy.published", "true"], ["pci.security_policy.communicated_to_all_users", "true"], ["pci.security_policy.reviewed_annually", "true"], ["pci.security_policy.updated_when_environment_changes", "true"]],
		],
	},
	"security_roles_defined": {
		"passed": security_roles_defined,
		"alternatives": [
			[["pci.security_roles.ciso_or_equivalent.assigned", "true"], ["pci.security_roles.responsibilities.documented", "true"], ["pci.security_roles.accountability.established", "true"], ["pci.security_roles.executive_management.accountability", "true"]],
		],
	},
	"acceptable_use_policy": {
		"passed": acceptable_use_policy,
		"alternatives": [
			[["pci.aup.documented", "true"], ["pci.aup.approved", "true"], ["pci.aup.explicit_approval_required", "true"], ["pci.aup.covers.technologies", "true"], ["pci.aup.covers.cardholder_data", "true"], ["pci.aup.covers.internet_usage", "true"], ["pci.aup.covers.removable_media", "true"]],
		],
	},
	"risk_management_program": {
		"passed": risk_management_program,
		"alternatives": [
			[["pci.risk_management.annual_risk_assessment.performed", "true"], ["pci.risk_management.methodology.documented", "true"], ["pci.risk_management.risk_register.maintained", "true"], ["pci.risk_management.treatment_plans.documented", "true"], ["pci.risk_management.management_review.conducted", "true"], ["pci.risk_management.threats_vulnerabilities.considered", "true"], ["pci.risk_management.residual_risk.accepted_by_management", "true"]],
		],
	},
	"targeted_risk_analysis": {
		"passed": targeted_risk_analysis,
		"alternatives": [
			[["pci.targeted_risk_analysis.performed", "true"], ["pci.targeted_risk_analysis.frequency.defined", "true"], ["pci.targeted_risk_analysis.documents.what_is_being_protected", "true"], ["pci.targeted_risk_analysis.documents.threat_actors", "true"], ["pci.targeted_risk_analysis.documents.likelihood_and_impact", "true"]],
		],
	},
	"cryptographic_suites_reviewed": {
		"passed": cryptographic_suites_reviewed,
		"alternatives": [
			[["pqc.crypto_inventory", "inventory"], ["pqc.inventory.reviewed_date", "date_within_12m", "pqc.assessment_date"], ["pqc.inventory.migration_plan_exists", "true"], ["pci.cryptography_review.industry_trends_monitored", "true"]],
		],
	},
	"technology_review": {
		"passed": technology_review,
		"alternatives": [
			[["pci.technology_review.hardware.annual", "true"], ["pci.technology_review.software.annual", "true"], ["pci.technology_review.end_of_life.identified", "true"], ["pci.technology_review.end_of_life.plan.documented", "true"]],
		],
	},
	"pci_compliance_management": {
		"passed": pci_compliance_management,
		"alternatives": [
			[["pci.entity.service_provider", "false"]],
			[["pci.entity.service_provider", "true"], ["pci.compliance_management.executive_responsibility.established", "true"], ["pci.compliance_management.charter.defined", "true"], ["pci.compliance_management.quarterly_review.performed", "true"], ["pci.compliance_management.review.operational_security_controls", "true"], ["pci.compliance_management.review.failures_reviewed", "true"]],
		],
	},
	"pci_responsibilities_assigned": {
		"passed": pci_responsibilities_assigned,
		"alternatives": [
			[["pci.responsibilities.all_activities.assigned", "true"], ["pci.responsibilities.documented", "true"], ["pci.responsibilities.communicated", "true"]],
		],
	},
	"pci_scope_documented": {
		"passed": pci_scope_documented,
		"alternatives": [
			[["pci.scope.cde.documented", "true"], ["pci.scope.all_system_components.identified", "true"], ["pci.scope.connected_systems.identified", "true"], ["pci.scope.network_diagrams.current", "true"], ["pci.scope.data_flow_diagrams.current", "true"], ["pci.scope.validation.annual", "true"], ["pci.scope.validation.after_significant_changes", "true"]],
		],
	},
	"service_provider_scope_semiannual": {
		"passed": service_provider_scope_semiannual,
		"alternatives": [
			[["pci.entity.service_provider", "false"]],
			[["pci.entity.service_provider", "true"], ["pci.scope.validation.every_six_months", "true"], ["pci.scope.validation.after_organizational_changes", "true"]],
		],
	},
	"pan_data_locations": {
		"passed": pan_data_locations,
		"alternatives": [
			[["pci.pan_locations.all_identified", "true"], ["pci.pan_locations.storage.verified_limited", "true"], ["pci.pan_locations.review.annual", "true"]],
		],
	},
	"security_awareness_program": {
		"passed": security_awareness_program,
		"alternatives": [
			[["pci.security_awareness.program.implemented", "true"], ["pci.security_awareness.new_hires.training_upon_hire", "true"], ["pci.security_awareness.frequency.at_least_annually", "true"], ["pci.security_awareness.topics.security_policies", "true"], ["pci.security_awareness.topics.phishing", "true"], ["pci.security_awareness.topics.cardholder_data_handling", "true"], ["pci.security_awareness.completion.tracked", "true"], ["pci.security_awareness.acknowledgment.required", "true"]],
		],
	},
	"targeted_security_training": {
		"passed": targeted_security_training,
		"alternatives": [
			[["pci.targeted_training.high_risk_roles.identified", "true"], ["pci.targeted_training.additional_training.provided", "true"], ["pci.targeted_training.completion.tracked", "true"]],
		],
	},
	"personnel_screening": {
		"passed": personnel_screening,
		"alternatives": [
			[["pci.personnel_screening.background_checks.conducted", "true"], ["pci.personnel_screening.before_access.to_cde", "true"], ["pci.personnel_screening.local_laws.complied_with", "true"]],
		],
	},
	"third_party_risk_management": {
		"passed": third_party_risk_management,
		"alternatives": [
			[["pci.third_party.inventory.maintained", "true"], ["pci.third_party.inventory.pci_impact.documented", "true"], ["pci.third_party.due_diligence.conducted", "true"], ["pci.third_party.agreements.include_pci_compliance", "true"], ["pci.third_party.agreements.security_requirements", "true"], ["pci.third_party.monitoring.program", "true"], ["pci.third_party.compliance_status.tracked", "true"]],
		],
	},
	"third_party_acknowledgment": {
		"passed": third_party_acknowledgment,
		"alternatives": [
			[["pci.third_party.acknowledgment.pci_compliance_responsibility", "true"], ["pci.third_party.acknowledgment.documented", "true"]],
		],
	},
	"tpsp_accountability": {
		"passed": tpsp_accountability,
		"alternatives": [
			[["pci.tpsp.list.maintained", "true"], ["pci.tpsp.compliance.pci_dss_compliant", "true"], ["pci.tpsp.responsibilities.documented", "true"], ["pci.tpsp.aoc.obtained", "true"]],
		],
	},
	"tpsp_customer_support": {
		"passed": tpsp_customer_support,
		"alternatives": [
			[["pci.entity.service_provider", "false"]],
			[["pci.entity.service_provider", "true"], ["pci.tpsp_customer_support.written_acknowledgment_to_customers", "true"], ["pci.tpsp_customer_support.information_provided_on_request", "true"]],
		],
	},
	"incident_response_plan": {
		"passed": incident_response_plan,
		"alternatives": [
			[["pci.incident_response.plan.documented", "true"], ["pci.incident_response.plan.approved", "true"], ["pci.incident_response.plan.tested.annual", "true"], ["pci.incident_response.roles.designated", "true"], ["pci.incident_response.training.conducted", "true"], ["pci.incident_response.monitoring.for_alerts", "true"], ["pci.incident_response.alerts.addressed_timely", "true"]],
		],
	},
	"incident_response_scope": {
		"passed": incident_response_scope,
		"alternatives": [
			[["pci.incident_response.scenarios.chd_compromise", "true"], ["pci.incident_response.scenarios.system_compromise", "true"], ["pci.incident_response.scenarios.phishing_attack", "true"], ["pci.incident_response.scenarios.insider_threat", "true"], ["pci.incident_response.scenarios.ransomware", "true"]],
		],
	},
	"incident_response_communication": {
		"passed": incident_response_communication,
		"alternatives": [
			[["pci.incident_response.communication.card_brands.notification_procedures", "true"], ["pci.incident_response.communication.acquirer.notification_procedures", "true"], ["pci.incident_response.communication.legal.counsel_included", "true"], ["pci.incident_response.communication.pr.procedures_defined", "true"]],
		],
	},
	"forensic_readiness": {
		"passed": forensic_readiness,
		"alternatives": [
			[["pci.forensic_readiness.evidence_preservation.procedures", "true"], ["pci.forensic_readiness.forensic_firm.on_retainer", "true"], ["pci.forensic_readiness.chain_of_custody.procedures", "true"]],
		],
	},
}

# END evidence_spec
