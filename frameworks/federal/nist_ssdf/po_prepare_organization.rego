# METADATA
# title: "NIST SSDF (SP 800-218 v1.1) — Practice Group: Prepare the Organization (PO)"
# custom:
#   class: compliance
#   framework: nist_ssdf
#   source: nist
#   domains: [us-federal, secure-development]
#   coverage:
#     checks: 13
#     cited: 13
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package nist_ssdf.po

# NIST SSDF (SP 800-218 v1.1) — Practice Group: Prepare the Organization (PO)
#
# Ensures the organization's people, processes, and technology are prepared to
# perform secure software development at the organization level.
#
# Input contract (organizational + toolchain posture — booleans unless noted):
#   input.organization.security_requirements_defined
#   input.organization.third_party_requirements_communicated
#   input.organization.requirements_maintained
#   input.organization.roles_defined
#   input.organization.role_training_provided
#   input.organization.management_commitment
#   input.organization.security_criteria_defined
#   input.toolchain.specified
#   input.toolchain.tools_securely_operated   (PO.3.2; toolchain.security_integrated is no longer read)
#   input.toolchain.artifacts_collected
#   input.toolchain.security_check_data_collected
#   input.environments.separated
#   input.environments.endpoints_secured
#
# OPA endpoint: POST /v1/data/nist_ssdf/po/compliance_report

import rego.v1

default compliant := false

controls_evaluated := 13

# ── PO.1  Define Security Requirements for Software Development ────────────────

violations contains msg if {
	not input.organization.security_requirements_defined == true
	msg := "PO.1.1: Security requirements for the organization's software development infrastructures and processes are not identified and documented (input.organization.security_requirements_defined)"
}

# SP 800-218 v1.1 PO.1.2: "Identify and document all security requirements for organization-developed software to
# meet, and maintain the requirements over time."
violations contains msg if {
	not input.organization.requirements_maintained == true
	msg := "PO.1.2: Security requirements for organization-developed software are not identified, documented and maintained over time (input.organization.requirements_maintained)"
}

# PO.1.3: "Communicate requirements to all third parties who will provide commercial software components to the
# organization for reuse by the organization's own software."
violations contains msg if {
	not input.organization.third_party_requirements_communicated == true
	msg := "PO.1.3: Security requirements are not communicated to the third parties that provide commercial software components (input.organization.third_party_requirements_communicated)"
}

# ── PO.2  Implement Roles and Responsibilities ────────────────────────────────

violations contains msg if {
	not input.organization.roles_defined == true
	msg := "PO.2.1: SDLC security roles and responsibilities are not defined for all personnel"
}

violations contains msg if {
	not input.organization.role_training_provided == true
	msg := "PO.2.2: Role-based secure-development training is not provided"
}

violations contains msg if {
	not input.organization.management_commitment == true
	msg := "PO.2.3: Management has not committed resources/support to secure development"
}

# ── PO.3  Implement Supporting Toolchains ─────────────────────────────────────

violations contains msg if {
	not input.toolchain.specified == true
	msg := "PO.3.1: A supporting toolchain for secure development is not specified"
}

violations contains msg if {
	not input.toolchain.tools_securely_operated == true
	msg := "PO.3.2: Recommended security practices are not followed to deploy, operate and maintain the tools and toolchains (input.toolchain.tools_securely_operated)"
}

violations contains msg if {
	not input.toolchain.artifacts_collected == true
	msg := "PO.3.3: Toolchain artifacts/evidence are not collected for auditability"
}

# ── PO.4  Define and Use Criteria for Software Security Checks ─────────────────

violations contains msg if {
	not input.organization.security_criteria_defined == true
	msg := "PO.4.1: Criteria for software security checks (gates) are not defined"
}

violations contains msg if {
	not input.toolchain.security_check_data_collected == true
	msg := "PO.4.2: Security-check data is not gathered/reviewed to inform decision-making"
}

# ── PO.5  Implement and Maintain Secure Environments ──────────────────────────

violations contains msg if {
	not input.environments.separated == true
	msg := "PO.5.1: Development, build, and production environments are not separated/isolated"
}

violations contains msg if {
	not input.environments.endpoints_secured == true
	msg := "PO.5.2: Developer endpoints and build environments are not hardened/secured"
}

# ── Aggregate ─────────────────────────────────────────────────────────────────

compliant if {
	count(violations) == 0
}

compliance_report := {
	"practice_group": "PO — Prepare the Organization",
	"controls_evaluated": controls_evaluated,
	"violations": violations,
	"violation_count": count(violations),
	"compliant": compliant,
}
