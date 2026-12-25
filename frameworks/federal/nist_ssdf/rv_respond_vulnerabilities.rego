# METADATA
# title: "NIST SSDF (SP 800-218 v1.1) — Practice Group: Respond to Vulnerabilities (RV)"
# custom:
#   class: compliance
#   framework: nist_ssdf
#   source: nist
#   domains: [us-federal, secure-development]
#   coverage:
#     checks: 9
#     cited: 9
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package nist_ssdf.rv

# NIST SSDF (SP 800-218 v1.1) — Practice Group: Respond to Vulnerabilities (RV)
#
# Identifies residual vulnerabilities in releases and responds appropriately to
# prevent similar ones in the future.
#
# Input contract (vulnerability-management posture — booleans):
#   input.vulnerability_management.monitoring_enabled
#   input.vulnerability_management.code_reviewed_for_vulnerabilities   (RV.1.2)
#   input.vulnerability_management.disclosure_program                 (RV.1.3, with response_process)
#   input.vulnerability_management.response_process                   (RV.1.3)
#   input.vulnerability_management.triage_process
#   input.vulnerability_management.remediation_sla_defined
#   input.vulnerability_management.root_cause_analysis
#   input.vulnerability_management.root_cause_trend_analysis
#   input.vulnerability_management.systemic_review
#   input.vulnerability_management.process_improvement
#
# OPA endpoint: POST /v1/data/nist_ssdf/rv/compliance_report

import rego.v1

default compliant := false

# One check per SP 800-218 task (1:1 with the standard's task IDs).
controls_evaluated := 9

# ── RV.1  Identify and Confirm Vulnerabilities on an Ongoing Basis ─────────────

violations contains msg if {
	not input.vulnerability_management.monitoring_enabled == true
	msg := "RV.1.1: Ongoing monitoring for vulnerabilities in releases/components is not enabled"
}

# SP 800-218 v1.1 RV.1.2: "Review, analyze, and/or test the software's code to identify or confirm the presence of
# previously undetected vulnerabilities."
violations contains msg if {
	not input.vulnerability_management.code_reviewed_for_vulnerabilities == true
	msg := "RV.1.2: The software's code is not reviewed, analyzed or tested to identify or confirm previously undetected vulnerabilities (input.vulnerability_management.code_reviewed_for_vulnerabilities)"
}

# RV.1.3: "Have a policy that addresses vulnerability disclosure and remediation, and implement the roles,
# responsibilities, and processes needed to support that policy." Both the disclosure program and the remediation
# (response) process are required.
violations contains msg if {
	not input.vulnerability_management.disclosure_program == true
	msg := "RV.1.3: No vulnerability disclosure policy and program are in place (input.vulnerability_management.disclosure_program)"
}

violations contains msg if {
	input.vulnerability_management.disclosure_program == true
	not input.vulnerability_management.response_process == true
	msg := "RV.1.3: The vulnerability disclosure policy has no remediation roles, responsibilities and process implemented (input.vulnerability_management.response_process)"
}

# ── RV.2  Assess, Prioritize, and Remediate Vulnerabilities ───────────────────

violations contains msg if {
	not input.vulnerability_management.triage_process == true
	msg := "RV.2.1: Vulnerabilities are not analyzed and prioritized (triage/severity)"
}

violations contains msg if {
	not input.vulnerability_management.remediation_sla_defined == true
	msg := "RV.2.2: Remediation SLAs/timelines are not defined for confirmed vulnerabilities"
}

# ── RV.3  Analyze Vulnerabilities to Identify Root Causes ──────────────────────

violations contains msg if {
	not input.vulnerability_management.root_cause_analysis == true
	msg := "RV.3.1: Root-cause analysis is not performed for identified vulnerabilities"
}

violations contains msg if {
	not input.vulnerability_management.root_cause_trend_analysis == true
	msg := "RV.3.2: Root causes are not analyzed over time to identify patterns/systemic weaknesses"
}

violations contains msg if {
	not input.vulnerability_management.systemic_review == true
	msg := "RV.3.3: Codebase is not reviewed for other instances of the same class of vulnerability"
}

violations contains msg if {
	not input.vulnerability_management.process_improvement == true
	msg := "RV.3.4: SDLC is not reviewed/updated to prevent recurrence of root causes"
}

# ── Aggregate ─────────────────────────────────────────────────────────────────

compliant if {
	count(violations) == 0
}

compliance_report := {
	"practice_group": "RV — Respond to Vulnerabilities",
	"controls_evaluated": controls_evaluated,
	"violations": violations,
	"violation_count": count(violations),
	"compliant": compliant,
}
