# CIS Microsoft 365 Foundations Benchmark — Section 3 (Microsoft Purview)
#
# Evaluates the facts emitted by aac.m365.m365_purview_facts.

# METADATA
# title: "CIS Microsoft 365 Foundations Benchmark — Section 3 (Microsoft Purview) (deprecated: ids are not the benchmark's)"
# custom:
#   deprecated: true
#   superseded_by: cis_m365_v7.main
#   class: security
#   framework: cis_saas
#   source: cis
#   domains: [saas, m365]
#   coverage:
#     checks: 16
#     cited: 6
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package cis_m365.purview

# DEPRECATED (validation 2026-12-25, decision 3): the control ids and titles in this module are the module's own and
# do not follow the published benchmark, so they cannot be matched to it. Kept, unchanged in its ids, so that
# existing callers keep working. Replacement: benchmarks/cis/saas/m365_v7/ (CIS Microsoft 365 Foundations Benchmark v7.0.0).
# Still called from the compliance repo (examples, docs or deployment), so it stays in the OSCAL export for now.

import rego.v1

default compliant := false

control_implemented(control_id) if {
	input.controls_by_id[control_id] == "Implemented"
}

# why audit_log_accessible, when it is not the boolean true, did not count: "" for the boolean false
default _audit_log_collected := false

_audit_log_collected if input.audit_log_accessible != null

_audit_log_problem := "" if {
	input.audit_log_accessible == false
} else := sprintf(" [evidence invalid: audit_log_accessible is not a boolean (got %s)]", [type_name(input.audit_log_accessible)]) if {
	_audit_log_collected
} else := " [evidence missing: audit_log_accessible not collected]"

# 3.1.1 — unified audit log enabled
violation_3_1_1 contains msg if {
	not control_implemented("UnifiedAuditLogEnabled")
	msg := "CIS 3.1.1: unified audit log not enabled; security events aren't being captured tenant-wide"
}

# Cross-reference: if the audit log isn't accessible via Graph,
# something more fundamental is wrong (or the app reg lacks scope).
# Only the boolean true passes. Boolean false keeps the plain finding; a missing or non-boolean value says why
# it did not count (same rule as exchange_validation.rego).
violation_3_1_1 contains msg if {
	not input.audit_log_accessible == true
	msg := sprintf("CIS 3.1.1: audit log endpoint not reachable; verify app registration scope and unified audit log state%s", [_audit_log_problem])
}

# 3.1.2 — audit log retention >= 1 year
violation_3_1_2 contains msg if {
	not control_implemented("AuditLogRetention")
	msg := "CIS 3.1.2: audit log retention < 1 year (Microsoft default 90 days for non-E5); enable extended retention"
}

# 3.2.1 — alerts for malicious emails
violation_3_2_1 contains msg if {
	not control_implemented("AlertsForMaliciousEmails")
	msg := "CIS 3.2.1: malicious-email alert policy not implemented"
}

# 3.3.1 — DLP policy exists
violation_3_3_1 contains msg if {
	not control_implemented("DLPPolicy")
	msg := "CIS 3.3.1: no Data Loss Prevention policy detected; sensitive data exfiltration is unmanaged"
}

# 3.4.1 — Customer Key (or equivalent BYOK) — Implemented expected for E5
violation_3_4_1 contains msg if {
	not control_implemented("CustomerKeyEncryption")
	msg := "CIS 3.4.1: Customer Key (BYOK) not implemented; tenant data is encrypted with Microsoft-managed keys only"
}

# 3.5.1 — Insider Risk policy active
violation_3_5_1 contains msg if {
	not control_implemented("InsiderRiskPolicy")
	msg := "CIS 3.5.1: Insider Risk Management policy not active"
}

# Cross-cutting evidence: eDiscovery presence shows Purview is in
# active use. Absence alone isn't a violation but worth surfacing
# as a soft signal so operators know if their Purview footprint
# is empty.
violation_evidence_purview_inactive contains msg if {
	input.ediscovery_cases_count == 0
	msg := "Purview inactive evidence: no eDiscovery cases configured; tenant may not be actively using Purview governance"
}

# the count that is absent or not a number is surfaced in the same soft list, never read as "cases exist"
violation_evidence_purview_inactive contains msg if {
	not is_number(object.get(input, "ediscovery_cases_count", null))
	msg := "Purview inactive evidence: evidence missing — ediscovery_cases_count is not a number"
}

violations contains v if some v in violation_3_1_1
violations contains v if some v in violation_3_1_2
violations contains v if some v in violation_3_2_1
violations contains v if some v in violation_3_3_1
violations contains v if some v in violation_3_4_1
violations contains v if some v in violation_3_5_1

# Soft evidence is in its own list — the customer can choose
# whether to treat it as a violation for their purposes.
soft_findings contains s if some s in violation_evidence_purview_inactive

compliant if count(violations) == 0

compliance_report := {
	"section": "3",
	"name": "Microsoft Purview",
	"controls_evaluated": 6,
	"violations": violations,
	"soft_findings": soft_findings,
	"violation_count": count(violations),
	"compliant": compliant,
}
