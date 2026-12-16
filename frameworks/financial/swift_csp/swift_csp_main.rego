# METADATA
# title: "SWIFT Customer Security Programme (CSP)"
# custom:
#   class: compliance
#   framework: swift_csp
#   source: swift
#   domains: [financial, banking]
#   coverage:
#     checks: 103
#     cited: 32
#     expected: 32
#     found: 32
#     scope: directory
#     density: full
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package swift_csp.main

import rego.v1

# SWIFT Customer Security Programme (CSP)
# Customer Security Controls Framework (CSCF) v2026, document dated 01 July 2025
# (attestations July to December 2026; v2027 exists and is not modelled here).
#
# Two reported v2026 changes are not reflected here and were not verified against the CSCF v2026 text: the scope
# wording of control 6.1 (the checks here read anti-malware on in-scope Windows systems) and a deepfake example
# under control 7.2 (the awareness checks here name phishing and social engineering; none names deepfakes).
#
# 32 controls: 26 mandatory, 6 advisory (document p.8). Control ids carry an "A" suffix when advisory.
# Which controls apply, and whether they are mandatory or advisory, depends on the architecture type
# (A1, A2, A3, A4 or B; document pp.18-24 and the summary table on p.28):
#   - A1, A2, A3 and A4 are separate types; "A" in the document names A1 to A4 together
#   - 1.5 applies to A4 only; 2.1, 2.10 apply to A1-A3; 6.3 to A1, A2 and A4 (A3 never)
#   - advisory for type B: 1.2, 1.3, 2.7; advisory for type A4: 6.2, 6.3; advisory for every type: 2.5A, 2.11A,
#     5.3A, 6.5A, 7.3A, 7.4A
# Per-type totals are DERIVED from that table (the document states only 32 / 26 / 6):
#   type  mandatory  advisory  not applicable
#   A1    25         6         1
#   A2    25         6         1
#   A3    24         6         2
#   A4    21         8         3
#   B     16         7         9
# The selector is input.user_type, one of "A1", "A2", "A3", "A4", "B" (trimmed, case-insensitive). Missing, not a string or
# unknown is a finding, never compliant, and the widest scope is assessed: all 32 controls, each at its
# strictest status (26 mandatory, 6 advisory, none not applicable).
#
# Mandatory controls decide `compliant`. Advisory controls are reported separately and never counted as passed
# when their evidence is absent: a missing fact is an advisory finding and the control a failed advisory control.
# `control_results` has one row per control in document order; passed + failed + not applicable = 32 always.
# A control is not applicable only when the type excludes it or the input says so explicitly
# (infrastructure.virtualised false for 1.3, outsourcing.swift_activities false for 2.8,
# database_integrity.in_scope false for 6.3, token_management.tokens.in_use false for 5.2); an absent flag is
# a finding. Components in scope that the document names (customer client connector, bridging servers,
# New HSM) are part of the facts for each control; a user of a customer client connector that attested as
# type B before attests as A4 (document p.6).
#
# Three security objectives (document p.8, Drawing 1):
#   1. Secure your environment   (principles 1, 2, 3: controls 1.x, 2.x, 3.x)
#   2. Know and limit access     (principles 4, 5: controls 4.x, 5.x)
#   3. Detect and respond        (principles 6, 7: controls 6.x, 7.x)
#
# OPA endpoint: POST http://<host>:8182/v1/data/swift_csp/main/compliance_report

default compliant := false

compliant if {
	count(mandatory_violations) == 0
}

# ── Architecture type ────────────────────────────────────────────────────────

_known_types := {"A1", "A2", "A3", "A4", "B"}

# The selected type, or "all" (widest scope) when the selector is missing, not a string or unknown.
default _arch := "all"

_arch := t if {
	raw := _fact(_root, ["user_type"])
	is_string(raw)
	t := upper(trim_space(raw))
	t in _known_types
}

# Control id -> architecture type -> "M" (mandatory) or "A" (advisory). A type that is absent does not apply.
_scope := {
	"1.1": {"A1": "M", "A2": "M", "A3": "M"},
	"1.2": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "A"},
	"1.3": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "A"},
	"1.4": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "M"},
	"1.5": {"A4": "M"},
	"2.1": {"A1": "M", "A2": "M", "A3": "M"},
	"2.2": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "M"},
	"2.3": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "M"},
	"2.4": {"A1": "M", "A2": "M", "A3": "M", "A4": "M"},
	"2.5A": {"A1": "A", "A2": "A", "A3": "A", "A4": "A"},
	"2.6": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "M"},
	"2.7": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "A"},
	"2.8": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "M"},
	"2.9": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "M"},
	"2.10": {"A1": "M", "A2": "M", "A3": "M"},
	"2.11A": {"A1": "A", "A2": "A", "A3": "A", "A4": "A", "B": "A"},
	"3.1": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "M"},
	"4.1": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "M"},
	"4.2": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "M"},
	"5.1": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "M"},
	"5.2": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "M"},
	"5.3A": {"A1": "A", "A2": "A", "A3": "A", "A4": "A", "B": "A"},
	"5.4": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "M"},
	"6.1": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "M"},
	"6.2": {"A1": "M", "A2": "M", "A3": "M", "A4": "A"},
	"6.3": {"A1": "M", "A2": "M", "A4": "A"},
	"6.4": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "M"},
	"6.5A": {"A1": "A", "A2": "A", "A3": "A", "A4": "A"},
	"7.1": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "M"},
	"7.2": {"A1": "M", "A2": "M", "A3": "M", "A4": "M", "B": "M"},
	"7.3A": {"A1": "A", "A2": "A", "A3": "A", "A4": "A", "B": "A"},
	"7.4A": {"A1": "A", "A2": "A", "A3": "A", "A4": "A", "B": "A"},
}

# The 32 control ids in document order.
control_ids := [
	"1.1", "1.2", "1.3", "1.4", "1.5",
	"2.1", "2.2", "2.3", "2.4", "2.5A", "2.6", "2.7", "2.8", "2.9", "2.10", "2.11A",
	"3.1",
	"4.1", "4.2",
	"5.1", "5.2", "5.3A", "5.4",
	"6.1", "6.2", "6.3", "6.4", "6.5A",
	"7.1", "7.2", "7.3A", "7.4A",
]

# "M", "A" or "none" (the type excludes the control) for a control under the assessed type.
_status_of(id) := _status_for(_scope[id]) if {
	_status_for(_scope[id])
} else := "none"

_status_for(by_type) := by_type[_arch] if _arch != "all"

_status_for(by_type) := _widest(by_type) if _arch == "all"

_widest(by_type) := "M" if {
	some v in by_type
	v == "M"
} else := "A"

# ── Findings ─────────────────────────────────────────────────────────────────
# One finding per unmet fact: {"id", "text", "note"} (kind "control"), or kind "advisory" for an advisory
# component of a mandatory control. The status tag (M or A) is added from the assessed type, so a control that
# is advisory for one type and mandatory for another is routed correctly.

# ── Objective 1: Secure Your Environment ─────────────────────────────────────

# 1.1 Swift Environment Protection (A1, A2, A3)
_findings contains {"id": "1.1", "kind": "control", "text": "Swift infrastructure not isolated in a secure zone separate from the general IT environment", "note": note} if {
	note := _unmet(_root, ["environment", "secure_zone", "defined"])
}

_findings contains {"id": "1.1", "kind": "control", "text": "Network segmentation not implemented between the secure zone and other networks", "note": note} if {
	note := _unmet(_root, ["environment", "secure_zone", "network_segmentation"])
}

# 1.2 Operating System Privileged Account Control (mandatory; advisory for B)
_findings contains {"id": "1.2", "kind": "control", "text": "Administrator-level OS accounts on in-scope systems not restricted to the minimum required", "note": note} if {
	note := _unmet(_root, ["os_security", "privileged_accounts", "restricted"])
}

_findings contains {"id": "1.2", "kind": "control", "text": "Administrator-level accounts used for day-to-day tasks instead of a least-privilege account", "note": note} if {
	note := _unmet(_root, ["os_security", "admin_accounts", "not_used_for_daily_tasks"])
}

# 1.3 Virtualisation or Cloud Platform Protection (mandatory; advisory for B). Not applicable when there is no
# virtualisation or cloud platform and no VM hosting an in-scope component; that must be stated.
_findings contains {"id": "1.3", "kind": "control", "text": "Virtualisation platform hosting in-scope components not hardened", "note": note} if {
	_fact(_root, ["infrastructure", "virtualised"]) == true
	note := _unmet(_root, ["infrastructure", "virtualisation", "host_hardened"])
}

_findings contains {"id": "1.3", "kind": "control", "text": "Swift-related VMs not isolated from other VMs on the shared platform", "note": note} if {
	_fact(_root, ["infrastructure", "virtualised"]) == true
	note := _unmet(_root, ["infrastructure", "virtualisation", "swift_vms_isolated"])
}

_findings contains {"id": "1.3", "kind": "control", "text": "applicability of virtualisation platform protection cannot be determined", "note": concat("", [" — ", p])} if {
	p := _problem(_root, ["infrastructure", "virtualised"])
}

# 1.4 Restriction of Internet Access
_findings contains {"id": "1.4", "kind": "control", "text": "Direct internet access from the secure zone and operator PCs not controlled", "note": note} if {
	note := _unmet(_root, ["network", "internet_access", "restricted_from_swift_zone"])
}

_findings contains {"id": "1.4", "kind": "control", "text": "Outbound internet traffic from the Swift environment not filtered", "note": note} if {
	note := _unmet(_root, ["network", "outbound_filtering", "enabled"])
}

# 1.5 Customer Environment Protection (A4 only)
_findings contains {"id": "1.5", "kind": "control", "text": "Customer connectivity infrastructure not isolated in a secure zone", "note": note} if {
	note := _unmet(_root, ["environment", "customer_zone", "defined"])
}

_findings contains {"id": "1.5", "kind": "control", "text": "Network segmentation not implemented between the customer secure zone and other networks", "note": note} if {
	note := _unmet(_root, ["environment", "customer_zone", "network_segmentation"])
}

# 2.1 Internal Data Flow Security (A1, A2, A3)
_findings contains {"id": "2.1", "kind": "control", "text": "Data flows between Swift-related components not protected for confidentiality", "note": note} if {
	note := _unmet(_root, ["data_security", "internal_flows", "encrypted"])
}

_findings contains {"id": "2.1", "kind": "control", "text": "Data flows between Swift-related components not protected for integrity and authentication", "note": note} if {
	note := _unmet(_root, ["data_security", "internal_flows", "integrity_authenticated"])
}

# 2.2 Security Updates
_findings contains {"id": "2.2", "kind": "control", "text": "In-scope hardware and software outside vendor support or missing mandatory updates", "note": note} if {
	note := _unmet(_root, ["patch_management", "swift_components", "current"])
}

_findings contains {"id": "2.2", "kind": "control", "text": "Security updates not applied within the user-defined timelines (default guideline: critical within one month, high within three)", "note": note} if {
	note := _unmet(_root, ["patch_management", "security_updates", "within_timelines"])
}

# 2.3 System Hardening
_findings contains {"id": "2.3", "kind": "control", "text": "Hardening baseline not applied to in-scope systems", "note": note} if {
	note := _unmet(_root, ["hardening", "swift_systems", "baseline_applied"])
}

_findings contains {"id": "2.3", "kind": "control", "text": "Unnecessary services, ports and programs not disabled on in-scope systems", "note": note} if {
	note := _unmet(_root, ["hardening", "unnecessary_services", "disabled"])
}

# 2.4 Back Office Data Flow Security (mandatory for A1, A2, A3, A4 since v2026; legacy direct flows stay advisory)
_findings contains {"id": "2.4", "kind": "control", "text": "Flows between back-office first hops, bridging servers and the secure zone not protected for confidentiality, integrity and authentication", "note": note} if {
	note := _unmet(_root, ["back_office", "data_flows", "encrypted"])
}

_findings contains {"id": "2.4", "kind": "control", "text": "Back-office data flows not inventoried", "note": note} if {
	note := _unmet(_root, ["environment", "data_flow", "documented"])
}

_findings contains {"id": "2.4", "kind": "advisory", "text": "Legacy direct flows between back-office first hops and bridging servers or the secure zone not protected (advisory until a later CSCF version)", "note": note} if {
	note := _unmet(_root, ["back_office", "legacy_direct_flows", "protected"])
}

# 2.5A External Transmission Data Protection (advisory)
_findings contains {"id": "2.5A", "kind": "control", "text": "Sensitive Swift data stored outside the secure zone not protected", "note": note} if {
	note := _unmet(_root, ["external_transmission", "data_outside_zone", "protected"])
}

_findings contains {"id": "2.5A", "kind": "control", "text": "Back-ups and extracts leaving the secure zone not encrypted in transit", "note": note} if {
	note := _unmet(_root, ["external_transmission", "backups", "encrypted_in_transit"])
}

# 2.6 Operator Session Confidentiality and Integrity
_findings contains {"id": "2.6", "kind": "control", "text": "Interactive operator sessions not protected by a cryptographic protocol", "note": note} if {
	note := _unmet(_root, ["sessions", "operator", "encrypted"])
}

# 2.7 Vulnerability Scanning (mandatory; advisory for B)
_findings contains {"id": "2.7", "kind": "control", "text": "Vulnerability scanning not performed at least annually or after a significant change", "note": note} if {
	note := _unmet(_root, ["vulnerability_scanning", "swift_zone", "annual_or_after_change"])
}

_findings contains {"id": "2.7", "kind": "control", "text": "Scan results not considered for resolving action", "note": note} if {
	note := _unmet(_root, ["vulnerability_scanning", "findings", "remediated_timely"])
}

# 2.8 Outsourced Critical Activity Protection. Not applicable when no critical activity is outsourced; that
# must be stated.
_findings contains {"id": "2.8", "kind": "control", "text": "Outsourced Swift service provider not confirmed as meeting the CSCF", "note": note} if {
	_fact(_root, ["outsourcing", "swift_activities"]) == true
	note := _unmet(_root, ["outsourcing", "service_provider", "cscf_compliant"])
}

_findings contains {"id": "2.8", "kind": "control", "text": "applicability of outsourced activity protection cannot be determined", "note": concat("", [" — ", p])} if {
	p := _problem(_root, ["outsourcing", "swift_activities"])
}

# 2.9 Transaction Business Controls
_findings contains {"id": "2.9", "kind": "control", "text": "Controls to detect, prevent or validate outbound transactions within normal business bounds not implemented", "note": note} if {
	note := _unmet(_root, ["environment", "transaction_business_controls", "implemented"])
}

# 2.10 Application Hardening (A1, A2, A3)
_findings contains {"id": "2.10", "kind": "control", "text": "Application hardening not applied to interfaces and connectors in the secure zone", "note": note} if {
	note := _unmet(_root, ["application_hardening", "applications", "hardened"])
}

_findings contains {"id": "2.10", "kind": "control", "text": "Messaging or communication interface in the secure zone is not Swift-compatible", "note": note} if {
	note := _unmet(_root, ["application_hardening", "interfaces", "swift_compatible"])
}

# 2.11A RMA Business Controls (advisory)
_findings contains {"id": "2.11A", "kind": "control", "text": "RMA controls restricting traffic to effective business counterparties not implemented", "note": note} if {
	note := _unmet(_root, ["rma", "business_controls", "implemented"])
}

# 3.1 Physical Security
_findings contains {"id": "3.1", "kind": "control", "text": "Physical access to hosting sites and sensitive equipment not restricted", "note": note} if {
	note := _unmet(_root, ["physical_security", "hardware", "access_restricted"])
}

_findings contains {"id": "3.1", "kind": "control", "text": "Removable equipment (tokens, back-up devices) not physically protected", "note": note} if {
	note := _unmet(_root, ["physical_security", "removable_equipment", "protected"])
}

# ── Objective 2: Know and Limit Access ───────────────────────────────────────

# 4.1 Password Policy
_findings contains {"id": "4.1", "kind": "control", "text": "Password policy covering length, complexity and validity not enforced on in-scope accounts", "note": note} if {
	note := _unmet(_root, ["authentication", "passwords", "strong_policy"])
}

_findings contains {"id": "4.1", "kind": "control", "text": "Account lock-out on failed login attempts not enforced", "note": note} if {
	note := _unmet(_root, ["authentication", "passwords", "lockout_on_failed_attempts"])
}

# 4.2 Multi-Factor Authentication
_findings contains {"id": "4.2", "kind": "control", "text": "Multi-factor authentication not required for privileged access to in-scope systems", "note": note} if {
	note := _unmet(_root, ["access_control", "privileged_access", "mfa"])
}

_findings contains {"id": "4.2", "kind": "control", "text": "Multi-factor authentication not required for interactive access to Swift-related components", "note": note} if {
	note := _unmet(_root, ["authentication", "mfa", "interactive_access"])
}

# 5.1 Logical Access Control
_findings contains {"id": "5.1", "kind": "control", "text": "Least privilege not enforced for operator accounts", "note": note} if {
	note := _unmet(_root, ["access_control", "swift_systems", "least_privilege"])
}

_findings contains {"id": "5.1", "kind": "control", "text": "Role-based, need-to-know access not implemented", "note": note} if {
	note := _unmet(_root, ["access_control", "swift_systems", "role_based"])
}

_findings contains {"id": "5.1", "kind": "control", "text": "Separation of duties not enforced for operator accounts", "note": note} if {
	note := _unmet(_root, ["access_control", "swift_systems", "separation_of_duties"])
}

_findings contains {"id": "5.1", "kind": "control", "text": "Periodic review of operator accounts and access rights not conducted", "note": note} if {
	note := _unmet(_root, ["access_control", "access_reviews", "periodic"])
}

# 5.2 Token Management. Applies when tokens are used; the input must say whether they are.
_findings contains {"id": "5.2", "kind": "control", "text": "Token assignment, distribution and revocation not managed and tracked", "note": note} if {
	_fact(_root, ["token_management", "tokens", "in_use"]) == true
	note := _unmet(_root, ["token_management", "tokens", "lifecycle_managed"])
}

_findings contains {"id": "5.2", "kind": "control", "text": "Tokens not stored securely when not in use", "note": note} if {
	_fact(_root, ["token_management", "tokens", "in_use"]) == true
	note := _unmet(_root, ["token_management", "tokens", "secure_storage"])
}

_findings contains {"id": "5.2", "kind": "control", "text": "applicability of token management cannot be determined", "note": concat("", [" — ", p])} if {
	p := _problem(_root, ["token_management", "tokens", "in_use"])
}

# 5.3A Staff Screening Process (advisory)
_findings contains {"id": "5.3A", "kind": "control", "text": "Staff operating the Swift infrastructure not screened at appointment and periodically", "note": note} if {
	note := _unmet(_root, ["staff_screening", "operators", "screened_periodically"])
}

# 5.4 Password Repository Protection
_findings contains {"id": "5.4", "kind": "control", "text": "Recorded passwords not held in a protected physical or logical repository", "note": note} if {
	note := _unmet(_root, ["credential_storage", "repository_protected"])
}

_findings contains {"id": "5.4", "kind": "control", "text": "Access to the password repository not restricted on a need-to-know basis", "note": note} if {
	note := _unmet(_root, ["credential_storage", "access_need_to_know"])
}

# ── Objective 3: Detect and Respond ──────────────────────────────────────────

# 6.1 Malware Protection
_findings contains {"id": "6.1", "kind": "control", "text": "Anti-malware not deployed on in-scope Windows systems", "note": note} if {
	note := _unmet(_root, ["malware_protection", "swift_systems", "antimalware_deployed"])
}

_findings contains {"id": "6.1", "kind": "control", "text": "Anti-malware signatures or engines not kept up to date", "note": note} if {
	note := _unmet(_root, ["malware_protection", "swift_systems", "signatures_current"])
}

# 6.2 Software Integrity (mandatory for A1, A2, A3; advisory for A4)
_findings contains {"id": "6.2", "kind": "control", "text": "Software integrity of Swift-related components not checked at regular intervals", "note": note} if {
	note := _unmet(_root, ["software_integrity", "swift_components", "verified"])
}

_findings contains {"id": "6.2", "kind": "control", "text": "Origin and integrity of software not verified at download and deployment", "note": note} if {
	note := _unmet(_root, ["software_integrity", "origin_verified"])
}

# 6.3 Database Integrity (mandatory for A1, A2; advisory for A4; never A3). Not applicable for A1 without a
# messaging interface or A4 without a connector database; that must be stated.
_findings contains {"id": "6.3", "kind": "control", "text": "Database integrity of transaction records not checked at regular intervals", "note": note} if {
	_fact(_root, ["database_integrity", "in_scope"]) == true
	note := _unmet(_root, ["database_integrity", "checks_regular"])
}

_findings contains {"id": "6.3", "kind": "control", "text": "applicability of database integrity cannot be determined", "note": concat("", [" — ", p])} if {
	p := _problem(_root, ["database_integrity", "in_scope"])
}

# 6.4 Logging and Monitoring
_findings contains {"id": "6.4", "kind": "control", "text": "Security events on in-scope components not captured in audit logs", "note": note} if {
	note := _unmet(_root, ["logging", "swift_systems", "all_events_captured"])
}

_findings contains {"id": "6.4", "kind": "control", "text": "Swift transaction activity not logged", "note": note} if {
	note := _unmet(_root, ["logging", "swift_transactions", "logged"])
}

_findings contains {"id": "6.4", "kind": "control", "text": "Interface and system audit logs not retained for 12 months (guideline) and protected from enterprise administrators", "note": note} if {
	note := _unmet(_root, ["logging", "retention", "interface_and_system_logs_12_months"])
}

_findings contains {"id": "6.4", "kind": "control", "text": "Operator PC, firewall and database audit logs not retained for 31 days (guideline minimum)", "note": note} if {
	note := _unmet(_root, ["logging", "retention", "operator_pc_firewall_database_logs_31_days"])
}

_findings contains {"id": "6.4", "kind": "control", "text": "Logs not reviewed (daily human review or automated monitoring with alerting)", "note": note} if {
	note := _unmet(_root, ["logging", "monitoring", "reviewed"])
}

# 6.5A Intrusion Detection (advisory)
_findings contains {"id": "6.5A", "kind": "control", "text": "Intrusion detection not implemented for network access to the Swift environment", "note": note} if {
	note := _unmet(_root, ["intrusion_detection", "network", "deployed"])
}

# 7.1 Cyber Incident Response Planning
_findings contains {"id": "7.1", "kind": "control", "text": "Cyber incident response plan covering the Swift environment not established", "note": note} if {
	note := _unmet(_root, ["incident_response", "plan", "swift_specific"])
}

_findings contains {"id": "7.1", "kind": "control", "text": "Incident response plan does not include notifying Swift", "note": note} if {
	note := _unmet(_root, ["incident_response", "plan", "swift_notification_included"])
}

_findings contains {"id": "7.1", "kind": "control", "text": "Process to notify Swift of a security incident and share threat information not established", "note": note} if {
	note := _unmet(_root, ["incident_response", "swift_notification", "process_exists"])
}

_findings contains {"id": "7.1", "kind": "control", "text": "Incident response plan not tested", "note": note} if {
	note := _unmet(_root, ["incident_response", "plan", "tested"])
}

# 7.2 Security Training and Awareness
_findings contains {"id": "7.2", "kind": "control", "text": "Annual security awareness not provided to all staff with access to Swift-related systems", "note": note} if {
	note := _unmet(_root, ["training", "swift_staff", "annual"])
}

_findings contains {"id": "7.2", "kind": "control", "text": "Awareness training does not cover phishing and social engineering", "note": note} if {
	note := _unmet(_root, ["training", "social_engineering", "included"])
}

# 7.3A Penetration Testing (advisory)
_findings contains {"id": "7.3A", "kind": "control", "text": "Penetration testing of the secure zone and Swift-related components not conducted regularly", "note": note} if {
	note := _unmet(_root, ["penetration_testing", "performed_regularly"])
}

# 7.4A Scenario-based Risk Assessment (advisory)
_findings contains {"id": "7.4A", "kind": "control", "text": "Scenario-based risk assessment not conducted regularly", "note": note} if {
	note := _unmet(_root, ["scenario_risk_assessment", "performed_regularly"])
}

# ── Routing by assessed status ───────────────────────────────────────────────

_tag("M") := "M"

_tag("A") := "A"

_message(f, tag) := sprintf("SWIFT CSP %s(%s): %s%s", [f.id, tag, f.text, f.note])

# Mandatory findings decide compliance: a control finding of a mandatory control under the assessed type.
violations contains msg if {
	some f in _findings
	f.kind == "control"
	_status_of(f.id) == "M"
	msg := _message(f, "M")
}

# The architecture type is itself evidence: without it the widest scope is assessed and the result is never compliant.
violations contains msg if {
	_arch == "all"
	msg := concat("", ["SWIFT CSP architecture type: ", _arch_problem, "; all 32 controls assessed at their strictest status"])
}

_arch_problem := "evidence missing: user_type not collected" if _fact(_root, ["user_type"]) == null

_arch_problem := sprintf("evidence invalid: user_type is not a string (got %s)", [type_name(_fact(_root, ["user_type"]))]) if {
	_fact(_root, ["user_type"]) != null
	not is_string(_fact(_root, ["user_type"]))
}

_arch_problem := "evidence invalid: user_type is not one of A1, A2, A3, A4, B" if is_string(_fact(_root, ["user_type"]))

advisory_violations contains msg if {
	some f in _findings
	f.kind == "control"
	_status_of(f.id) == "A"
	msg := _message(f, "A")
}

# An advisory component of a mandatory control (2.4 legacy flows) is tracked and does not fail the control.
advisory_violations contains msg if {
	some f in _findings
	f.kind == "advisory"
	_status_of(f.id) != "none"
	msg := _message(f, "A")
}

# Mandatory violations are the subset that block compliance
mandatory_violations := violations

# ── Per-control results ──────────────────────────────────────────────────────

# Controls that the input explicitly declares not applicable (a boolean false flag).
_declared_na contains "1.3" if _fact(_root, ["infrastructure", "virtualised"]) == false

_declared_na contains "2.8" if _fact(_root, ["outsourcing", "swift_activities"]) == false

_declared_na contains "5.2" if _fact(_root, ["token_management", "tokens", "in_use"]) == false

_declared_na contains "6.3" if _fact(_root, ["database_integrity", "in_scope"]) == false

_state(id, status, fs) := "not_applicable" if status == "none"

else := "not_applicable" if id in _declared_na

else := "fail" if count(fs) > 0

else := "pass"

_type_word("M") := "mandatory"

_type_word("A") := "advisory"

_type_word("none") := "none"

_row(id) := {
	"id": id,
	"type": _type_word(status),
	"status": _state(id, status, fs),
	"findings": fs,
} if {
	status := _status_of(id)
	fs := sort([_message(f, status) | some f in _findings; f.id == id; f.kind == "control"; status != "none"])
}

control_results := [_row(id) | some id in control_ids]

passed_controls := count([r | some r in control_results; r.status == "pass"])

failed_controls := count([r | some r in control_results; r.status == "fail"])

not_applicable_controls := count([r | some r in control_results; r.status == "not_applicable"])

mandatory_in_scope := count([r | some r in control_results; r.type == "mandatory"])

advisory_in_scope := count([r | some r in control_results; r.type == "advisory"])

mandatory_failed_controls := count([r | some r in control_results; r.type == "mandatory"; r.status == "fail"])

advisory_failed_controls := count([r | some r in control_results; r.type == "advisory"; r.status == "fail"])

# ── Compliance Report ────────────────────────────────────────────────────────

# Defaults — without these, an undefined input field makes the
# entire compliance_report object undefined (Rego v1 behavior).
default assessment_date := "unknown"

assessment_date := input.assessment_date

default entity_name := "unknown"

entity_name := input.entity_name

default next_attestation_due := "unknown"

next_attestation_due := input.next_attestation_due

default swift_bic := "unknown"

swift_bic := input.swift_bic

# The architecture type as assessed ("unknown" when the selector is missing or not valid).
default user_type := "unknown"

user_type := _arch if _arch != "all"

_objective(prefixes) := [v | some v in mandatory_violations; some p in prefixes; startswith(v, p)]

compliance_report := {
	"framework": "SWIFT Customer Security Programme (CSP)",
	"version": "CSCF v2026",
	"document_date": "2025-07-01",
	"entity_name": entity_name,
	"swift_bic": swift_bic,
	"user_type": user_type,
	"assessed_scope": _arch,
	"assessed_at": assessment_date,
	"next_attestation_due": next_attestation_due,
	"compliant": compliant,
	# Standard contract fields (mandatory + advisory rolled up into the
	# generic violations array so the universal report shape is satisfied).
	"violations": array.concat(sort([v | some v in mandatory_violations]), sort([v | some v in advisory_violations])),
	"violation_count": count(mandatory_violations) + count(advisory_violations),
	"total_controls": 32,
	"passed_controls": passed_controls,
	"failed_controls": failed_controls,
	"not_applicable_controls": not_applicable_controls,
	"mandatory_controls_in_scope": mandatory_in_scope,
	"advisory_controls_in_scope": advisory_in_scope,
	"mandatory_failed_controls": mandatory_failed_controls,
	"advisory_failed_controls": advisory_failed_controls,
	"control_results": control_results,
	"mandatory_violations": mandatory_violations,
	"mandatory_violation_count": count(mandatory_violations),
	"advisory_violations": advisory_violations,
	"advisory_violation_count": count(advisory_violations),
	"objective_summary": {
		"secure_environment": _objective(["SWIFT CSP 1.", "SWIFT CSP 2.", "SWIFT CSP 3."]),
		"know_limit_access": _objective(["SWIFT CSP 4.", "SWIFT CSP 5."]),
		"detect_respond": _objective(["SWIFT CSP 6.", "SWIFT CSP 7."]),
	},
}

# ── Evidence helpers ─────────────────────────────────────────────────────────
# Evidence rule: only the boolean true passes a yes/no fact. _unmet is defined when the fact is not the
# boolean true; its value is appended to the finding and names the evidence problem (missing, null, or a
# value that is not a boolean, such as the strings "true" and "false"). A collected false adds nothing.
# _problem names the same evidence problem for a fact that switches an obligation on or off: such a fact
# must be stated as true or false and is never inferred from a missing field.
# The input document itself may be absent or not an object: every fact then reads as not collected.
default _root := {}

_root := input if is_object(input)

_fact(root, path) := value if {
	is_object(root)
	value := object.get(root, path, null)
} else := null

_problem(root, path) := sprintf("evidence missing: %s not collected", [concat(".", path)]) if _fact(root, path) == null

_problem(root, path) := sprintf("evidence invalid: %s is not a boolean (got %s)", [concat(".", path), type_name(_fact(root, path))]) if {
	_fact(root, path) != null
	not is_boolean(_fact(root, path))
}

_unmet(root, path) := "" if _fact(root, path) == false

_unmet(root, path) := concat("", [" — ", _problem(root, path)]) if not is_boolean(_fact(root, path))
