# METADATA
# title: "NIST IR 7628 Rev 1 - Smart Grid Cybersecurity"
# custom:
#   class: ot
#   framework: ami
#   source: nist
#   domains: [ot, energy, smart-grid]
#   coverage:
#     checks: 7
#     cited: 6
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.4.2
package ami.nist_ir7628.access_control

import rego.v1

# NIST IR 7628 Rev 1 - Smart Grid Cybersecurity
# Control Family: SG.AC - Access Control
# Scope: AMI head-end systems, communication networks, meter management

# SG.AC-1: Access Control Policy and Procedures
# An access control policy must be documented, approved, and reviewed annually
ac_policy_documented if {
	input.access_control.policy.documented == true
	input.access_control.policy.approved == true
}

ac_policy_current if {
	last_review_ns := time.parse_rfc3339_ns(input.access_control.policy.last_review_date)

	# a date later than the evaluation time is not evidence that it was done: it gave a negative age and passed until 2026-12-16
	age_days := (time.now_ns() - last_review_ns) / (((24 * 60) * 60) * 1000000000)
	age_days >= 0
	age_days <= 365
}

# SG.AC-3: Account Management
# User accounts must be managed with formal processes
account_management_implemented if {
	input.access_control.accounts.formal_provisioning == true
	input.access_control.accounts.formal_deprovisioning == true
	input.access_control.accounts.periodic_review == true
}

# SG.AC-4: Access Enforcement - Default Deny
# Systems must enforce default-deny access control
default_deny_enforced if {
	input.access_control.enforcement.default_deny == true
}

# SG.AC-7: Least Privilege
# Users and processes have only the minimum access needed
least_privilege_enforced if {
	input.access_control.enforcement.least_privilege == true
	input.access_control.enforcement.privilege_separation == true
}

# SG.AC-12: Session Lock (session management, idle timeout)
# Sessions must use secure tokens with timeout enforcement
session_management_secure if {
	input.access_control.sessions.secure_tokens == true
	is_number(input.access_control.sessions.timeout_minutes)
	input.access_control.sessions.timeout_minutes > 0 # 0 or less: no timeout
	input.access_control.sessions.timeout_minutes <= 30
	input.access_control.sessions.concurrent_sessions_limited == true
}

# SG.AC-15: Remote Access
# Remote access to AMI systems must use MFA and encrypted channels
remote_access_secure if {
	input.access_control.remote_access.mfa_required == true
	input.access_control.remote_access.encrypted_channel == true
	input.access_control.remote_access.vpn_required == true
}

# SG.AC-1: Violation — missing or outdated access control policy
violations contains msg if {
	not ac_policy_documented
	msg := "SG.AC-1: Access control policy is not documented or approved"
}

violations contains msg if {
	ac_policy_documented
	not ac_policy_current
	msg := "SG.AC-1: Access control policy has not been reviewed within the past 365 days"
}

# SG.AC-3: Violation — missing account management
violations contains msg if {
	not account_management_implemented
	msg := "SG.AC-3: Formal account provisioning/deprovisioning process not implemented"
}

# SG.AC-4: Violation — no default deny
violations contains msg if {
	not default_deny_enforced
	msg := "SG.AC-4: Default-deny access enforcement not configured"
}

# SG.AC-7: Violation — least privilege not enforced
violations contains msg if {
	not least_privilege_enforced
	msg := "SG.AC-7: Least privilege and privilege separation not enforced"
}

# SG.AC-12: Violation — weak session management
violations contains msg if {
	not session_management_secure
	msg := "SG.AC-12: Session management does not enforce secure tokens or 30-minute timeout"
}

# SG.AC-15: Violation — insecure remote access
violations contains msg if {
	not remote_access_secure
	msg := "SG.AC-15: Remote access does not require MFA, VPN, and encrypted channel"
}

# Overall compliance
default compliant := false

compliant if {
	count(violations) == 0
}

compliance_report := {
	"control_family": "SG.AC",
	"framework": "NIST IR 7628 Rev 1",
	"controls_assessed": ["SG.AC-1", "SG.AC-3", "SG.AC-4", "SG.AC-7", "SG.AC-12", "SG.AC-15"],
	"total_violations": count(violations),
	"compliant": compliant,
	"violations": violations,
}
