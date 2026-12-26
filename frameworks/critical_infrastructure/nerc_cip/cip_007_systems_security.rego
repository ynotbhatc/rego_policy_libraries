# METADATA
# title: "CIP-007-6: Systems Security Management"
# custom:
#   class: ot
#   framework: nerc_cip
#   source: nerc
#   domains: [ot, energy, bulk-electric]
#   coverage:
#     checks: 39
#     cited: 19
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package nerc_cip.cip_007

import rego.v1

# fail-closed: these booleans are referenced by the report and must be false, not undefined, without facts
default default_passwords_changed := false

default login_attempt_limiting := false

default malicious_code_prevention_implemented := false

default malicious_code_response_documented := false

default password_change_interval_met := false

default password_policy_enforced := false

default patch_tracking_process := false

default physical_io_ports_protected := false

default ports_and_services_minimized := false

default ports_and_services_policy := false

default security_event_alerting := false

default security_event_logging_enabled := false

default security_log_review_current := false

default security_patch_evaluation_timely := false

default security_patches_applied := false

default shared_accounts_minimized := false

default unique_authentication_credentials := false

# -----------------------------------------------------------------------------
# Dated evidence
# -----------------------------------------------------------------------------

# Date normaliser: RFC 3339 strings or epoch nanoseconds; anything else is
# undefined, so the caller fails closed.
date_ns(v) := n if {
	is_string(v)
	n := time.parse_rfc3339_ns(v)
}

date_ns(v) := v if is_number(v)

# Evaluation clock. Tests pin it with `with time.now_ns as <ns>`.
now_ns := time.now_ns()

ns_per_day := 86400000000000

# Age in days of a dated record. Undefined when the date is absent, not a date,
# or later than the evaluation time: an activity dated in the future has not
# happened yet and is not evidence that it was done.
age_days(v) := (now_ns - date_ns(v)) / ns_per_day if date_ns(v) <= now_ns

# Days from start to end. Undefined when either date is absent or not a date,
# or when the end date is later than the evaluation time.
days_between(start, end) := (date_ns(end) - date_ns(start)) / ns_per_day if date_ns(end) <= now_ns

# Why a dated record cannot be used: "future", or "missing" when it is absent,
# of the wrong type or not RFC 3339. Undefined for a usable date.
date_problem(v) := "future" if date_ns(v) > now_ns

date_problem(v) := "missing" if not date_ns(v)

# Per-system requirements need the BES Cyber System inventory to have been collected.
# An empty list is no inventory, as in CIP-002, CIP-005 and CIP-006: it would leave every per-system requirement
# without a system to judge, and met.
bes_inventory_present if {
	is_array(input.bes_cyber_systems)
	count(input.bes_cyber_systems) > 0
}

# A system is in scope when it is high or medium impact, and also when its impact categorization is missing or not
# one of high, medium, low: a row nobody categorized may be in scope, so it is judged and not skipped.
_in_scope(system) if not _rated_low(system)

# The impact rating of a row, under the key impact_categorization or impact_level: the CIP modules read the first and
# nerc_cip.main the second, so an inventory written for one was read as unrated by the other. Two different ratings
# in one row (letter case and blanks apart), or one that is null, are no rating (null): the row is judged as in scope and reported by CIP-002.
_rating(row) := r if {
	stated := {_rating_word(row[k]) | some k in ["impact_categorization", "impact_level"]}
	count(stated) == 1
	some r in stated
} else := null

_rating_word(v) := lower(trim_space(v)) if {
	is_string(v)
} else := null

# Only the word "low" takes a row out of scope. Asked this way round an absent rating counts too: `not x in [...]` is
# undefined, not true, when x is missing, and the row was skipped.
_rated_low(system) if _rating(system) == "low"

# CIP-007-6: Systems Security Management
# Requirement: Manage system security by specifying select technical, operational,
# and procedural requirements in support of protecting BES Cyber Systems against
# compromise that could lead to misoperation or instability.
#
# NERC Standards Reference: CIP-007-6 (mandatory and enforceable in the United
# States; CIP-007-7.1 is approved with an effective date of 2028-07-01).
# Source: https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-007-6.pdf
#
# Requirement parts of CIP-007-6 and the check that reads each:
#   R1  Ports and Services            1.1 logical ports, 1.2 physical ports
#   R2  Security Patch Management     2.1 tracking, 2.2 evaluation every 35 days,
#                                     2.3 apply or mitigation plan, 2.4 (not implemented)
#   R3  Malicious Code Prevention     3.1 deter/detect/prevent, 3.2 mitigate,
#                                     3.3 signature updates (inside the 3.1 check)
#   R4  Security Event Monitoring     4.1 logging, 4.2 alerting, 4.3 90-day
#                                     retention (inside the 4.1 check), 4.4 review
#                                     every 15 calendar days
#   R5  System Access Control         5.1 authentication, 5.2 (not implemented),
#                                     5.3 shared accounts, 5.4 default passwords,
#                                     5.5 password length/complexity, 5.6 password
#                                     change (inside the 5.5 check), 5.7 attempt limits

# =============================================================================
# R1: Ports and Services
# =============================================================================

# R1 - Documented process to authorize and document only needed ports and services
ports_and_services_policy if {
	input.ports_and_services.policy_documented == true
	input.ports_and_services.authorization_required == true
	input.ports_and_services.review_process_defined == true
}

# R1.1 - Enable only logical network accessible ports determined to be needed
ports_and_services_minimized if {
	bes_inventory_present
	violations := [system |
		system := input.bes_cyber_systems[_]
		_in_scope(system)
		not ports_minimized(system)
	]
	count(violations) == 0
}

ports_minimized(system) if {
	port_mgmt := input.network_port_management[system.system_id]
	port_mgmt.ports_documented == true
	port_mgmt.unnecessary_ports_disabled == true
	port_mgmt.port_review_current == true
	port_mgmt.authorization_documented == true
}

# R1.2 - Protect against the use of unnecessary physical input/output ports
physical_io_ports_protected if {
	bes_inventory_present

	# Judge only high/medium systems: a low impact system is out of scope and must
	# not make the whole requirement false.
	every system in [s | some s in input.bes_cyber_systems; _in_scope(s)] {
		# Missing port-management evidence, or a row without a system_id, is a finding, not a pass.
		input.network_port_management[system.system_id].physical_ports.unused_disabled == true
	}
}

# =============================================================================
# R2: Security Patch Management
# =============================================================================

# R2.1 - Track security patches and vulnerability notifications for BES Cyber Systems
patch_tracking_process if {
	input.patch_management.tracking_process_documented == true
	input.patch_management.vulnerability_sources_identified == true
	input.patch_management.ics_cert_monitoring == true
	input.patch_management.vendor_notifications_monitored == true
}

# R2.2 - Evaluate security patches for applicability at least once every 35
# calendar days (read here as: evaluated within 35 days of availability)
# The patch list is a declared list ([] = no patches; absent or not a list = evidence
# missing), and only applicable: false takes a patch out of scope; an absent or
# wrong-typed flag is judged (audit 2026-11-28 M5: an absent list, "true" or a missing
# flag passed R2.2 unseen).
security_patch_evaluation_timely if {
	is_array(input.security_patches)
	violations := [patch |
		patch := input.security_patches[_]
		not patch.applicable == false
		not patch_evaluated_timely(patch)
	]
	count(violations) == 0
}

patch_evaluated_timely(patch) if {
	patch.evaluation.completed == true

	# An evaluation dated after the evaluation time has not been completed.
	days_between(patch.availability_date, patch.evaluation.completion_date) <= 35
}

# R2.3 - Within 35 calendar days of the evaluation, apply the patch or create or
# revise a dated mitigation plan
security_patches_applied if {
	bes_inventory_present
	violations := [system |
		system := input.bes_cyber_systems[_]
		_in_scope(system)
		not patch_management_adequate(system)
	]
	count(violations) == 0
}

patch_management_adequate(system) if {
	patch_mgmt := input.patch_management[system.system_id]
	patch_mgmt.process_documented == true
	patch_mgmt.vulnerability_assessment_performed == true
	patch_mgmt.patch_installation_tracking == true
	patch_mgmt.emergency_procedures_defined == true
}

# =============================================================================
# R3: Malicious Code Prevention
# =============================================================================

# R3.1 - Implement methods to deter, detect, or prevent malicious code
malicious_code_prevention_implemented if {
	bes_inventory_present
	violations := [system |
		system := input.bes_cyber_systems[_]
		_in_scope(system)
		not malicious_code_protection_adequate(system)
	]
	count(violations) == 0
}

malicious_code_protection_adequate(system) if {
	protection := input.malicious_code_protection[system.system_id]
	protection.method_implemented == true # AV, application whitelisting, etc.
	protection.signatures_current == true
	protection.scanning_enabled == true
}

# R3.2 - Mitigate the threat of detected malicious code
malicious_code_response_documented if {
	input.malicious_code_response.procedures_documented == true
	input.malicious_code_response.escalation_procedures == true
	input.malicious_code_response.eradication_procedures == true
}

# R3.2 (not evaluated) - alternate mitigation where anti-malware is not available.
# Part 3.3 (signature and pattern updates) is read by signatures_current in the 3.1 check.
malicious_code_mitigation_documented if {
	input.malicious_code_protection.mitigation_procedures_documented == true
	input.malicious_code_protection.alternate_controls_when_av_not_available == true
}

# =============================================================================
# R4: Security Event Monitoring
# =============================================================================

# R4.1 - Log events (4.1.1-4.1.3); the same per-system record carries Part 4.3,
# retention of the logs for at least the last 90 consecutive calendar days
security_event_logging_enabled if {
	bes_inventory_present
	violations := [system |
		system := input.bes_cyber_systems[_]
		_in_scope(system)
		not security_monitoring_adequate(system)
	]
	count(violations) == 0
}

security_monitoring_adequate(system) if {
	monitoring := input.security_monitoring[system.system_id]
	monitoring.logging_enabled == true
	monitoring.log_retention_adequate == true
	is_number(monitoring.log_retention_days)
	monitoring.log_retention_days >= 90
	monitoring.event_correlation == true
	monitoring.alerting_configured == true
}

# R4.2 - Generate alerts for security events
security_event_alerting if {
	input.security_event_alerting.enabled == true
	input.security_event_alerting.failed_login_alert == true
	input.security_event_alerting.account_lockout_alert == true
	input.security_event_alerting.privilege_escalation_alert == true
	input.security_event_alerting.alert_review_process_documented == true
}

# R4.4 - Review a summarization or sampling of logged events at intervals no
# greater than 15 calendar days. (Earlier releases labelled this R4.3 and allowed
# 15 calendar months; Part 4.3 is log retention.) Part 4.4 applies to high impact
# BES Cyber Systems: with an inventory that holds none, it is not applicable.
log_review_applicable if not bes_inventory_present

log_review_applicable if {
	some system in input.bes_cyber_systems
	_rating(system) == "high"
}

_readable_rating(system) if _rating(system) in ["high", "medium", "low"]

# A system whose categorization is missing or unreadable may be high impact: the review is applicable.
log_review_applicable if {
	some system in input.bes_cyber_systems
	not _readable_rating(system)
}

security_log_review_current if {
	not log_review_applicable
} else if {
	age_days(input.security_event_alerting.last_review_date) <= 15
}

dated_evidence contains {
	"requirement": "R4.4",
	"path": "security_event_alerting.last_review_date",
	"value": object.get(input, ["security_event_alerting", "last_review_date"], null),
} if {
	log_review_applicable
}

# Per-patch dates behind Part 2.2.
dated_evidence contains {
	"requirement": "R2.2",
	"path": sprintf("security_patches[%d].%s", [i, field.name]),
	"value": field.value,
} if {
	some i, patch in input.security_patches
	not patch.applicable == false
	patch.evaluation.completed == true
	some field in [
		{"name": "availability_date", "value": object.get(patch, "availability_date", null)},
		{"name": "evaluation.completion_date", "value": object.get(patch, ["evaluation", "completion_date"], null)},
	]
}

# =============================================================================
# R5: System Access Controls
# =============================================================================

# R5.1 - Enforce authentication of interactive user access
unique_authentication_credentials if {
	bes_inventory_present
	violations := [system |
		system := input.bes_cyber_systems[_]
		_in_scope(system)
		not access_controls_adequate(system)
	]
	count(violations) == 0
}

access_controls_adequate(system) if {
	access_ctrl := input.system_access_controls[system.system_id]
	access_ctrl.user_authentication == true
	access_ctrl.unique_account_per_user == true
	access_ctrl.account_management == true
	access_ctrl.password_policy_enforced == true
	access_ctrl.session_management == true
}

# R5.5 - Password length (5.5.1) and complexity (5.5.2) for password-only
# authentication; the same record carries Part 5.6 (password change). Part 5.7 is
# login_attempt_limiting below. Until 2026-12-26 this rule also required an account
# lockout with a threshold of 1 to 5: Part 5.5 asks for neither, and Part 5.7 allows
# alerting instead of a limit and sets no number (validation 2026-12-25, finding #8).
#
# Part 5.6 (CIP-007-6 Table R5): "either technically or procedurally enforce password changes or an obligation
# to change the password at least once every 15 calendar months."
# (https://www.nerc.com/pa/Stand/Reliability%20Standards/CIP-007-6.pdf). Until 2026-12-16 the check read only
# the yes/no fact expiration_configured, so a five-year password expiry passed. It now also reads
#   password_policy.maximum_age_days   the enforced, or obliged, maximum password age in days
# which must be a number from 1 to 455 (15 calendar months, counted as 455 days as elsewhere in these modules).
# 0 or less is "never expires" and does not pass.
password_max_age_days_limit := 455

password_change_interval_met if {
	input.password_policy.expiration_configured == true
	is_number(input.password_policy.maximum_age_days)
	input.password_policy.maximum_age_days >= 1
	input.password_policy.maximum_age_days <= password_max_age_days_limit
}

password_policy_enforced if {
	is_number(input.password_policy.minimum_length)
	input.password_policy.minimum_length >= 8
	input.password_policy.complexity_required == true
	password_change_interval_met
}

# R5.4 - Change known default passwords, per Cyber Asset capability
default_passwords_changed if {
	bes_inventory_present
	every system in [s | some s in input.bes_cyber_systems; _in_scope(s)] {
		# Missing system_configurations evidence, or a row without a system_id, is a finding, not a pass.
		input.system_configurations[system.system_id].default_passwords.changed == true
	}
}

# R5.3 - Shared accounts: individuals with authorized access are identified and
# the account is justified
# Same convention for accounts: [] = no accounts, absent or not a list = evidence missing,
# and only shared: false is an unshared account (audit 2026-11-28 M5).
shared_accounts_minimized if {
	is_array(input.user_accounts)
	violations := [account |
		account := input.user_accounts[_]
		not account.shared == false
		not account.technical_necessity_documented == true
	]
	count(violations) == 0
}

# R5.7 - Limit the number of unsuccessful authentication attempts (or alert)
# R5.7 - "Where technically feasible, either: limit the number of unsuccessful authentication attempts; or generate
# alerts after a threshold of unsuccessful authentication attempts." Per in-scope system:
#   system_access_controls[id].account_lockout_configured        true when the attempts are limited, or
#   system_access_controls[id].unsuccessful_attempt_alerting       true when alerts are generated after a threshold
# CIP-007-6 sets no threshold number.
login_attempt_limiting if {
	bes_inventory_present
	every system in [s | some s in input.bes_cyber_systems; _in_scope(s)] {
		_limits_or_alerts(object.get(input, ["system_access_controls", system.system_id], {}))
	}
}

_limits_or_alerts(ac) if ac.account_lockout_configured == true

_limits_or_alerts(ac) if ac.unsuccessful_attempt_alerting == true

# =============================================================================
# VIOLATIONS
# =============================================================================

_findings contains v if {
	not ports_and_services_minimized
	v := {
		"standard": "CIP-007",
		"requirement": "R1.1",
		"severity": "high",
		"description": "Unnecessary ports or services enabled on one or more BES Cyber Systems",
		"remediation": "Disable all ports and services not required for system function; document authorized ports",
	}
}

_findings contains v if {
	not patch_tracking_process
	v := {
		"standard": "CIP-007",
		"requirement": "R2.1",
		"severity": "high",
		"description": "Security patch tracking process not documented or vulnerability sources not identified",
		"remediation": "Establish patch tracking process monitoring ICS-CERT, vendor advisories, and other sources",
	}
}

_findings contains v if {
	not security_patch_evaluation_timely
	v := {
		"standard": "CIP-007",
		"requirement": "R2.2",
		"severity": "high",
		"description": "Security patches not evaluated within 35 days of availability",
		"remediation": "Establish 35-day evaluation process for all applicable security patches",
	}
}

_findings contains v if {
	not security_patches_applied
	v := {
		"standard": "CIP-007",
		"requirement": "R2.3",
		"severity": "critical",
		"description": "Security patches not applied or missing documented mitigation for applicable BES Cyber Systems",
		"remediation": "Apply applicable patches or document technical mitigation for each applicable vulnerability",
	}
}

_findings contains v if {
	not malicious_code_prevention_implemented
	v := {
		"standard": "CIP-007",
		"requirement": "R3.1",
		"severity": "critical",
		"description": "Malicious code prevention not implemented on one or more BES Cyber Systems",
		"remediation": "Implement anti-virus, application whitelisting, or equivalent controls on all applicable systems",
	}
}

_findings contains v if {
	not security_event_logging_enabled
	v := {
		"standard": "CIP-007",
		"requirement": "R4.1",
		"severity": "high",
		"description": "Security event logging not enabled (Part 4.1) or log retention insufficient (Part 4.3, less than 90 days)",
		"remediation": "Enable security event logging with at least 90-day retention on all applicable systems",
	}
}

_findings contains v if {
	not unique_authentication_credentials
	v := {
		"standard": "CIP-007",
		"requirement": "R5.1",
		"severity": "critical",
		"description": "Authentication of interactive user access not enforced with unique accounts",
		"remediation": "Ensure each user has a unique account; eliminate shared accounts unless technically necessary",
	}
}

_findings contains v if {
	input.password_policy.expiration_configured == true
	not password_change_interval_met
	v := {
		"standard": "CIP-007",
		# Table R5 numbers the change interval Part 5.6 (Part 5.5 is length and complexity); this finding carried
		# "R5.5" until 2026-12-16. The gate is unchanged: the fact is still read by password_policy_enforced,
		# whose own finding covers Parts 5.5 to 5.7 and stays filed under R5.5.
		"requirement": "R5.6",
		"severity": "high",
		"description": sprintf("Part 5.6: password change interval not shown to be at most 15 calendar months: password_policy.maximum_age_days is %v (a number from 1 to 455 is required)", [json.marshal(object.get(input, ["password_policy", "maximum_age_days"], null))]),
		"remediation": "Enforce, technically or by procedure, a password change at least once every 15 calendar months and report the maximum password age in days",
	}
}

_findings contains v if {
	not password_policy_enforced
	v := {
		"standard": "CIP-007",
		"requirement": "R5.5",
		"severity": "high",
		"description": "Password policy does not meet minimum requirements (Parts 5.5 and 5.6)",
		"remediation": "Enforce password policy with minimum length and complexity (Part 5.5) and a password change at least once every 15 calendar months (Part 5.6, maximum_age_days from 1 to 455)",
	}
}

# decisions 2026-10-19: every rule that gates compliant has a matching violation.
_findings contains v if {
	not ports_and_services_policy
	v := {
		"standard": "CIP-007",
		"requirement": "R1",
		"severity": "medium",
		"description": "CIP-007 R1: ports and services policy requirement not met",
		"remediation": "Satisfy and evidence the ports and services policy requirement (CIP-007 R1)",
	}
}

_findings contains v if {
	not physical_io_ports_protected
	v := {
		"standard": "CIP-007",
		"requirement": "R1.2",
		"severity": "medium",
		"description": "CIP-007 R1.2: physical io ports protected requirement not met",
		"remediation": "Satisfy and evidence the physical io ports protected requirement (CIP-007 R1.2)",
	}
}

_findings contains v if {
	not malicious_code_response_documented
	v := {
		"standard": "CIP-007",
		"requirement": "R3.2",
		"severity": "medium",
		"description": "CIP-007 R3.2: malicious code response documented requirement not met",
		"remediation": "Satisfy and evidence the malicious code response documented requirement (CIP-007 R3.2)",
	}
}

_findings contains v if {
	not security_event_alerting
	v := {
		"standard": "CIP-007",
		"requirement": "R4.2",
		"severity": "medium",
		"description": "CIP-007 R4.2: security event alerting requirement not met",
		"remediation": "Satisfy and evidence the security event alerting requirement (CIP-007 R4.2)",
	}
}

_findings contains v if {
	not default_passwords_changed
	v := {
		"standard": "CIP-007",
		"requirement": "R5.4",
		"severity": "medium",
		"description": "CIP-007 R5.4: default passwords changed requirement not met",
		"remediation": "Satisfy and evidence the default passwords changed requirement (CIP-007 R5.4)",
	}
}

_findings contains v if {
	not shared_accounts_minimized
	v := {
		"standard": "CIP-007",
		"requirement": "R5.3",
		"severity": "medium",
		"description": "CIP-007 R5.3: shared accounts minimized requirement not met",
		"remediation": "Satisfy and evidence the shared accounts minimized requirement (CIP-007 R5.3)",
	}
}

_findings contains v if {
	not login_attempt_limiting
	v := {
		"standard": "CIP-007",
		"requirement": "R5.7",
		"severity": "medium",
		"description": "CIP-007 R5.7: unsuccessful authentication attempts are neither limited nor alerted on for every high or medium impact system (system_access_controls[id].account_lockout_configured or .unsuccessful_attempt_alerting)",
		"remediation": "Limit unsuccessful authentication attempts, or generate alerts after a threshold of them, on every applicable system (CIP-007-6 R5.7)",
	}
}

_findings contains v if {
	not security_log_review_current
	v := {
		"standard": "CIP-007",
		"requirement": "R4.4",
		"severity": "medium",
		"description": "Logged security events not reviewed within 15 calendar days (R4.4)",
		"remediation": "Review a summarization or sampling of logged events at intervals no greater than 15 calendar days",
	}
}

# A dated record that is absent, not a date, or later than the evaluation time
# gets its own finding, so missing evidence is not reported as "overdue" and a
# future date is never read as a completed activity.
_findings contains v if {
	some e in dated_evidence
	date_problem(e.value) == "missing"
	v := {
		"standard": "CIP-007",
		"requirement": e.requirement,
		"severity": "medium",
		"description": sprintf("evidence missing — input.%s not collected or not an RFC 3339 date", [e.path]),
		"remediation": sprintf("Collect input.%s as an RFC 3339 timestamp", [e.path]),
	}
}

_findings contains v if {
	some e in dated_evidence
	date_problem(e.value) == "future"
	v := {
		"standard": "CIP-007",
		"requirement": e.requirement,
		"severity": "high",
		"description": sprintf("input.%s (%v) is later than the evaluation time — a future date is not evidence of a completed activity", [e.path, e.value]),
		"remediation": sprintf("Record in input.%s the date the activity was actually completed", [e.path]),
	}
}

# =============================================================================
# OVERALL COMPLIANCE
# =============================================================================

# CIP-007-6 section 4.2.3.5 exempts "Responsible Entities that identify that they have no BES Cyber Systems categorized as
# high impact or medium impact according to the CIP-002 identification and categorization processes", and every
# Applicable Systems column of its tables starts at medium impact
# (https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-007-6.pdf). With an inventory in which
# every system is readable and rated low, no requirement of this standard applies. One system without a readable
# rating, or an empty or missing inventory, keeps all of them in scope.
violations contains v if {
	some v in _findings
	not _every_system_rated_low
}

default compliant := false

compliant if _every_system_rated_low

compliant if {
	ports_and_services_policy
	ports_and_services_minimized
	physical_io_ports_protected
	patch_tracking_process
	security_patch_evaluation_timely
	security_patches_applied
	malicious_code_prevention_implemented
	malicious_code_response_documented
	security_event_logging_enabled
	security_event_alerting
	security_log_review_current
	unique_authentication_credentials
	password_policy_enforced
	default_passwords_changed
	shared_accounts_minimized
	login_attempt_limiting
}

report := {
	"standard": "CIP-007-6",
	"title": "Systems Security Management",
	"compliant": compliant,
	"applicable": _every_system_rated_low == false,
	"requirements": {
		"R1_ports_policy": ports_and_services_policy,
		"R1_1_ports_minimized": ports_and_services_minimized,
		"R1_2_physical_ports": physical_io_ports_protected,
		"R2_1_patch_tracking": patch_tracking_process,
		"R2_2_patch_evaluation_timely": security_patch_evaluation_timely,
		"R2_3_patches_applied": security_patches_applied,
		"R3_1_malicious_code_prevention": malicious_code_prevention_implemented,
		"R3_2_malicious_code_response": malicious_code_response_documented,
		"R4_1_security_event_logging": security_event_logging_enabled,
		"R4_2_security_alerting": security_event_alerting,
		"R4_4_log_review_current": security_log_review_current,
		"R5_1_unique_credentials": unique_authentication_credentials,
		"R5_3_shared_accounts_minimized": shared_accounts_minimized,
		"R5_4_default_passwords_changed": default_passwords_changed,
		"R5_5_password_policy": password_policy_enforced,
		"R5_7_login_limiting": login_attempt_limiting,
	},
	"violations": violations,
	"violation_count": count(violations),
}

# The entrypoint every module exposes (CONTRIBUTING.md): `report` above, unchanged, plus the control counts the
# product reads. One control is one entry of report.requirements, the requirement checks this module makes; a
# control fails when its check is not true. An entry whose key says "advisory" is reported and not scored (it
# does not feed `compliant`), so it is not a control. violation_count stays the finding count: a per-item rule yields one
# finding per person, system or link, so findings are not controls. With no facts supplied every control fails
# (a per-item check over an empty list is true on its own), and a report that is not compliant never states zero
# failed controls.
default _facts_supplied := false

_facts_supplied if {
	is_object(input)
	count(object.keys(input)) > 0
}

_scored_requirements := {k: ok | some k, ok in report.requirements; not contains(k, "advisory")}

total_controls := count(_scored_requirements)

# With every system rated low the whole standard is not applicable (see _every_system_rated_low): not applicable, not
# passed.
_not_applicable contains k if {
	some k, _ in _scored_requirements
	_every_system_rated_low
}

default _every_system_rated_low := false

_every_system_rated_low if {
	is_array(input.bes_cyber_systems)
	count(input.bes_cyber_systems) > 0
	every system in input.bes_cyber_systems {
		_rated_low(system)
	}
	not _rated_higher_elsewhere
}

# R4 Part 4.4 applies to high impact BES Cyber Systems only.
_not_applicable contains "R4_4_log_review_current" if not log_review_applicable

not_applicable_controls := count([k | some k, _ in _scored_requirements; k in _not_applicable])

_requirements_not_met := count([k | some k, ok in _scored_requirements; ok != true; not k in _not_applicable])

default failed_controls := 0

failed_controls := total_controls if not _facts_supplied

failed_controls := _requirements_not_met if {
	_facts_supplied
	compliant
}

failed_controls := max([_requirements_not_met, 1]) if {
	_facts_supplied
	not compliant
}

# Requirement parts this module does not evaluate (validation 2026-12-25, decision 1): listed in the report and in
# nerc_cip.main, which is not compliant while an applicable standard has a part here. Empty when every part is
# evaluated.
not_implemented := [
	"R2 Part 2.4 (implement each mitigation plan within its timeframe)",
	"R5 Part 5.2 (inventory of known enabled default or other generic account types)",
]

compliance_report := object.union(report, {
	"not_implemented": not_implemented,
	"total_controls": total_controls,
	"failed_controls": failed_controls,
	"not_applicable_controls": not_applicable_controls,
	"passed_controls": (total_controls - failed_controls) - not_applicable_controls,
	"control_results": control_results,
	"control_result_counts": control_result_counts,
})

# A record outside the inventory that rates a system high or medium (insm.systems, electronic_access_control_systems
# ...) contradicts an inventory that rates every system low: the exemption is not granted, and the standard is judged.
_rated_higher_elsewhere if {
	walk(input, [path, node])
	count(path) > 0
	path[0] != "bes_cyber_systems"

	# CIP-014 Transmission station records carry an impact_level of the station, not the rating of a BES Cyber System:
	# they never end the 4.2.3.5 / 4.2.3.6 exemptions (validation 2026-12-25)
	not path[0] in {"applicable_transmission_stations", "station_security_plans", "transmission_risk_assessment", "transmission_topology_changes"}
	is_object(node)
	some key in ["impact_categorization", "impact_level"]
	is_string(node[key])
	lower(trim_space(node[key])) in {"high", "medium"}
}

# =============================================================================
# PER-REQUIREMENT RESULTS: control_results / control_result_counts
# =============================================================================
#
# One row per scored entry of report.requirements (the set total_controls counts), passes included, in key order:
# {id, key, standard, requirement, status, basis, in_scope, profile, evidence, findings}. The status is read from
# report.requirements, the same booleans that gate the findings, never from a second copy of the logic:
#   not_applicable    the key is in this module's not-applicable set (as not_applicable_controls counts it)
#   pass              facts supplied and the requirement is true
#   fail              not met, and every input path the requirement reads was supplied
#   evidence_missing  not met and an input path it reads is absent (basis evidence: facts collected from systems)
#   not_attested      not met and an input path it reads is absent (basis attestation: a documented process, plan
#                     or record that a person supplies)
# With no facts at all no row passes and none is not applicable (failed_controls is total_controls there).
# CONTROL_INDEX is the static half: `requirement` lists the finding labels ("requirement" of a violation) that
# belong to the row, `evidence` the input paths the requirement reads, `profile` the BES Cyber System impact
# ratings the module judges the requirement for. Ids and statuses only: no standard text.
# The same block is in every nerc_cip section package; only CONTROL_INDEX and _cr_not_applicable differ. It is kept
# local because a package here calls no function of another package (every file loads on its own).

CONTROL_STATUSES := ["pass", "fail", "evidence_missing", "not_attested", "not_applicable"]

CONTROL_INDEX := {
	"R1_ports_policy": {"requirement": ["R1"], "basis": "attestation", "evidence": [["ports_and_services"]], "profile": ["high", "medium"]},
	"R1_1_ports_minimized": {"requirement": ["R1.1"], "basis": "evidence", "evidence": [["bes_cyber_systems"], ["network_port_management"]], "profile": ["high", "medium"]},
	"R1_2_physical_ports": {"requirement": ["R1.2"], "basis": "evidence", "evidence": [["bes_cyber_systems"], ["network_port_management"]], "profile": ["high", "medium"]},
	"R2_1_patch_tracking": {"requirement": ["R2.1"], "basis": "attestation", "evidence": [["patch_management"]], "profile": ["high", "medium"]},
	"R2_2_patch_evaluation_timely": {"requirement": ["R2.2"], "basis": "evidence", "evidence": [["security_patches"]], "profile": ["high", "medium"]},
	"R2_3_patches_applied": {"requirement": ["R2.3"], "basis": "evidence", "evidence": [["bes_cyber_systems"], ["patch_management"]], "profile": ["high", "medium"]},
	"R3_1_malicious_code_prevention": {"requirement": ["R3.1"], "basis": "evidence", "evidence": [["bes_cyber_systems"], ["malicious_code_protection"]], "profile": ["high", "medium"]},
	"R3_2_malicious_code_response": {"requirement": ["R3.2"], "basis": "attestation", "evidence": [["malicious_code_response"]], "profile": ["high", "medium"]},
	"R4_1_security_event_logging": {"requirement": ["R4.1"], "basis": "evidence", "evidence": [["bes_cyber_systems"], ["security_monitoring"]], "profile": ["high", "medium"]},
	"R4_2_security_alerting": {"requirement": ["R4.2"], "basis": "evidence", "evidence": [["security_event_alerting"]], "profile": ["high", "medium"]},
	"R4_4_log_review_current": {"requirement": ["R4.4"], "basis": "evidence", "evidence": [["security_event_alerting", "last_review_date"]], "profile": ["high"]},
	"R5_1_unique_credentials": {"requirement": ["R5.1"], "basis": "evidence", "evidence": [["bes_cyber_systems"], ["system_access_controls"]], "profile": ["high", "medium"]},
	"R5_3_shared_accounts_minimized": {"requirement": ["R5.3"], "basis": "evidence", "evidence": [["user_accounts"]], "profile": ["high", "medium"]},
	"R5_4_default_passwords_changed": {"requirement": ["R5.4"], "basis": "evidence", "evidence": [["bes_cyber_systems"], ["system_configurations"]], "profile": ["high", "medium"]},
	"R5_5_password_policy": {"requirement": ["R5.5", "R5.6"], "basis": "evidence", "evidence": [["password_policy"]], "profile": ["high", "medium"]},
	"R5_7_login_limiting": {"requirement": ["R5.7"], "basis": "evidence", "evidence": [["bes_cyber_systems"], ["system_access_controls"]], "profile": ["high", "medium"]},
}

# The keys not_applicable_controls counts.
_cr_not_applicable := {k | some k, _ in _scored_requirements; k in _not_applicable}

# ---- shared block (identical in every nerc_cip section package) ----

# Rows with an input path that was not supplied. Iterating the literal table here (not a path passed to a helper)
# lets scripts/input_refs.py see exactly which paths are read.
_cr_evidence_missing contains k if {
	some k, e in CONTROL_INDEX
	some path in e.evidence
	object.get(input, path, null) == null
}

_cr_unmet(k) := "fail" if {
	_facts_supplied
	not k in _cr_evidence_missing
} else := "not_attested" if {
	CONTROL_INDEX[k].basis == "attestation"
} else := "evidence_missing"

_cr_status(k) := "not_applicable" if {
	_facts_supplied
	k in _cr_not_applicable
} else := "pass" if {
	_facts_supplied
	_scored_requirements[k] == true
} else := _cr_unmet(k)

# Findings grouped by label once. A row that did not pass lists the findings filed under its labels (two rows that
# share a label both list them); a row that passed or does not apply lists none.
_cr_findings_by_label[label] contains v if {
	some v in report.violations
	label := v.requirement
}

_cr_row_findings(k, s) := [] if {
	s in {"pass", "not_applicable"}
} else := sort([v | some label in CONTROL_INDEX[k].requirement; some v in object.get(_cr_findings_by_label, label, set())])

control_results := [r |
	some k in sort(object.keys(_scored_requirements))
	e := CONTROL_INDEX[k]
	s := _cr_status(k)
	r := {
		"id": sprintf("%s %s", [report.standard, k]),
		"key": k,
		"standard": report.standard,
		"requirement": e.requirement,
		"status": s,
		"basis": e.basis,
		"in_scope": s != "not_applicable",
		"profile": e.profile,
		"evidence": [concat(".", path) | some path in e.evidence],
		"findings": _cr_row_findings(k, s),
	}
]

control_result_counts := {s: n |
	some s in CONTROL_STATUSES
	n := count([r | some r in control_results; r.status == s])
}
