# METADATA
# title: "CIP-004-7: Personnel & Training"
# custom:
#   class: ot
#   framework: nerc_cip
#   source: nerc
#   domains: [ot, energy, bulk-electric]
#   coverage:
#     checks: 40
#     cited: 17
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package nerc_cip.cip_004

import rego.v1

# fail-closed: these booleans are referenced by the report and must be false, not undefined, without facts
default access_authorization_documented := false

default access_authorization_reviewed := false

default access_based_on_need_to_know := false

default access_revoked_timely_on_termination := false

default bcsi_access_authorized := false

default bcsi_access_program_documented := false

default bcsi_access_removed_on_termination := false

default bcsi_access_verified := false

default cyber_security_training_program := false

default personnel_risk_assessments_current := false

default pra_before_access_granted := false

default security_awareness_current := false

default security_awareness_program := false

default shared_accounts_managed := false

default training_completed_for_all_authorized_personnel := false

default training_records_maintained := false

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

# No roster is no evidence: every per-person check below requires one.
personnel_roster_present if {
	is_array(input.personnel)
	count(input.personnel) > 0
}

# The per-person checks below pick people by access level (or by employment status). A person whose level is
# missing or null is picked by none of them, so the check would pass over them unseen: the requirement is judged
# only on a roster where every person states it.
# The words this module knows, compared without letter case, blanks and hyphens. Another word is a finding: "Terminated"
# was no termination, and "Authorized_Electronic_Access" no access.
_key(v) := replace(replace(lower(trim_space(v)), " ", "_"), "-", "_") if is_string(v)

_access_levels := {"authorized_electronic_access", "authorized_unescorted_physical_access", "authorized_cyber_asset_access"}

_no_access_levels := {"none", "no_access", "escorted", "escorted_physical_access", "visitor"}

_employed := {"active", "employed", "on_leave", "leave", "contractor", "transferred", "reassigned"}

_departed := {"terminated", "resigned", "retired", "separated", "departed"}

_has_access(person) if _key(person.access_level) in _access_levels

_has_left(person) if _key(person.employment_status) in _departed

personnel_access_known if {
	personnel_roster_present
	every person in input.personnel {
		_access_stated(person)
	}
}

_access_stated(person) if _key(person.access_level) in (_access_levels | _no_access_levels)

# a person who has left holds no access to judge
_access_stated(person) if {
	not "access_level" in object.keys(person)
	_has_left(person)
}

personnel_status_known if {
	personnel_roster_present
	every person in input.personnel {
		_status_known(person)
	}
}

# absent reads as active; null or another word is no status
_status_known(person) if {
	is_object(person)
	_key(object.get(person, "employment_status", "active")) in (_employed | _departed)
}

# CIP-004-7: Personnel & Training
# Requirement: Minimize the risk against compromise of BES Cyber Systems from
# personnel who have authorized electronic or authorized unescorted physical
# access to BES Cyber Systems by requiring appropriate training and personnel
# risk assessments.
#
# NERC Standards Reference: CIP-004-7 (FERC Docket No. RD21-6-000; mandatory and
# enforceable in the United States from 2024-01-01, replacing CIP-004-6;
# CIP-004-8 is approved with an effective date of 2028-07-01).
# Source: https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-004-7.pdf
#
# Requirement parts and the checks that read them:
#   R1  1.1 quarterly security awareness reinforcement
#   R2  2.1 training content, 2.2 before access (not evaluated), 2.3 every 15 calendar months
#   R3  personnel risk assessment; 3.5 within the last seven years
#   R4  4.1 authorization based on need, 4.2 quarterly record check (not
#       implemented), 4.3 15 calendar month verification of electronic access
#   R5  5.1 removal within 24 hours of a termination action, 5.2 transfers (not
#       gating), 5.3 non-shared accounts within 30 days (not implemented),
#       5.4 shared account passwords
#   R6  provisioned access to BCSI: 6.1 authorize, 6.2 verify every 15 calendar
#       months, 6.3 remove on termination (new in CIP-004-7)

# =============================================================================
# R1: Security Awareness
# =============================================================================

# R1.1 - Security awareness that, at least once each calendar quarter, reinforces
# cyber security practices
security_awareness_program if {
	input.security_awareness.program_documented == true
	input.security_awareness.quarterly_reinforcement == true
	input.security_awareness.methods_documented == true # newsletters, email, posters, etc.
}

# R1.1 - "at least once each calendar quarter". One date can show that only the quarters up to the last one are
# covered: the reinforcement must fall in the current calendar quarter or in the one before it (the current quarter
# may still be running). Until 2026-12-26 this was "within 92 days", which failed a reinforcement early in one
# quarter followed by one late in the next (validation 2026-12-25, finding #24). A future date is no evidence.
_quarter_index(ns) := (y * 4) + floor((m - 1) / 3) if {
	[y, m, _] := time.date(ns)
}

security_awareness_current if {
	d := date_ns(input.security_awareness.last_reinforcement_date)
	d <= now_ns
	q := _quarter_index(d)
	now_q := _quarter_index(now_ns)
	now_q - q <= 1
}

# =============================================================================
# R2: Cyber Security Training
# =============================================================================

# R2 - Provide initial and ongoing cybersecurity training to personnel with
# authorized electronic or unescorted physical access to BES Cyber Systems

cyber_security_training_program if {
	input.cyber_security_training.program_documented == true
	input.cyber_security_training.content.bes_cyber_system_overview == true
	input.cyber_security_training.content.security_controls_overview == true
	input.cyber_security_training.content.physical_security == true
	input.cyber_security_training.content.electronic_security == true
	input.cyber_security_training.content.incident_response == true
	input.cyber_security_training.content.acceptable_use == true
}

# R2.3 - All personnel with access must complete the training at least once
# every 15 calendar months (earlier releases used 365 days)
training_completed_for_all_authorized_personnel if {
	personnel_access_known
	violations := [person |
		person := input.personnel[_]
		requires_cybersecurity_training(person)
		not training_current(person)
	]
	count(violations) == 0
}

requires_cybersecurity_training(person) if {
	_has_access(person)
}

training_current(person) if {
	person.cyber_security_training.initial_completed == true
	age_days(person.cyber_security_training.last_completion_date) <= 455 # 15 calendar months
}

# R2.2 (not evaluated) - Initial training before access is granted
initial_training_before_access(person) if {
	person.cyber_security_training.completed_before_access == true
}

# R2 - Training records maintained (evidence for Measure M2)
training_records_maintained if {
	personnel_roster_present
	every person in input.personnel {
		person.cyber_security_training.record_maintained == true
	}
}

# =============================================================================
# R3: Personnel Risk Assessment (PRA)
# =============================================================================

# R3 - Conduct Personnel Risk Assessments for all personnel with authorized
# electronic or authorized unescorted physical access; R3.5 - completed within
# the last seven years

personnel_risk_assessments_current if {
	personnel_access_known
	violations := [person |
		person := input.personnel[_]
		requires_risk_assessment(person)
		not risk_assessment_current(person)
	]
	count(violations) == 0
}

requires_risk_assessment(person) if {
	_has_access(person)
}

# DATA_SOURCES.md documents flat risk_assessment_completed / risk_assessment_date;
# the older nested risk_assessment.completed / completion_date form is also accepted.
risk_assessment_current(person) if {
	person.risk_assessment_completed == true
	risk_assessment_age_ok(person.risk_assessment_date)
}

risk_assessment_current(person) if {
	person.risk_assessment.completed == true
	risk_assessment_age_ok(person.risk_assessment.completion_date)
}

risk_assessment_age_ok(assessed) if {
	age_days(assessed) <= 2555 # 7 years
}

# PRA must include criminal history check and 7-year look-back
risk_assessment_complete(person) if {
	person.risk_assessment.criminal_history_check == true
	person.risk_assessment.seven_year_lookback == true
	person.risk_assessment.conducted_by_qualified_entity == true
	person.risk_assessment.documented == true
}

# PRA must be performed before granting access (except for emergencies)
pra_before_access_granted if {
	personnel_access_known
	violations := [person |
		person := input.personnel[_]
		requires_risk_assessment(person)

		# Missing completed_before_access_granted is not a pass.
		not person.risk_assessment.completed_before_access_granted == true
		not person.emergency_access_exception == true
	]
	count(violations) == 0
}

# =============================================================================
# R4: Access Management
# =============================================================================

# R4.1 - Authorize electronic access (4.1.1) and unescorted physical access
# (4.1.2) based on need

requires_access_authorization(person) if {
	_has_access(person)
}

access_authorization_documented if {
	personnel_access_known
	violations := [person |
		person := input.personnel[_]
		requires_access_authorization(person)
		not person.access_authorization.documented == true
	]
	count(violations) == 0
}

access_based_on_need_to_know if {
	personnel_access_known
	violations := [person |
		person := input.personnel[_]
		requires_access_authorization(person)
		not person.access_authorization.need_to_know_verified == true
	]
	count(violations) == 0
}

# R4.3 - Verify access privileges at least once every 15 calendar months. (Part
# 4.2 is the quarterly authorization record check, which is not implemented.)
access_review_current(person) if {
	age_days(person.access_authorization.last_review_date) <= 455
}

access_authorization_reviewed if {
	personnel_access_known
	violations := [person |
		person := input.personnel[_]
		requires_access_authorization(person)

		# A missing or unparseable last_review_date is not current.
		not access_review_current(person)
	]
	count(violations) == 0
}

# =============================================================================
# R5: Access Revocation
# =============================================================================

# R5.1 - Complete the removal of the ability for unescorted physical access and
# Interactive Remote Access within 24 hours of a termination action

access_revoked_timely_on_termination if {
	personnel_status_known
	violations := [person |
		person := input.personnel[_]
		_has_left(person)
		not access_revoked_within_24h(person)
	]
	count(violations) == 0
}

access_revoked_within_24h(person) if {
	person.access_revocation.completed == true

	# A revocation dated after the evaluation time has not been completed.
	days_between(person.termination_date, person.access_revocation.completion_date) <= 1
}

# R5.4 - Change passwords for shared accounts known to the user after a
# termination action
# Only had_shared_account_access: false excuses the password change; an absent or
# wrong-typed statement is judged (audit 2026-11-28 M5: "true", 1 or an absent flag
# skipped the check).
shared_accounts_managed if {
	personnel_status_known
	violations := [person |
		person := input.personnel[_]
		_has_left(person)
		not person.had_shared_account_access == false
		not person.shared_account.password_changed == true
	]
	count(violations) == 0
}

# R5.2 (not gating) - Reassignments or transfers: revoke access no longer needed
# by the end of the next calendar day (read here as 24 hours)
access_changed_on_role_change if {
	# an absent or non-list fact judged nothing and read as met; an empty list is a readable "no role changes"
	is_array(input.personnel_role_changes)
	violations := [change |
		change := input.personnel_role_changes[_]
		change.access_reduction_required == true
		not role_change_access_updated_timely(change)
	]
	count(violations) == 0
}

role_change_access_updated_timely(change) if {
	change.access_updated == true
	days_between(change.role_change_date, change.access_update_date) <= 1
}

# =============================================================================
# R6: Access Management for BES Cyber System Information (new in CIP-004-7)
# =============================================================================

# R6 - Documented access management program(s) to authorize, verify, and revoke
# provisioned access to BCSI. CIP-004-7 moved BCSI access here from CIP-004-6
# Parts 4.1.3, 4.4 and 5.3 and from CIP-011.
#
# Facts: input.bcsi_access.program_documented and input.bcsi_access.provisioned,
# one entry per individual with provisioned access to BCSI. An empty list states
# that nobody has provisioned access; an absent list is evidence missing.
bcsi_access_program_documented if input.bcsi_access.program_documented == true

bcsi_provisioned_collected if is_array(input.bcsi_access.provisioned)

# A termination action that has taken effect. A termination dated after the
# evaluation time is planned, not effective: the entry is still active.
bcsi_terminated(entry) if date_ns(entry.termination_date) <= now_ns

# R6.1 - Prior to provisioning, authorize based on need (6.1.1 electronic access
# to electronic BCSI, 6.1.2 physical access to physical BCSI), except for CIP
# Exceptional Circumstances
bcsi_access_authorized if {
	bcsi_provisioned_collected
	every entry in input.bcsi_access.provisioned {
		bcsi_entry_authorized(entry)
	}
}

bcsi_entry_authorized(entry) if entry.authorized_before_provisioning == true

bcsi_entry_authorized(entry) if entry.cip_exceptional_circumstance == true

# R6.2 - Verify at least once every 15 calendar months that every individual with
# provisioned access has an authorization record (6.2.1) and still needs the
# access (6.2.2)
bcsi_access_verified if {
	bcsi_provisioned_collected
	every entry in input.bcsi_access.provisioned {
		bcsi_entry_verified(entry)
	}
}

bcsi_entry_verified(entry) if bcsi_terminated(entry)

bcsi_entry_verified(entry) if {
	entry.authorization_record == true
	entry.need_verified == true
	age_days(entry.last_verification_date) <= 455
}

# R6.3 - For termination actions, remove the ability to use provisioned access to
# BCSI by the end of the next calendar day following the effective date of the
# termination action. Calendar days are taken in UTC.
bcsi_access_removed_on_termination if {
	bcsi_provisioned_collected
	every entry in input.bcsi_access.provisioned {
		bcsi_entry_removal_timely(entry)
	}
}

bcsi_removal_deadline_ns(entry) := (floor(date_ns(entry.termination_date) / ns_per_day) + 2) * ns_per_day

bcsi_entry_removal_timely(entry) if not "termination_date" in object.keys(entry)

# Still inside the window (this also covers a planned, future termination).
bcsi_entry_removal_timely(entry) if now_ns < bcsi_removal_deadline_ns(entry)

bcsi_entry_removal_timely(entry) if {
	removed_ns := date_ns(entry.access_removed_date)
	removed_ns <= now_ns
	removed_ns < bcsi_removal_deadline_ns(entry)
}

# =============================================================================
# VIOLATIONS
# =============================================================================

_findings contains v if {
	not security_awareness_program
	v := {
		"standard": "CIP-004",
		"requirement": "R1.1",
		"severity": "medium",
		"description": "Security awareness program not documented or quarterly reinforcement not established",
		"remediation": "Implement quarterly security awareness reinforcement (newsletters, email, training, etc.)",
	}
}

_findings contains v if {
	not security_awareness_current
	v := {
		"standard": "CIP-004",
		"requirement": "R1.1",
		"severity": "medium",
		"description": "Security awareness has not been reinforced within the past quarter (92 days)",
		"remediation": "Provide security awareness reinforcement within every calendar quarter",
	}
}

_findings contains v if {
	not cyber_security_training_program
	v := {
		"standard": "CIP-004",
		"requirement": "R2.1",
		"severity": "high",
		"description": "Cyber security training program not documented or missing required content areas",
		"remediation": "Establish documented training program covering all required content areas",
	}
}

_findings contains v if {
	not training_completed_for_all_authorized_personnel
	v := {
		"standard": "CIP-004",
		"requirement": "R2.3",
		"severity": "high",
		"description": "One or more authorized personnel have not completed current cyber security training",
		"remediation": "Ensure all authorized personnel complete training before access and at least once every 15 calendar months",
	}
}

_findings contains v if {
	not personnel_risk_assessments_current
	v := {
		"standard": "CIP-004",
		"requirement": "R3.5",
		"severity": "critical",
		"description": "Personnel risk assessments not current for one or more authorized personnel",
		"remediation": "Complete PRAs for all personnel with BES Cyber System access (7-year validity)",
	}
}

_findings contains v if {
	not pra_before_access_granted
	v := {
		"standard": "CIP-004",
		"requirement": "R3",
		"severity": "critical",
		"description": "Access granted to personnel before PRA was completed",
		"remediation": "Ensure PRA is completed before granting any BES Cyber System access",
	}
}

_findings contains v if {
	not access_authorization_reviewed
	v := {
		"standard": "CIP-004",
		"requirement": "R4.3",
		"severity": "high",
		"description": "Access authorizations not reviewed within 15 calendar months",
		"remediation": "Review and reauthorize access for all personnel within every 15 calendar months",
	}
}

_findings contains v if {
	not access_revoked_timely_on_termination
	v := {
		"standard": "CIP-004",
		"requirement": "R5.1",
		"severity": "critical",
		"description": "Access not revoked within 24 hours of termination for one or more personnel",
		"remediation": "Implement automated access revocation process triggered by HR termination events",
	}
}

# decisions 2026-10-19: every rule that gates compliant has a matching violation.
_findings contains v if {
	not training_records_maintained
	v := {
		"standard": "CIP-004",
		"requirement": "R2",
		"severity": "medium",
		"description": "CIP-004 R2: training records maintained requirement not met",
		"remediation": "Satisfy and evidence the training records maintained requirement (CIP-004 R2)",
	}
}

_findings contains v if {
	not access_authorization_documented
	v := {
		"standard": "CIP-004",
		"requirement": "R4.1",
		"severity": "medium",
		"description": "CIP-004 R4.1: access authorization documented requirement not met",
		"remediation": "Satisfy and evidence the access authorization documented requirement (CIP-004 R4.1)",
	}
}

_findings contains v if {
	not access_based_on_need_to_know
	v := {
		"standard": "CIP-004",
		"requirement": "R4.1",
		"severity": "medium",
		"description": "CIP-004 R4.1: access based on need to know requirement not met",
		"remediation": "Satisfy and evidence the access based on need to know requirement (CIP-004 R4.1)",
	}
}

_findings contains v if {
	not shared_accounts_managed
	v := {
		"standard": "CIP-004",
		"requirement": "R5.4",
		"severity": "medium",
		"description": "CIP-004 R5.4: shared accounts managed requirement not met",
		"remediation": "Satisfy and evidence the shared accounts managed requirement (CIP-004 R5.4)",
	}
}

# R6 (CIP-004-7): provisioned access to BES Cyber System Information.
_findings contains v if {
	not bcsi_access_program_documented
	v := {
		"standard": "CIP-004",
		"requirement": "R6",
		"severity": "high",
		"description": "Access management program for provisioned access to BCSI not documented (R6)",
		"remediation": "Document the program used to authorize, verify and revoke provisioned access to BCSI",
	}
}

_findings contains v if {
	not bcsi_provisioned_collected
	v := {
		"standard": "CIP-004",
		"requirement": "R6",
		"severity": "high",
		"description": "evidence missing — input.bcsi_access.provisioned not collected (list of individuals with provisioned access to BCSI; an empty list when there are none)",
		"remediation": "Collect the list of individuals with provisioned electronic or physical access to BCSI",
	}
}

_findings contains v if {
	some i, entry in input.bcsi_access.provisioned
	not bcsi_entry_authorized(entry)
	v := {
		"standard": "CIP-004",
		"requirement": "R6.1",
		"severity": "high",
		"description": sprintf("Access to BCSI provisioned for %v without prior authorization based on need (R6.1)", [person_label(i, entry)]),
		"remediation": "Authorize provisioned access to BCSI based on need before provisioning it",
	}
}

_findings contains v if {
	some i, entry in input.bcsi_access.provisioned
	not bcsi_entry_verified(entry)
	v := {
		"standard": "CIP-004",
		"requirement": "R6.2",
		"severity": "high",
		"description": sprintf("Provisioned access to BCSI for %v not verified within 15 calendar months (authorization record and continued need, R6.2)", [person_label(i, entry)]),
		"remediation": "Verify at least once every 15 calendar months that each individual has an authorization record and still needs the access",
	}
}

_findings contains v if {
	some i, entry in input.bcsi_access.provisioned
	not bcsi_entry_removal_timely(entry)
	v := {
		"standard": "CIP-004",
		"requirement": "R6.3",
		"severity": "critical",
		"description": sprintf("Provisioned access to BCSI for %v not removed by the end of the next calendar day after the termination action (R6.3)", [person_label(i, entry)]),
		"remediation": "Remove the individual's ability to use provisioned access to BCSI by the end of the next calendar day following the effective date of the termination action",
	}
}

# Dated evidence the recency checks read (one entry per date actually used).
person_label(i, person) := object.get(person, "person_id", sprintf("%d", [i]))

dated_evidence contains {
	"requirement": "R1.1",
	"path": "security_awareness.last_reinforcement_date",
	"value": object.get(input, ["security_awareness", "last_reinforcement_date"], null),
}

dated_evidence contains {
	"requirement": "R2.3",
	"path": sprintf("personnel[%v].cyber_security_training.last_completion_date", [person_label(i, person)]),
	"value": object.get(person, ["cyber_security_training", "last_completion_date"], null),
} if {
	some i, person in input.personnel
	requires_cybersecurity_training(person)
	person.cyber_security_training.initial_completed == true
}

dated_evidence contains {
	"requirement": "R3.5",
	"path": sprintf("personnel[%v].risk_assessment_date", [person_label(i, person)]),
	"value": object.get(person, "risk_assessment_date", null),
} if {
	some i, person in input.personnel
	requires_risk_assessment(person)
	person.risk_assessment_completed == true
}

dated_evidence contains {
	"requirement": "R3.5",
	"path": sprintf("personnel[%v].risk_assessment.completion_date", [person_label(i, person)]),
	"value": object.get(person, ["risk_assessment", "completion_date"], null),
} if {
	some i, person in input.personnel
	requires_risk_assessment(person)
	person.risk_assessment.completed == true
}

dated_evidence contains {
	"requirement": "R4.3",
	"path": sprintf("personnel[%v].access_authorization.last_review_date", [person_label(i, person)]),
	"value": object.get(person, ["access_authorization", "last_review_date"], null),
} if {
	some i, person in input.personnel
	requires_access_authorization(person)
}

dated_evidence contains {
	"requirement": "R5.1",
	"path": sprintf("personnel[%v].%s", [person_label(i, person), field.name]),
	"value": field.value,
} if {
	some i, person in input.personnel
	_has_left(person)
	person.access_revocation.completed == true
	some field in [
		{"name": "termination_date", "value": object.get(person, "termination_date", null)},
		{"name": "access_revocation.completion_date", "value": object.get(person, ["access_revocation", "completion_date"], null)},
	]
}

dated_evidence contains {
	"requirement": "R6.2",
	"path": sprintf("bcsi_access.provisioned[%v].last_verification_date", [person_label(i, entry)]),
	"value": object.get(entry, "last_verification_date", null),
} if {
	some i, entry in input.bcsi_access.provisioned
	not bcsi_terminated(entry)
}

dated_evidence contains {
	"requirement": "R6.3",
	"path": sprintf("bcsi_access.provisioned[%v].access_removed_date", [person_label(i, entry)]),
	"value": entry.access_removed_date,
} if {
	some i, entry in input.bcsi_access.provisioned
	"access_removed_date" in object.keys(entry)
}

# A recorded termination date that is not a date leaves Part 6.3 undecidable.
_findings contains v if {
	some i, entry in input.bcsi_access.provisioned
	"termination_date" in object.keys(entry)
	not date_ns(entry.termination_date)
	v := {
		"standard": "CIP-004",
		"requirement": "R6.3",
		"severity": "medium",
		"description": sprintf("evidence missing — input.bcsi_access.provisioned[%v].termination_date not an RFC 3339 date", [person_label(i, entry)]),
		"remediation": "Record the effective date of the termination action as an RFC 3339 timestamp",
	}
}

# A dated record that is absent, not a date, or later than the evaluation time
# gets its own finding, so missing evidence is not reported as "overdue" and a
# future date is never read as a completed activity.
_findings contains v if {
	some e in dated_evidence
	date_problem(e.value) == "missing"
	v := {
		"standard": "CIP-004",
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
		"standard": "CIP-004",
		"requirement": e.requirement,
		"severity": "high",
		"description": sprintf("input.%s (%v) is later than the evaluation time — a future date is not evidence of a completed activity", [e.path, e.value]),
		"remediation": sprintf("Record in input.%s the date the activity was actually completed", [e.path]),
	}
}

# =============================================================================
# OVERALL COMPLIANCE
# =============================================================================

# CIP-004-7 section 4.2.3.5 exempts "Responsible Entities that identify that they have no BES Cyber Systems categorized as
# high impact or medium impact" (https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-004-7.pdf). With
# an inventory (input.bes_cyber_systems) in which every system is readable and rated low, and no system rated high or
# medium elsewhere in the input, no requirement of this standard applies. Without an inventory the standard is judged.
violations contains v if {
	some v in _findings
	not _every_system_rated_low
}

default compliant := false

compliant if _every_system_rated_low

compliant if {
	security_awareness_program
	security_awareness_current
	cyber_security_training_program
	training_completed_for_all_authorized_personnel
	training_records_maintained
	personnel_risk_assessments_current
	pra_before_access_granted
	access_authorization_documented
	access_based_on_need_to_know
	access_authorization_reviewed
	access_revoked_timely_on_termination
	shared_accounts_managed
	bcsi_access_program_documented
	bcsi_access_authorized
	bcsi_access_verified
	bcsi_access_removed_on_termination
}

# The roster for the summary counts; personnel: null left count() undefined and the whole
# report with it (audit 2026-11-28 M5).
_personnel_list := input.personnel if is_array(input.personnel)

else := []

report := {
	"standard": "CIP-004-7",
	"title": "Personnel & Training",
	"compliant": compliant,
	"applicable": _every_system_rated_low == false,
	"requirements": {
		"R1_1_security_awareness_program": security_awareness_program,
		"R1_1_awareness_current": security_awareness_current,
		"R2_1_training_program": cyber_security_training_program,
		"R2_3_training_completed": training_completed_for_all_authorized_personnel,
		"R2_records_maintained": training_records_maintained,
		"R3_5_pra_current": personnel_risk_assessments_current,
		"R3_pra_before_access": pra_before_access_granted,
		"R4_1_access_authorized": access_authorization_documented,
		"R4_1_need_to_know_verified": access_based_on_need_to_know,
		"R4_3_access_reviewed": access_authorization_reviewed,
		"R5_1_revocation_timely": access_revoked_timely_on_termination,
		"R5_4_shared_accounts_managed": shared_accounts_managed,
		"R6_bcsi_program_documented": bcsi_access_program_documented,
		"R6_1_bcsi_access_authorized": bcsi_access_authorized,
		"R6_2_bcsi_access_verified": bcsi_access_verified,
		"R6_3_bcsi_access_removed_on_termination": bcsi_access_removed_on_termination,
	},
	"personnel_summary": {
		"total_personnel": count(_personnel_list),
		"authorized_electronic": count([p | p := input.personnel[_]; _key(p.access_level) == "authorized_electronic_access"]),
		"authorized_physical": count([p | p := input.personnel[_]; _key(p.access_level) == "authorized_unescorted_physical_access"]),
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

_not_applicable contains k if {
	some k, _ in _scored_requirements
	_every_system_rated_low
}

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
	"R2 Part 2.2 (training completed before access is granted)",
	"R4 Part 4.2 (quarterly verification of authorization records)",
	"R5 Part 5.3 (revoke non-shared user accounts within 30 days of a termination)",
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

default _every_system_rated_low := false

_every_system_rated_low if {
	is_array(input.bes_cyber_systems)
	count(input.bes_cyber_systems) > 0
	every system in input.bes_cyber_systems {
		_exemption_rating(system) == "low"
	}
	not _rated_higher_elsewhere
}

# The rating under impact_categorization or impact_level, letter case and blanks apart; two different ratings, or none
# that is a text, are no rating.
_exemption_rating(row) := r if {
	stated := {lower(trim_space(row[k])) | some k in ["impact_categorization", "impact_level"]; is_string(row[k])}
	count(stated) == 1
	some r in stated
	count([k | some k in ["impact_categorization", "impact_level"]; k in object.keys(row)]) == count([k | some k in ["impact_categorization", "impact_level"]; is_string(row[k])])
} else := null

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
	"R1_1_security_awareness_program": {"requirement": ["R1.1"], "basis": "attestation", "evidence": [["security_awareness"]], "profile": ["high", "medium"]},
	"R1_1_awareness_current": {"requirement": ["R1.1"], "basis": "evidence", "evidence": [["security_awareness"]], "profile": ["high", "medium"]},
	"R2_1_training_program": {"requirement": ["R2.1"], "basis": "attestation", "evidence": [["cyber_security_training"]], "profile": ["high", "medium"]},
	"R2_3_training_completed": {"requirement": ["R2.3"], "basis": "evidence", "evidence": [["personnel"]], "profile": ["high", "medium"]},
	"R2_records_maintained": {"requirement": ["R2"], "basis": "evidence", "evidence": [["personnel"]], "profile": ["high", "medium"]},
	"R3_5_pra_current": {"requirement": ["R3.5"], "basis": "evidence", "evidence": [["personnel"]], "profile": ["high", "medium"]},
	"R3_pra_before_access": {"requirement": ["R3"], "basis": "evidence", "evidence": [["personnel"]], "profile": ["high", "medium"]},
	"R4_1_access_authorized": {"requirement": ["R4.1"], "basis": "evidence", "evidence": [["personnel"]], "profile": ["high", "medium"]},
	"R4_1_need_to_know_verified": {"requirement": ["R4.1"], "basis": "evidence", "evidence": [["personnel"]], "profile": ["high", "medium"]},
	"R4_3_access_reviewed": {"requirement": ["R4.3"], "basis": "evidence", "evidence": [["personnel"]], "profile": ["high", "medium"]},
	"R5_1_revocation_timely": {"requirement": ["R5.1"], "basis": "evidence", "evidence": [["personnel"]], "profile": ["high", "medium"]},
	"R5_4_shared_accounts_managed": {"requirement": ["R5.4"], "basis": "evidence", "evidence": [["personnel"]], "profile": ["high", "medium"]},
	"R6_bcsi_program_documented": {"requirement": ["R6"], "basis": "attestation", "evidence": [["bcsi_access"]], "profile": ["high", "medium"]},
	"R6_1_bcsi_access_authorized": {"requirement": ["R6.1", "R6"], "basis": "evidence", "evidence": [["bcsi_access", "provisioned"]], "profile": ["high", "medium"]},
	"R6_2_bcsi_access_verified": {"requirement": ["R6.2", "R6"], "basis": "evidence", "evidence": [["bcsi_access", "provisioned"]], "profile": ["high", "medium"]},
	"R6_3_bcsi_access_removed_on_termination": {"requirement": ["R6.3", "R6"], "basis": "evidence", "evidence": [["bcsi_access", "provisioned"]], "profile": ["high", "medium"]},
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
