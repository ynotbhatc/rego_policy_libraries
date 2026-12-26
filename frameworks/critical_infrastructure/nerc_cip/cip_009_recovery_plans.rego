# METADATA
# title: "CIP-009-6: Recovery Plans for BES Cyber Systems"
# custom:
#   class: ot
#   framework: nerc_cip
#   source: nerc
#   domains: [ot, energy, bulk-electric]
#   coverage:
#     checks: 31
#     cited: 12
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package nerc_cip.cip_009

import rego.v1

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

# fail-closed: these booleans are referenced by the report and must be false, not undefined, without facts
default activation_criteria_tested := false

default backup_processes_documented := false

default backup_testing_performed := false

default log_preservation_process := false

default network_reconnection_process := false

default plans_communicated := false

default post_event_plan_updates := false

default recovery_plan_activation_criteria := false

default recovery_plan_roles_defined := false

default recovery_plans_current := false

default recovery_plans_documented := false

default recovery_testing_performed := false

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

# CIP-009-6: Recovery Plans for BES Cyber Systems
# Requirement: Recovery plans for BES Cyber Systems to support the
# continued stability, operability, and reliability of the Bulk Electric System.
#
# NERC Standards Reference: CIP-009-6
# (mandatory and enforceable in the United States; CIP-009-7.1 is approved with
# an effective date of 2028-07-01).
# Source: https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-009-6.pdf
#
# Requirement parts of CIP-009-6 and the checks that read them:
#   R1  recovery plan: 1.1 activation conditions, 1.2 roles, 1.3 backup and
#       storage, 1.4 verification of backups (inside the 1.3 check), 1.5 data
#       preservation
#   R2  implementation and testing: 2.1 plan test every 15 calendar months, 2.2
#       test of recovery information every 15 calendar months, 2.3 operational
#       exercise every 36 calendar months (not implemented)
#   R3  plan review, update and communication: 3.1 within 90 days of a test or
#       recovery, 3.2 within 60 days of a change (not implemented)
#
# CIP-009-6 has no periodic plan review, no network reconnection part and no
# activation-criteria test. Those checks are kept as supporting checks and say so.

# =============================================================================
# R1: Recovery Plans
# =============================================================================

# R1 - One or more documented recovery plans that collectively include:

# R1.1 - Conditions for activating the plans
recovery_plan_activation_criteria if {
	input.recovery_plans.activation_criteria_documented == true
	input.recovery_plans.decision_authority_identified == true
}

# R1.2 - Roles and responsibilities of individuals
recovery_plan_roles_defined if {
	input.recovery_plans.roles_and_responsibilities.defined == true
	input.recovery_plans.roles_and_responsibilities.primary_lead.designated == true
	input.recovery_plans.roles_and_responsibilities.contact_list_current == true
}

# R1.3 - One or more processes for the backup and storage of information
# required to recover BES Cyber System functionality
backup_processes_documented if {
	bes_inventory_present
	violations := [system |
		system := input.bes_cyber_systems[_]
		_in_scope(system)
		not backup_procedures_adequate(system)
	]
	count(violations) == 0
}

backup_procedures_adequate(system) if {
	backup := input.backup_procedures[system.system_id]
	backup.procedures_documented == true
	backup.backup_schedule_defined == true
	backup.backup_frequency_appropriate == true
	backup.backup_testing_performed == true
	backup.offsite_storage_implemented == true
	backup.backup_integrity_verification == true
}

# R1.5 - One or more processes to preserve data for determining the cause of a
# Cyber Security Incident that triggers activation of the plan
log_preservation_process if {
	input.recovery_plans.log_preservation.process_documented == true
	input.recovery_plans.log_preservation.forensic_preservation_addressed == true
}

# R1 (supporting) - Process to reestablish network connectivity; not a numbered
# part of CIP-009-6
network_reconnection_process if {
	input.recovery_plans.network_reconnection.process_documented == true
	input.recovery_plans.network_reconnection.validation_steps_defined == true
	input.recovery_plans.network_reconnection.security_verification == true
}

# Each system must have a recovery plan
recovery_plans_documented if {
	bes_inventory_present
	violations := [system |
		system := input.bes_cyber_systems[_]
		_in_scope(system)
		not recovery_plan_exists(system)
	]
	count(violations) == 0
}

recovery_plan_exists(system) if {
	plan := input.recovery_plans[system.system_id]
	plan.documented == true
	plan.procedures_defined == true
	plan.contact_information_current == true
	plan.recovery_time_objectives_defined == true
}

# =============================================================================
# R3: Plan Review, Update and Communication
# =============================================================================

# R3 (supporting) - Recovery plans reviewed within 15 calendar months. CIP-009-6
# has no periodic review; R3 is event-driven (Parts 3.1 and 3.2).
recovery_plans_current if {
	bes_inventory_present

	# input.recovery_plans also holds scalar plan-wide settings, so review currency
	# is judged per high/medium system plan, not over every value in the object.
	violations := [system |
		system := input.bes_cyber_systems[_]
		_in_scope(system)
		not recovery_plan_current(system)
	]
	count(violations) == 0
}

recovery_plan_current(system) if {
	age_days(input.recovery_plans[system.system_id].last_review_date) <= 455
}

# R3.1 - After a recovery plan test or actual recovery, update the plan within
# 90 days. Applicability must be declared: `qualifying_recovery_events: false`
# (or an empty list) states that none occurred; an absent key is "applicability
# not determined" and fails closed.
post_event_plan_updates if {
	input.qualifying_recovery_events == false
}

post_event_plan_updates if {
	is_array(input.qualifying_recovery_events)
	every event in input.qualifying_recovery_events {
		event.plan_review_triggered == true

		# A review dated after the evaluation time has not been completed.
		days_between(event.event_date, event.plan_review_completion_date) <= 90
	}
}

recovery_events_undeclared if object.get(input, "qualifying_recovery_events", null) == null

# R3.1 - Notify each person or group with a defined role of the plan updates
# (Part 3.1.3)
plans_communicated if {
	is_array(input.recovery_team)
	count(input.recovery_team) > 0
	violations := [member |
		member := input.recovery_team[_]
		not member.plan_communicated == true
	]
	count(violations) == 0
}

# =============================================================================
# R2: Recovery Plan Testing
# =============================================================================

# R2.1 - Test the recovery plan(s) at least once every 15 calendar months
recovery_testing_performed if {
	bes_inventory_present
	violations := [system |
		system := input.bes_cyber_systems[_]
		_in_scope(system)
		not recovery_testing_current(system)
	]
	count(violations) == 0
}

recovery_testing_current(system) if {
	testing := input.recovery_testing[system.system_id]
	age_days(testing.last_test_date) <= 455
	testing.test_documented == true
	testing.issues_resolved == true
}

# R2.2 - Test a representative sample of the information used to recover BES
# Cyber System functionality at least once every 15 calendar months
backup_testing_performed if {
	bes_inventory_present
	violations := [system |
		system := input.bes_cyber_systems[_]
		_in_scope(system)
		not backup_test_current(system)
	]
	count(violations) == 0
}

backup_test_current(system) if {
	backup := input.backup_procedures[system.system_id]
	age_days(backup.last_test_date) <= 455
	backup.test_documented == true
	backup.restoration_verified == true
}

# R2 (supporting) - Activation criteria tested; not a numbered part of CIP-009-6
# (Part 2.3 is the 36 calendar month operational exercise)
activation_criteria_tested if {
	input.recovery_plans.activation_criteria_tested == true
	age_days(input.recovery_plans.last_activation_test_date) <= 455
}

# Dated evidence the recency checks read.
dated_evidence contains {
	"requirement": "R2",
	"path": "recovery_plans.last_activation_test_date",
	"value": object.get(input, ["recovery_plans", "last_activation_test_date"], null),
}

dated_evidence contains {
	"requirement": e.requirement,
	"path": sprintf("%s[%v].%s", [e.collection, system.system_id, e.field]),
	"value": object.get(input, [e.collection, system.system_id, e.field], null),
} if {
	some system in input.bes_cyber_systems
	_in_scope(system)
	some e in [
		{"requirement": "R3", "collection": "recovery_plans", "field": "last_review_date"},
		{"requirement": "R2.1", "collection": "recovery_testing", "field": "last_test_date"},
		{"requirement": "R2.2", "collection": "backup_procedures", "field": "last_test_date"},
	]
}

dated_evidence contains {
	"requirement": "R3.1",
	"path": sprintf("qualifying_recovery_events[%v].%s", [object.get(event, "event_id", i), field]),
	"value": object.get(event, field, null),
} if {
	some i, event in input.qualifying_recovery_events
	event.plan_review_triggered == true
	some field in ["event_date", "plan_review_completion_date"]
}

# =============================================================================
# VIOLATIONS
# =============================================================================

_findings contains v if {
	not recovery_plans_documented
	v := {
		"standard": "CIP-009",
		"requirement": "R1",
		"severity": "high",
		"description": "Recovery plans not documented for one or more High/Medium Impact BES Cyber Systems",
		"remediation": "Develop recovery plans for all applicable BES Cyber Systems",
	}
}

_findings contains v if {
	not backup_processes_documented
	v := {
		"standard": "CIP-009",
		"requirement": "R1.3",
		"severity": "high",
		"description": "Backup procedures not documented or missing required elements for some systems",
		"remediation": "Document backup procedures with schedule, offsite storage, and integrity verification",
	}
}

_findings contains v if {
	not recovery_plan_activation_criteria
	v := {
		"standard": "CIP-009",
		"requirement": "R1.1",
		"severity": "medium",
		"description": "Recovery plan activation criteria not documented",
		"remediation": "Document criteria and decision authority for activating recovery plans",
	}
}

_findings contains v if {
	not recovery_plans_current
	v := {
		"standard": "CIP-009",
		"requirement": "R3",
		"severity": "medium",
		"description": "One or more recovery plans not reviewed within 15 calendar months (R3 supporting check: CIP-009-6 has no periodic review)",
		"remediation": "Review, update, and communicate all recovery plans within 15 calendar months",
	}
}

_findings contains v if {
	recovery_events_undeclared
	v := {
		"standard": "CIP-009",
		"requirement": "R3.1",
		"severity": "medium",
		"description": "CIP-009 R3.1: applicability not determined — qualifying_recovery_events not declared",
		"remediation": "Declare qualifying_recovery_events as a list of recovery plan tests and actual recoveries, or set it to false when none occurred",
	}
}

_findings contains v if {
	not recovery_events_undeclared
	not post_event_plan_updates
	v := {
		"standard": "CIP-009",
		"requirement": "R3.1",
		"severity": "medium",
		"description": "Recovery plan not reviewed and updated within 90 days after a qualifying event",
		"remediation": "Complete the post-event plan review and update within 90 days",
	}
}

_findings contains v if {
	not recovery_testing_performed
	v := {
		"standard": "CIP-009",
		"requirement": "R2.1",
		"severity": "high",
		"description": "Recovery plan not tested within 15 calendar months for one or more systems",
		"remediation": "Test recovery plans at least every 15 calendar months per documented test plan",
	}
}

_findings contains v if {
	not backup_testing_performed
	v := {
		"standard": "CIP-009",
		"requirement": "R2.2",
		"severity": "high",
		"description": "Backup restoration not tested within 15 calendar months for some systems",
		"remediation": "Test backup restoration for all applicable systems within 15 calendar months",
	}
}

# decisions 2026-10-19: every rule that gates compliant has a matching violation.
_findings contains v if {
	not recovery_plan_roles_defined
	v := {
		"standard": "CIP-009",
		"requirement": "R1.2",
		"severity": "medium",
		"description": "CIP-009 R1.2: recovery plan roles defined requirement not met",
		"remediation": "Satisfy and evidence the recovery plan roles defined requirement (CIP-009 R1.2)",
	}
}

_findings contains v if {
	not log_preservation_process
	v := {
		"standard": "CIP-009",
		"requirement": "R1.5",
		"severity": "medium",
		"description": "CIP-009 R1.5: log preservation process requirement not met",
		"remediation": "Satisfy and evidence the log preservation process requirement (CIP-009 R1.5)",
	}
}

_findings contains v if {
	not network_reconnection_process
	v := {
		"standard": "CIP-009",
		"requirement": "R1",
		"severity": "medium",
		"description": "CIP-009 R1: network reconnection process requirement not met",
		"remediation": "Satisfy and evidence the network reconnection process requirement (CIP-009 R1)",
	}
}

_findings contains v if {
	not plans_communicated
	v := {
		"standard": "CIP-009",
		"requirement": "R3.1",
		"severity": "medium",
		"description": "CIP-009 R3.1: plans communicated requirement not met",
		"remediation": "Satisfy and evidence the plans communicated requirement (CIP-009 R3.1)",
	}
}

_findings contains v if {
	not activation_criteria_tested
	v := {
		"standard": "CIP-009",
		"requirement": "R2",
		"severity": "medium",
		"description": "CIP-009 R2: activation criteria tested requirement not met",
		"remediation": "Satisfy and evidence the activation criteria tested requirement (CIP-009 R2)",
	}
}

# A dated record that is absent, not a date, or later than the evaluation time
# gets its own finding, so missing evidence is not reported as "overdue" and a
# future date is never read as a completed activity.
_findings contains v if {
	some e in dated_evidence
	date_problem(e.value) == "missing"
	v := {
		"standard": "CIP-009",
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
		"standard": "CIP-009",
		"requirement": e.requirement,
		"severity": "high",
		"description": sprintf("input.%s (%v) is later than the evaluation time — a future date is not evidence of a completed activity", [e.path, e.value]),
		"remediation": sprintf("Record in input.%s the date the activity was actually completed", [e.path]),
	}
}

# =============================================================================
# OVERALL COMPLIANCE
# =============================================================================

# CIP-009-6 section 4.2.3.5 exempts "Responsible Entities that identify that they have no BES Cyber Systems categorized as
# high impact or medium impact according to the CIP-002 identification and categorization processes", and every
# Applicable Systems column of its tables starts at medium impact
# (https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-009-6.pdf). With an inventory in which
# every system is readable and rated low, no requirement of this standard applies. One system without a readable
# rating, or an empty or missing inventory, keeps all of them in scope.
violations contains v if {
	some v in _findings
	not _every_system_rated_low
}

default compliant := false

compliant if _every_system_rated_low

compliant if {
	recovery_plans_documented
	recovery_plan_activation_criteria
	recovery_plan_roles_defined
	backup_processes_documented
	log_preservation_process
	network_reconnection_process
	recovery_plans_current
	plans_communicated
	recovery_testing_performed
	backup_testing_performed
	activation_criteria_tested
	post_event_plan_updates
}

report := {
	"standard": "CIP-009-6",
	"title": "Recovery Plans for BES Cyber Systems",
	"compliant": compliant,
	"applicable": _every_system_rated_low == false,
	"requirements": {
		"R1_plans_documented": recovery_plans_documented,
		"R1_1_activation_criteria": recovery_plan_activation_criteria,
		"R1_2_roles_defined": recovery_plan_roles_defined,
		"R1_3_backup_processes": backup_processes_documented,
		"R1_5_log_preservation": log_preservation_process,
		"R1_supporting_network_reconnection": network_reconnection_process,
		"R2_1_recovery_tested": recovery_testing_performed,
		"R2_2_backup_tested": backup_testing_performed,
		"R2_supporting_activation_criteria_tested": activation_criteria_tested,
		"R3_1_post_event_updates": post_event_plan_updates,
		"R3_1_plans_communicated": plans_communicated,
		"R3_supporting_plans_current": recovery_plans_current,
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
	"R2 Part 2.3 (operational exercise every 36 calendar months, high impact)",
	"R3 Part 3.2 (update the plan within 60 days of a change in roles, groups or technology)",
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
	"R1_plans_documented": {"requirement": ["R1"], "basis": "attestation", "evidence": [["bes_cyber_systems"], ["recovery_plans"]], "profile": ["high", "medium"]},
	"R1_1_activation_criteria": {"requirement": ["R1.1"], "basis": "attestation", "evidence": [["recovery_plans"]], "profile": ["high", "medium"]},
	"R1_2_roles_defined": {"requirement": ["R1.2"], "basis": "attestation", "evidence": [["recovery_plans"]], "profile": ["high", "medium"]},
	"R1_3_backup_processes": {"requirement": ["R1.3"], "basis": "evidence", "evidence": [["bes_cyber_systems"], ["backup_procedures"]], "profile": ["high", "medium"]},
	"R1_5_log_preservation": {"requirement": ["R1.5"], "basis": "attestation", "evidence": [["recovery_plans"]], "profile": ["high", "medium"]},
	"R1_supporting_network_reconnection": {"requirement": ["R1"], "basis": "attestation", "evidence": [["recovery_plans"]], "profile": ["high", "medium"]},
	"R2_1_recovery_tested": {"requirement": ["R2.1"], "basis": "evidence", "evidence": [["bes_cyber_systems"], ["recovery_testing"]], "profile": ["high", "medium"]},
	"R2_2_backup_tested": {"requirement": ["R2.2"], "basis": "evidence", "evidence": [["bes_cyber_systems"], ["backup_procedures"]], "profile": ["high", "medium"]},
	"R2_supporting_activation_criteria_tested": {"requirement": ["R2"], "basis": "evidence", "evidence": [["recovery_plans", "last_activation_test_date"]], "profile": ["high", "medium"]},
	"R3_1_post_event_updates": {"requirement": ["R3.1"], "basis": "evidence", "evidence": [["qualifying_recovery_events"]], "profile": ["high", "medium"]},
	"R3_1_plans_communicated": {"requirement": ["R3.1"], "basis": "evidence", "evidence": [["recovery_team"]], "profile": ["high", "medium"]},
	"R3_supporting_plans_current": {"requirement": ["R3"], "basis": "evidence", "evidence": [["bes_cyber_systems"], ["recovery_plans"]], "profile": ["high", "medium"]},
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
