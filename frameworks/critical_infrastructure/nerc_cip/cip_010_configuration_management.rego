# METADATA
# title: "CIP-010-4: Configuration Change Management and Vulnerability Assessments"
# custom:
#   class: ot
#   framework: nerc_cip
#   source: nerc
#   domains: [ot, energy, bulk-electric]
#   coverage:
#     checks: 28
#     cited: 12
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package nerc_cip.cip_010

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
default active_vulnerability_monitoring := false

default authenticated_scanning_used := false

default baseline_configurations_established := false

default change_management_process_documented := false

default configuration_changes_authorized := false

default configuration_monitoring_timely := false

default post_change_assessment := false

default software_integrity_verification := false

default transient_asset_config_managed := false

default unauthorized_change_monitoring := false

default vulnerability_assessments_performed := false

default vulnerability_remediation_tracked := false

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

# CIP-010-4: Configuration Change Management and Vulnerability Assessments
# Requirement: Prevent and detect unauthorized changes to BES Cyber Systems
# by specifying configuration change management and vulnerability assessment
# requirements.
#
# NERC Standards Reference: CIP-010-4
# (mandatory and enforceable in the United States; CIP-010-5 is approved with an
# effective date of 2028-07-01).
# Source: https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-010-4.pdf
#
# Requirement parts of CIP-010-4 and the checks that read them:
#   R1  change management: 1.1 baseline configuration (1.1.1-1.1.5), 1.2 authorize
#       and document changes, 1.3 update the baseline within 30 days (inside the
#       1.2 check), 1.4 verify security controls after a change, 1.5 test changes
#       (not implemented), 1.6 software source identity and integrity
#   R2  2.1 monitor for baseline changes at least once every 35 calendar days
#   R3  vulnerability assessments: 3.1 every 15 calendar months, 3.2 active
#       assessment every 36 calendar months (not implemented), 3.3 before adding
#       a new Cyber Asset (not implemented), 3.4 results and action plan
#   R4  Transient Cyber Assets and Removable Media (Attachment 1)
#
# Monitoring of vulnerability announcements is not a numbered part of CIP-010-4
# (patch source tracking is CIP-007-6 R2 Part 2.1); it is kept as a supporting
# check under R3 and says so.

# =============================================================================
# R1: Configuration Change Management
# =============================================================================

# R1 - Documented configuration change management process
change_management_process_documented if {
	input.configuration_change_management.process_documented == true
	input.configuration_change_management.approval_process_defined == true
	input.configuration_change_management.testing_requirements_defined == true
	input.configuration_change_management.rollback_procedures_defined == true
}

# R1.1 - Baseline configuration for each applicable BES Cyber System
baseline_configurations_established if {
	bes_inventory_present
	violations := [system |
		system := input.bes_cyber_systems[_]
		_in_scope(system)
		not baseline_configuration_exists(system)
	]
	count(violations) == 0
}

baseline_configuration_exists(system) if {
	baseline := input.baseline_configurations[system.system_id]
	baseline.documented == true
	baseline.current == true
	baseline.authorized == true
	baseline.change_controlled == true

	# Baseline must include: OS/firmware, commercially available software, custom software,
	# logical network accessible ports, security patches
	baseline.includes_os_firmware == true
	baseline.includes_commercial_software == true
	baseline.includes_logical_ports == true
	baseline.includes_security_patches == true
}

# R1.2 - Authorize and document changes that deviate from the baseline (with
# Part 1.3, baseline updated after the change)
# The change list is a declared list: [] states there were no changes; absent or not a
# list is evidence missing (audit 2026-11-28 M5: R1.2 and R1.4 passed on an absent list).
configuration_changes_authorized if {
	is_array(input.configuration_changes)
	violations := [change |
		change := input.configuration_changes[_]
		not change_control_adequate(change)
	]
	count(violations) == 0
}

change_control_adequate(change) if {
	change.approval_required == true
	change.approval_documented == true
	change.testing_performed == true
	change.implementation_documented == true
	change.rollback_plan_defined == true
	change.post_implementation_baseline_update == true
}

# R2.1 - Monitor for changes to the baseline configuration; document and
# investigate detected unauthorized changes
# Part 2.1 applies to "High Impact BES Cyber Systems and their associated: 1. EACMS; and 2. PCA" (CIP-010-4 Table R2,
# https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-010-4.pdf): not to medium impact. A system
# without a readable rating may be high impact and is judged.
_high_scope(system) if not _rating(system) in {"medium", "low"}

_monitoring_applicable if {
	some system in input.bes_cyber_systems
	_high_scope(system)
}

unauthorized_change_monitoring if {
	bes_inventory_present

	# Judge only high impact systems: Part 2.1 does not apply to the others.
	every system in [s | some s in input.bes_cyber_systems; _high_scope(s)] {
		sys_monitoring := input.configuration_monitoring[system.system_id]
		sys_monitoring.enabled == true
		sys_monitoring.change_detection == true
		sys_monitoring.alerting_configured == true
		sys_monitoring.baseline_comparison == true
	}
}

# R3 (supporting) - Monitor for vulnerability announcements; not a numbered
# part of CIP-010-4
active_vulnerability_monitoring if {
	input.vulnerability_monitoring.ics_cert_monitoring == true
	input.vulnerability_monitoring.vendor_advisories_monitored == true
	input.vulnerability_monitoring.response_process_documented == true
}

# R1.6 - Verify the identity of the software source (1.6.1) and the integrity of
# the software (1.6.2)
software_integrity_verification if {
	input.software_integrity.verification_process_documented == true
	input.software_integrity.hash_verification == true
	input.software_integrity.vendor_verification == true
}

# =============================================================================
# R2: Configuration Monitoring
# =============================================================================

# R2.1 - ...at least once every 35 calendar days
configuration_monitoring_timely if {
	bes_inventory_present
	every system in [s | some s in input.bes_cyber_systems; _high_scope(s)] {
		sys_monitoring := input.configuration_monitoring[system.system_id]
		age_days(sys_monitoring.last_review_date) <= 35
	}
}

# =============================================================================
# R3: Vulnerability Assessments
# =============================================================================

# R3.1 - Conduct vulnerability assessments at least every 15 calendar months
vulnerability_assessments_performed if {
	bes_inventory_present
	violations := [system |
		system := input.bes_cyber_systems[_]
		_in_scope(system)
		not vulnerability_assessment_current(system)
	]
	count(violations) == 0
}

vulnerability_assessment_current(system) if {
	assessment := input.vulnerability_assessments[system.system_id]
	age_days(assessment.completion_date) <= 455 # 15 calendar months
	assessment.documented == true
	assessment.remediation_plan_exists == true
}

# R3.4 - Document the results and the action plan to remediate or mitigate the
# vulnerabilities identified
# Assessments are keyed by system_id; a value that is not an object is not a result set
# (audit 2026-11-28 M5: [] passed as a vacuous every).
vulnerability_remediation_tracked if {
	is_object(input.vulnerability_assessments)
	every assessment in input.vulnerability_assessments {
		assessment.vulnerabilities_tracked == true
		assessment.remediation_status_documented == true
		assessment.risk_accepted_documented_if_not_remediated == true
	}
}

# R3 (advisory) - Where possible, perform authenticated scanning. Not a numbered
# part: Part 3.2 is an active assessment every 36 calendar months.
# ADVISORY (decisions 2026-10-19): "where possible" is not a "shall", so this is
# reported in `requirements` but deliberately does not feed `compliant`.
authenticated_scanning_used if {
	bes_inventory_present
	every system in [s | some s in input.bes_cyber_systems; _in_scope(s)] {
		sys_scan := input.vulnerability_assessments[system.system_id]
		sys_scan.authenticated_scan_used == true
	}
}

# R1.4 - After a change, verify that the required cyber security controls are
# not adversely affected (read here from the post-change assessment flag)
# Only a change declared not major (is_major_change: false) skips the check; an absent or
# wrong-typed flag is judged (audit 2026-11-28 M5: "true" and an absent flag skipped it).
post_change_assessment if {
	is_array(input.configuration_changes)
	violations := [change |
		change := input.configuration_changes[_]
		not change.is_major_change == false
		not change.post_change_vulnerability_assessment_performed == true
	]
	count(violations) == 0
}

# =============================================================================
# R4: Transient Cyber Assets (TCA) Configuration (Attachment 1)

# Dated evidence the recency checks read.
dated_evidence contains {
	"requirement": e.requirement,
	"path": sprintf("%s[%v].%s", [e.collection, system.system_id, e.field]),
	"value": object.get(input, [e.collection, system.system_id, e.field], null),
} if {
	some system in input.bes_cyber_systems
	_in_scope(system)
	e := {"requirement": "R3.1", "collection": "vulnerability_assessments", "field": "completion_date"}
}

dated_evidence contains {
	"requirement": "R2.1",
	"path": sprintf("configuration_monitoring[%v].last_review_date", [system.system_id]),
	"value": object.get(input, ["configuration_monitoring", system.system_id, "last_review_date"], null),
} if {
	some system in input.bes_cyber_systems
	_high_scope(system)
}

# =============================================================================

# Transient Cyber Assets connected to High/Medium Impact BES Cyber Systems
transient_asset_config_managed if {
	input.transient_cyber_assets.config_management.policy_documented == true
	input.transient_cyber_assets.config_management.inventory_maintained == true
	input.transient_cyber_assets.config_management.security_controls_applied == true
}

# =============================================================================
# VIOLATIONS
# =============================================================================

_findings contains v if {
	not change_management_process_documented
	v := {
		"standard": "CIP-010",
		"requirement": "R1",
		"severity": "high",
		"description": "Configuration change management process not documented",
		"remediation": "Document change management process with approval, testing, and rollback requirements",
	}
}

_findings contains v if {
	not baseline_configurations_established
	v := {
		"standard": "CIP-010",
		"requirement": "R1.1",
		"severity": "critical",
		"description": "Baseline configurations not established for one or more High/Medium Impact BES Cyber Systems",
		"remediation": "Establish and maintain baseline configurations including OS, software, ports, and patches",
	}
}

_findings contains v if {
	not configuration_changes_authorized
	v := {
		"standard": "CIP-010",
		"requirement": "R1.2",
		"severity": "critical",
		"description": "Unauthorized configuration changes detected or change control process inadequate",
		"remediation": "Implement change control requiring authorization, testing, documentation, and baseline update",
	}
}

_findings contains v if {
	not unauthorized_change_monitoring
	v := {
		"standard": "CIP-010",
		"requirement": "R2.1",
		"severity": "high",
		"description": "Unauthorized change monitoring not implemented for all applicable systems",
		"remediation": "Implement continuous monitoring comparing current configuration to authorized baseline",
	}
}

_findings contains v if {
	not configuration_monitoring_timely
	v := {
		"standard": "CIP-010",
		"requirement": "R2.1",
		"severity": "high",
		"description": "Configuration monitoring review not performed within 35 days for some systems",
		"remediation": "Perform configuration monitoring review at least every 35 days",
	}
}

_findings contains v if {
	not vulnerability_assessments_performed
	v := {
		"standard": "CIP-010",
		"requirement": "R3.1",
		"severity": "high",
		"description": "Vulnerability assessments not performed within 15 calendar months for some systems",
		"remediation": "Conduct vulnerability assessments at least every 15 calendar months",
	}
}

_findings contains v if {
	not vulnerability_remediation_tracked
	v := {
		"standard": "CIP-010",
		"requirement": "R3.4",
		"severity": "high",
		"description": "Identified vulnerabilities not being tracked and remediated",
		"remediation": "Track all identified vulnerabilities with remediation status; document accepted risks",
	}
}

# decisions 2026-10-19: every rule that gates compliant has a matching violation.
_findings contains v if {
	not active_vulnerability_monitoring
	v := {
		"standard": "CIP-010",
		"requirement": "R3",
		"severity": "medium",
		"description": "CIP-010 R3: active vulnerability monitoring requirement not met",
		"remediation": "Satisfy and evidence the active vulnerability monitoring requirement (CIP-010 R3)",
	}
}

_findings contains v if {
	not software_integrity_verification
	v := {
		"standard": "CIP-010",
		"requirement": "R1.6",
		"severity": "medium",
		"description": "CIP-010 R1.6: software integrity verification requirement not met",
		"remediation": "Satisfy and evidence the software integrity verification requirement (CIP-010 R1.6)",
	}
}

_findings contains v if {
	not post_change_assessment
	v := {
		"standard": "CIP-010",
		"requirement": "R1.4",
		"severity": "medium",
		"description": "CIP-010 R1.4: post change assessment requirement not met",
		"remediation": "Satisfy and evidence the post change assessment requirement (CIP-010 R1.4)",
	}
}

_findings contains v if {
	not transient_asset_config_managed
	v := {
		"standard": "CIP-010",
		"requirement": "R4",
		"severity": "medium",
		"description": "CIP-010 R4: transient asset config managed requirement not met",
		"remediation": "Satisfy and evidence the transient asset config managed requirement (CIP-010 R4)",
	}
}

# A dated record that is absent, not a date, or later than the evaluation time
# gets its own finding, so missing evidence is not reported as "overdue" and a
# future date is never read as a completed activity.
_findings contains v if {
	some e in dated_evidence
	date_problem(e.value) == "missing"
	v := {
		"standard": "CIP-010",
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
		"standard": "CIP-010",
		"requirement": e.requirement,
		"severity": "high",
		"description": sprintf("input.%s (%v) is later than the evaluation time — a future date is not evidence of a completed activity", [e.path, e.value]),
		"remediation": sprintf("Record in input.%s the date the activity was actually completed", [e.path]),
	}
}

# =============================================================================
# OVERALL COMPLIANCE
# =============================================================================

# CIP-010-4 section 4.2.3.5 exempts "Responsible Entities that identify that they have no BES Cyber Systems categorized as
# high impact or medium impact according to the CIP-002 identification and categorization processes", and every
# Applicable Systems column of its tables starts at medium impact
# (https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-010-4.pdf). With an inventory in which
# every system is readable and rated low, no requirement of this standard applies. One system without a readable
# rating, or an empty or missing inventory, keeps all of them in scope.
violations contains v if {
	some v in _findings
	not _every_system_rated_low
}

default compliant := false

compliant if _every_system_rated_low

compliant if {
	change_management_process_documented
	baseline_configurations_established
	configuration_changes_authorized
	unauthorized_change_monitoring
	active_vulnerability_monitoring
	software_integrity_verification
	configuration_monitoring_timely
	vulnerability_assessments_performed
	vulnerability_remediation_tracked
	post_change_assessment
	transient_asset_config_managed
}

report := {
	"standard": "CIP-010-4",
	"title": "Configuration Change Management and Vulnerability Assessments",
	"compliant": compliant,
	"applicable": _every_system_rated_low == false,
	"requirements": {
		"R1_change_management_process": change_management_process_documented,
		"R1_1_baselines_established": baseline_configurations_established,
		"R1_2_changes_authorized": configuration_changes_authorized,
		"R1_4_post_change_assessment": post_change_assessment,
		"R1_6_software_integrity": software_integrity_verification,
		"R2_1_unauthorized_change_monitoring": unauthorized_change_monitoring,
		"R2_1_monitoring_timely": configuration_monitoring_timely,
		"R3_1_vulnerability_assessments": vulnerability_assessments_performed,
		"R3_4_remediation_tracked": vulnerability_remediation_tracked,
		"R3_supporting_vulnerability_monitoring": active_vulnerability_monitoring,
		"R3_advisory_authenticated_scanning": authenticated_scanning_used,
		"R4_transient_asset_config": transient_asset_config_managed,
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

_not_applicable contains k if {
	bes_inventory_present
	not _monitoring_applicable
	some k in ["R2_1_unauthorized_change_monitoring", "R2_1_monitoring_timely"]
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
	"R1 Part 1.5 (test changes in a test environment before implementing, high impact)",
	"R3 Part 3.2 (active vulnerability assessment every 36 calendar months, high impact)",
	"R3 Part 3.3 (vulnerability assessment before adding a new Cyber Asset, high impact)",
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
	"R1_change_management_process": {"requirement": ["R1"], "basis": "attestation", "evidence": [["configuration_change_management"]], "profile": ["high", "medium"]},
	"R1_1_baselines_established": {"requirement": ["R1.1"], "basis": "evidence", "evidence": [["bes_cyber_systems"], ["baseline_configurations"]], "profile": ["high", "medium"]},
	"R1_2_changes_authorized": {"requirement": ["R1.2"], "basis": "evidence", "evidence": [["configuration_changes"]], "profile": ["high", "medium"]},
	"R1_4_post_change_assessment": {"requirement": ["R1.4"], "basis": "evidence", "evidence": [["configuration_changes"]], "profile": ["high", "medium"]},
	"R1_6_software_integrity": {"requirement": ["R1.6"], "basis": "attestation", "evidence": [["software_integrity"]], "profile": ["high", "medium"]},
	"R2_1_unauthorized_change_monitoring": {"requirement": ["R2.1"], "basis": "evidence", "evidence": [["bes_cyber_systems"], ["configuration_monitoring"]], "profile": ["high"]},
	"R2_1_monitoring_timely": {"requirement": ["R2.1"], "basis": "evidence", "evidence": [["bes_cyber_systems"], ["configuration_monitoring"]], "profile": ["high"]},
	"R3_1_vulnerability_assessments": {"requirement": ["R3.1"], "basis": "evidence", "evidence": [["bes_cyber_systems"], ["vulnerability_assessments"]], "profile": ["high", "medium"]},
	"R3_4_remediation_tracked": {"requirement": ["R3.4"], "basis": "evidence", "evidence": [["vulnerability_assessments"]], "profile": ["high", "medium"]},
	"R3_supporting_vulnerability_monitoring": {"requirement": ["R3"], "basis": "attestation", "evidence": [["vulnerability_monitoring"]], "profile": ["high", "medium"]},
	"R4_transient_asset_config": {"requirement": ["R4"], "basis": "attestation", "evidence": [["transient_cyber_assets"]], "profile": ["high", "medium"]},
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
