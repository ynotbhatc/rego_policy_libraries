# METADATA
# title: "CIP-006-6: Physical Security of BES Cyber Systems"
# custom:
#   class: ot
#   framework: nerc_cip
#   source: nerc
#   domains: [ot, energy, bulk-electric]
#   coverage:
#     checks: 33
#     cited: 9
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package nerc_cip.cip_006

import rego.v1

# fail-closed: these booleans are referenced by the report and must be false, not undefined, without facts
default eacms_physically_protected := false

default pacs_physically_protected := false

default physical_access_alerting_configured := false

default physical_access_authorization_reviewed := false

default physical_access_controls_implemented := false

default physical_access_monitoring_enabled := false

default physical_security_perimeters_defined := false

default physical_security_plan_current := false

default pca_physically_protected := false

default physical_security_plan_documented := false

default standalone_assets_protected := false

default visitor_control_program_established := false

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

# CIP-006-6: Physical Security of BES Cyber Systems
# Requirement: Manage physical access to BES Cyber Systems by specifying
# a physical security plan in support of protecting BES Cyber Systems
# against compromise that could lead to misoperation or instability.
#
# NERC Standards Reference: CIP-006-6
# (mandatory and enforceable in the United States; CIP-006-7.1 is approved with
# an effective date of 2028-07-01).
# Source: https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-006-6.pdf
#
# Requirement parts of CIP-006-6 and the checks that read them:
#   R1  physical security plan: 1.1 operational or procedural controls, 1.2 at
#       least one physical access control into each PSP, 1.3 two or more controls
#       for high impact (not implemented), 1.4 monitoring, 1.5 alarm or alert,
#       1.6 and 1.7 PACS monitoring and alerting, 1.8 entry logging, 1.9 90-day
#       log retention, 1.10 cabling (not implemented)
#   R2  visitor control program: 2.1 escort, 2.2 logging, 2.3 90-day retention
#   R3  PACS maintenance and testing every 24 calendar months (not implemented)
#
# CIP-006-6 has no plan review interval and no access authorization review (that
# is CIP-004-7 R4). Both checks are kept as supporting checks and say so.

# =============================================================================
# R1: Physical Security Plan
# =============================================================================

# R1 - Create and maintain a documented Physical Security Plan
physical_security_plan_documented if {
	input.physical_security_plan.documented == true
	input.physical_security_plan.approved == true
	input.physical_security_plan.scope_defined == true
	input.physical_security_plan.psps_identified == true
}

physical_security_plan_current if {
	# R1 (supporting): CIP-006-6 sets no review interval for the plan.
	age_days(input.physical_security_plan.last_review_date) <= 455 # 15 calendar months
}

# =============================================================================
# R1 - Physical Security Perimeters (PSPs) Defined (the basis for Parts 1.2-1.9)
# =============================================================================

# A system is in scope when it is high or medium impact, and also when its impact categorization is missing or not
# one of high, medium, low: a row nobody categorized may be in scope, so it is judged and not skipped.
_in_scope(row) if not _rated_low(row)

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
_rated_low(row) if _rating(row) == "low"

_unreadable_scope(v) if not is_string(v)

_unreadable_scope(v) if lower(trim_space(v)) in ["", "true", "false", "yes", "no", "null", "1", "0"]

physical_security_perimeters_defined if {
	count(_list_at("bes_cyber_systems")) > 0
	violations := [system |
		some system in _list_at("bes_cyber_systems")
		_in_scope(system)
		not physical_security_perimeter_defined(system)
	]
	count(violations) == 0
}

physical_security_perimeter_defined(system) if {
	psp := input.physical_security_perimeters[system.system_id]
	psp.boundary_defined == true
	psp.access_points_identified == true
	psp.controls_documented == true
}

# =============================================================================
# R1.2 - Physical Access Controls at Each PSP
# =============================================================================

physical_access_controls_implemented if {
	count(_list_at("physical_access_controls")) > 0
	violations := [control |
		some control in _list_at("physical_access_controls")
		not physical_access_control_adequate(control)
	]
	count(violations) == 0
}

physical_access_control_adequate(control) if {
	control.authentication_required == true
	control.authorization_verified == true
	control.monitoring_enabled == true
	control.logging_enabled == true
	control.visitor_escort_required == true
}

# =============================================================================
# R2 - Visitor Control Program (2.1 escort, 2.2 logging)
# =============================================================================

visitor_control_program_established if {
	input.visitor_control_program.documented == true
	input.visitor_control_program.escort_procedures == true
	input.visitor_control_program.access_logging == true
	input.visitor_control_program.identification_required == true
	input.visitor_control_program.visitor_log_maintained == true
}

# =============================================================================
# R1.4 - Physical Access Monitoring (with Part 1.9, 90-day retention) and
# R1.5 - Alerting
# =============================================================================

physical_access_monitoring_enabled if {
	count(_list_at("physical_locations")) > 0
	every location in input.physical_locations {
		location.monitoring.enabled == true
		location.monitoring.recording_enabled == true
		location.monitoring.retention_adequate == true
		is_number(location.monitoring.retention_days)
		location.monitoring.retention_days >= 90
	}
}

# R1.5 - Alarm or alert in response to detected unauthorized access
physical_access_alerting_configured if {
	input.physical_access_alerting.enabled == true
	input.physical_access_alerting.unauthorized_attempt_alert == true
	input.physical_access_alerting.after_hours_alert == true
	input.physical_access_alerting.response_procedures_documented == true
}

# =============================================================================
# R1.1 - Operational or procedural controls to restrict physical access:
# Non-Networked (Standalone) Cyber Assets
# =============================================================================

# An explicit `false` declares that the entity has no standalone assets.
standalone_assets_protected if {
	input.standalone_bes_cyber_assets == false
}

standalone_assets_protected if {
	is_array(input.standalone_bes_cyber_assets)

	# Judge only high/medium assets; a low impact asset is out of scope.
	every asset in [a | some a in input.standalone_bes_cyber_assets; _in_scope(a)] {
		asset.physical_protection_documented == true
		asset.access_controlled == true
	}
}

# =============================================================================
# R1 Parts 1.2 and 1.6: Physical protection of EACMS, PCA and PACS
# =============================================================================

# The EACMS and PACS lists are read as CIP-002 reads them (cip_002 eacms_classified / pacs_classified): a list of
# records, or the boolean false for "the entity has none". With false the part does not apply (not applicable, not
# passed); an absent list, null, a string or any other value is evidence missing (validation 2026-12-25: CIP-006
# failed the false that CIP-002 accepts).
_declared_none(key) if object.get(input, key, null) == false

_not_applicable contains "R1_2_eacms_protected" if _declared_none("electronic_access_control_systems")

_not_applicable contains "R1_6_pacs_protected" if _declared_none("physical_access_control_systems")

# R1.2 - Electronic Access Control or Monitoring Systems inside a PSP
eacms_physically_protected if _declared_none("electronic_access_control_systems")

eacms_physically_protected if {
	is_array(input.electronic_access_control_systems)
	every eacm in input.electronic_access_control_systems {
		eacm.physical_protection.in_psp == true
		eacm.physical_protection.access_controlled == true
	}
}

# R1.6 - Physical Access Control Systems protected against and monitored for
# unauthorized physical access
pacs_physically_protected if _declared_none("physical_access_control_systems")

pacs_physically_protected if {
	is_array(input.physical_access_control_systems)
	every pac in input.physical_access_control_systems {
		pac.physical_protection.access_controlled == true
		pac.physical_protection.tampering_detection == true
	}
}

# R1.2 - Protected Cyber Assets inside a PSP
pca_physically_protected if {
	input.protected_cyber_assets == false
}

pca_physically_protected if {
	every pca in input.protected_cyber_assets {
		pca.physical_protection.in_psp == true
		pca.physical_protection.access_logged == true
	}
}

# =============================================================================
# R1 (supporting): Physical Access Reviews
# =============================================================================

# Not gating, not a CIP-006-6 part: quarterly review of the plan and access
# controls. (R3 of the standard is PACS maintenance and testing.)
quarterly_review_performed if {
	age_days(input.physical_security_plan.last_quarterly_review_date) <= 92
}

# R1.2 (supporting) - Physical access authorization reviewed at least every 15
# calendar months. The review obligation itself is CIP-004-7 R4; here it is
# evidence that entry is limited to individuals with authorized access.
physical_access_review_current(person) if {
	age_days(person.physical_access_authorization.last_review_date) <= 455
}

dated_evidence contains {
	"requirement": "R1",
	"path": "physical_security_plan.last_review_date",
	"value": object.get(input, ["physical_security_plan", "last_review_date"], null),
}

dated_evidence contains {
	"requirement": "R1.2",
	"path": sprintf("personnel[%v].physical_access_authorization.last_review_date", [object.get(person, "person_id", i)]),
	"value": object.get(person, ["physical_access_authorization", "last_review_date"], null),
} if {
	some i, person in input.personnel
	_key(person.access_level) == "authorized_unescorted_physical_access"
}

physical_access_authorization_reviewed if {
	# No roster is no evidence.
	is_array(input.personnel)
	count(input.personnel) > 0

	# Every row states an access_level this module knows (the words of CIP-004): a person whose access is
	# unknown may have unescorted access, so one such row leaves the review unproven.
	every person in input.personnel { _access_known(person) }
	violations := [person |
		person := input.personnel[_]
		_key(person.access_level) == "authorized_unescorted_physical_access"

		# A missing or unparseable last_review_date is not current.
		not physical_access_review_current(person)
	]
	count(violations) == 0
}

# =============================================================================
# VIOLATIONS
# =============================================================================

_findings contains v if {
	not physical_security_plan_documented
	v := {
		"standard": "CIP-006",
		"requirement": "R1",
		"severity": "high",
		"description": "Physical Security Plan not documented or approved",
		"remediation": "Create and maintain a documented Physical Security Plan with all required elements",
	}
}

_findings contains v if {
	not physical_security_plan_current
	v := {
		"standard": "CIP-006",
		"requirement": "R1",
		"severity": "medium",
		"description": "Physical Security Plan not reviewed within 15 calendar months (R1 supporting check: CIP-006-6 sets no review interval)",
		"remediation": "Review and update Physical Security Plan within every 15 calendar months",
	}
}

_findings contains v if {
	not physical_security_perimeters_defined
	v := {
		"standard": "CIP-006",
		"requirement": "R1",
		"severity": "critical",
		"description": "Physical Security Perimeters not defined for all High/Medium Impact BES Cyber Systems",
		"remediation": "Define PSP boundaries and document access points for all applicable systems",
	}
}

_findings contains v if {
	not physical_access_controls_implemented
	v := {
		"standard": "CIP-006",
		"requirement": "R1.2",
		"severity": "critical",
		"description": "Physical access controls inadequate at one or more Physical Security Perimeters",
		"remediation": "Implement authentication, authorization, monitoring, and logging at all PSP access points",
	}
}

_findings contains v if {
	not visitor_control_program_established
	v := {
		"standard": "CIP-006",
		"requirement": "R2",
		"severity": "high",
		"description": "Visitor control program not documented or missing required elements",
		"remediation": "Establish visitor control program with escort procedures, identification, and logging",
	}
}

_findings contains v if {
	not physical_access_monitoring_enabled
	v := {
		"standard": "CIP-006",
		"requirement": "R1.4",
		"severity": "high",
		"description": "Physical access monitoring not enabled (Part 1.4) or recording retention inadequate (Part 1.9) (less than 90 days)",
		"remediation": "Enable physical access monitoring with at least 90-day recording retention",
	}
}

_findings contains v if {
	not physical_access_authorization_reviewed
	v := {
		"standard": "CIP-006",
		"requirement": "R1.2",
		"severity": "high",
		"description": "Physical access authorizations not reviewed within 15 calendar months (R1.2 supporting check; the review itself is CIP-004-7 R4)",
		"remediation": "Review and reauthorize physical access for all personnel within 15 calendar months",
	}
}

_findings contains v if {
	not physical_access_alerting_configured
	v := {
		"standard": "CIP-006",
		"requirement": "R1.5",
		"severity": "high",
		"description": "Physical access alerting (unauthorized attempts, after-hours) not configured",
		"remediation": "Enable alerting for unauthorized and after-hours physical access with documented response procedures",
	}
}

_findings contains v if {
	not eacms_physically_protected
	v := {
		"standard": "CIP-006",
		"requirement": "R1.2",
		"severity": "high",
		"description": "EACMS not physically protected within a PSP with access control",
		"remediation": "Place every EACMS in a PSP and control access to it",
	}
}

_findings contains v if {
	not pacs_physically_protected
	v := {
		"standard": "CIP-006",
		"requirement": "R1.6",
		"severity": "high",
		"description": "PACS not physically protected (access control and tamper detection)",
		"remediation": "Control access to every PACS and enable tamper detection",
	}
}

_findings contains v if {
	not pca_physically_protected
	v := {
		"standard": "CIP-006",
		"requirement": "R1.2",
		"severity": "high",
		"description": "Protected Cyber Assets not physically protected within a PSP with access logging",
		"remediation": "Place every PCA in a PSP and log access",
	}
}

_findings contains v if {
	not standalone_assets_protected
	v := {
		"standard": "CIP-006",
		"requirement": "R1.1",
		"severity": "high",
		"description": "Standalone (non-networked) high/medium BES Cyber Assets lack documented physical protection",
		"remediation": "Document physical protection and access control for each standalone asset, or declare standalone_bes_cyber_assets as false",
	}
}

# A dated record that is absent, not a date, or later than the evaluation time
# gets its own finding, so missing evidence is not reported as "overdue" and a
# future date is never read as a completed activity.
_findings contains v if {
	some e in dated_evidence
	date_problem(e.value) == "missing"
	v := {
		"standard": "CIP-006",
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
		"standard": "CIP-006",
		"requirement": e.requirement,
		"severity": "high",
		"description": sprintf("input.%s (%v) is later than the evaluation time — a future date is not evidence of a completed activity", [e.path, e.value]),
		"remediation": sprintf("Record in input.%s the date the activity was actually completed", [e.path]),
	}
}

# =============================================================================
# OVERALL COMPLIANCE
# =============================================================================

# CIP-006-6 section 4.2.3.5 exempts "Responsible Entities that identify that they have no BES Cyber Systems categorized as
# high impact or medium impact according to the CIP-002 identification and categorization processes", and every
# Applicable Systems column of its tables starts at medium impact
# (https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-006-6.pdf). With an inventory in which
# every system is readable and rated low, no requirement of this standard applies. One system without a readable
# rating, or an empty or missing inventory, keeps all of them in scope.
violations contains v if {
	some v in _findings
	not _every_system_rated_low
}

default compliant := false

compliant if _every_system_rated_low

compliant if {
	physical_security_plan_documented
	physical_security_plan_current
	physical_security_perimeters_defined
	physical_access_controls_implemented
	visitor_control_program_established
	physical_access_monitoring_enabled
	physical_access_alerting_configured
	eacms_physically_protected
	pacs_physically_protected
	pca_physically_protected
	standalone_assets_protected
	physical_access_authorization_reviewed
}

# A list fact as a list, or [] when it is absent or not a list (null, a string, no input document).
_list_at(key) := v if {
	v := object.get(input, key, [])
	is_array(v)
} else := []

# A per-item check over a list that is absent, not a list or empty judges nothing and used to read as met (audit
# 2026-12-14 follow-up). The requirement rules above need the list; this names the missing evidence.
_findings contains v if {
	count(_list_at("bes_cyber_systems")) == 0
	v := {
		"standard": "CIP-006",
		"requirement": "R1",
		"severity": "high",
		"description": "evidence missing — input.bes_cyber_systems not collected, not a list or empty; no BES Cyber System could be matched to a Physical Security Perimeter",
		"remediation": "Collect the BES Cyber System inventory with impact categorization",
	}
}

# A per-item check over a list that is absent, not a list or empty judges nothing and used to read as met (audit
# 2026-12-14 follow-up). The requirement rules above need the list; this names the missing evidence.
_findings contains v if {
	count(_list_at("physical_access_controls")) == 0
	v := {
		"standard": "CIP-006",
		"requirement": "R1.2",
		"severity": "high",
		"description": "evidence missing — input.physical_access_controls not collected, not a list or empty; no physical access control could be judged",
		"remediation": "Collect the physical access control of every Physical Security Perimeter access point",
	}
}

# A per-item check over a list that is absent, not a list or empty judges nothing and used to read as met (audit
# 2026-12-14 follow-up). The requirement rules above need the list; this names the missing evidence.
_findings contains v if {
	count(_list_at("physical_locations")) == 0
	v := {
		"standard": "CIP-006",
		"requirement": "R1.4",
		"severity": "high",
		"description": "evidence missing — input.physical_locations not collected, not a list or empty; no monitored location could be judged",
		"remediation": "Collect every monitored physical location with its monitoring and retention settings",
	}
}

report := {
	"standard": "CIP-006-6",
	"title": "Physical Security of BES Cyber Systems",
	"compliant": compliant,
	"applicable": _every_system_rated_low == false,
	"requirements": {
		"R1_plan_documented": physical_security_plan_documented,
		"R1_plan_current": physical_security_plan_current,
		"R1_psps_defined": physical_security_perimeters_defined,
		"R1_1_standalone_protected": standalone_assets_protected,
		"R1_2_access_controls": physical_access_controls_implemented,
		"R1_2_eacms_protected": eacms_physically_protected,
		"R1_2_pca_protected": pca_physically_protected,
		"R1_2_access_authorization_reviewed": physical_access_authorization_reviewed,
		"R1_4_monitoring_enabled": physical_access_monitoring_enabled,
		"R1_5_alerting_configured": physical_access_alerting_configured,
		"R1_6_pacs_protected": pacs_physically_protected,
		"R2_visitor_management": visitor_control_program_established,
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
	"R1 Part 1.3 (two or more physical access controls for high impact)",
	"R1 Part 1.10 (cabling and nonprogrammable communication components outside a PSP)",
	"R3 Part 3.1 (PACS maintenance and testing at least once every 24 calendar months)",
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

# The words of CIP-004, compared without letter case, blanks and hyphens.
_key(v) := replace(replace(lower(trim_space(v)), " ", "_"), "-", "_") if is_string(v)

_access_known(person) if {
	_key(person.access_level) in {
		"authorized_electronic_access", "authorized_unescorted_physical_access", "authorized_cyber_asset_access",
		"none", "no_access", "escorted", "escorted_physical_access", "visitor",
	}
}

_access_known(person) if {
	not "access_level" in object.keys(person)
	_key(person.employment_status) in {"terminated", "resigned", "retired", "separated", "departed"}
}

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
	"R1_plan_documented": {"requirement": ["R1"], "basis": "attestation", "evidence": [["physical_security_plan"]], "profile": ["high", "medium"]},
	"R1_plan_current": {"requirement": ["R1"], "basis": "evidence", "evidence": [["physical_security_plan", "last_review_date"]], "profile": ["high", "medium"]},
	"R1_psps_defined": {"requirement": ["R1"], "basis": "evidence", "evidence": [["bes_cyber_systems"], ["physical_security_perimeters"]], "profile": ["high", "medium"]},
	"R1_1_standalone_protected": {"requirement": ["R1.1"], "basis": "evidence", "evidence": [["standalone_bes_cyber_assets"]], "profile": ["high", "medium"]},
	"R1_2_access_controls": {"requirement": ["R1.2"], "basis": "evidence", "evidence": [["physical_access_controls"]], "profile": ["high", "medium"]},
	"R1_2_eacms_protected": {"requirement": ["R1.2"], "basis": "evidence", "evidence": [["electronic_access_control_systems"]], "profile": ["high", "medium"]},
	"R1_2_pca_protected": {"requirement": ["R1.2"], "basis": "evidence", "evidence": [["protected_cyber_assets"]], "profile": ["high", "medium"]},
	"R1_2_access_authorization_reviewed": {"requirement": ["R1.2"], "basis": "evidence", "evidence": [["personnel"]], "profile": ["high", "medium"]},
	"R1_4_monitoring_enabled": {"requirement": ["R1.4"], "basis": "evidence", "evidence": [["physical_locations"]], "profile": ["high", "medium"]},
	"R1_5_alerting_configured": {"requirement": ["R1.5"], "basis": "evidence", "evidence": [["physical_access_alerting"]], "profile": ["high", "medium"]},
	"R1_6_pacs_protected": {"requirement": ["R1.6"], "basis": "evidence", "evidence": [["physical_access_control_systems"]], "profile": ["high", "medium"]},
	"R2_visitor_management": {"requirement": ["R2"], "basis": "attestation", "evidence": [["visitor_control_program"]], "profile": ["high", "medium"]},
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
