# METADATA
# title: "CIP-014-3: Physical Security of Transmission Stations and Substations"
# custom:
#   class: ot
#   framework: nerc_cip
#   source: nerc
#   domains: [ot, energy, bulk-electric]
#   coverage:
#     checks: 41
#     cited: 11
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package nerc_cip.cip_014

import rego.v1

# fail-closed: these booleans are referenced by the report and must be false, not undefined, without facts
default applicable_stations_identified := false

default physical_security_plan_third_party_reviewed := false

default physical_security_plans_developed := false

default physical_threat_assessments_performed := false

default plan_development_timely := false

default plan_implementation_timely := false

default plan_updated_after_topology_changes := false

default rc_notified_of_verification := false

default risk_assessment_current := false

default risk_assessment_methodology_adequate := false

default risk_assessment_performed := false

default security_plans_reviewed := false

default station_physical_security_plans := false

default third_party_verification_performed := false

default third_party_verification_timely := false

# CIP-014-3: Physical Security of Transmission Stations and Substations
# Requirement: Identify and protect Transmission stations and Transmission
# substations, and their associated primary control centers, that if rendered
# inoperable or damaged as a result of a physical attack could result in
# widespread instability, uncontrolled separation, or cascading within an
# Interconnection.
#
# Note: CIP-014 focuses on physical attacks on TRANSMISSION infrastructure,
# distinct from CIP-006 which protects BES Cyber System physical access.
#
# NERC Standards Reference: CIP-014-3
# (mandatory and enforceable in the United States; CIP-014-4 is approved with an
# effective date of 2028-10-01).
# Source: https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-014-3.pdf
#
# Requirements of CIP-014-3 and the checks that read them:
#   R1  risk assessment; 1.1 subsequent assessments every 30 calendar months, or
#       every 60 calendar months where the previous assessment identified none, 1.2
#       primary control center
#   R2  unaffiliated third party verification; 2.2 within 90 calendar days
#   R3  notify the Transmission Operator of the primary control center within seven
#       calendar days of completing R2 (transmission_risk_assessment
#       .control_center_notification); 3.1 (removal notice) is not implemented
#   R4  evaluation of potential threats and vulnerabilities (4.1-4.3)
#   R5  physical security plan (5.1-5.4), developed within 120 calendar days of
#       R2 and executed to its own timeline
#   R6  unaffiliated third party review of the R4 evaluation and R5 plan; 6.2
#       within 90 calendar days of completing the plan
#
# Reassessment after a topology change, the 36 calendar month plan review, the
# plan update after topology changes and the Reliability Coordinator notice are not
# in CIP-014-3; they are reported as advisory checks (keys with "advisory", findings
# in advisory_findings) and do not decide compliance (validation 2026-12-25).
# A Transmission Owner whose risk assessment identified no station is judged on R1
# (the assessment, its methodology, the 60-month cycle) and R2 (the unaffiliated
# verification): a documented "no stations" flag alone is not compliance. The 12-month implementation window is this
# library's reading of "executed according to the timeline" in R5.

# =============================================================================
# R1: Risk Assessment — Identify Applicable Transmission Stations
# =============================================================================

# R1 - Perform an initial and subsequent risk assessments of Transmission
# stations and substations to identify those that, if rendered inoperable or
# damaged, could result in widespread instability

risk_assessment_performed if {
	input.transmission_risk_assessment.performed == true
	input.transmission_risk_assessment.documented == true
	input.transmission_risk_assessment.methodology_documented == true
}

# Risk assessment must use a methodology that assesses potential for
# widespread instability, uncontrolled separation, or cascading
risk_assessment_methodology_adequate if {
	input.transmission_risk_assessment.methodology.power_flow_analysis == true
	input.transmission_risk_assessment.methodology.contingency_analysis == true
	input.transmission_risk_assessment.methodology.stability_impact_assessed == true
	input.transmission_risk_assessment.methodology.cascading_potential_assessed == true
}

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

# R1.1 - Re-perform the assessment at least once every 30 calendar months, or every 60 calendar months when the
# previous assessment (as verified under R2) identified no station.
reassessment_months := 60 if no_applicable_stations

else := 30

# 30 calendar months = 912 days, 60 calendar months = 1826 days
reassessment_days := 1826 if reassessment_months == 60

else := 912

risk_assessment_current if {
	age_days(input.transmission_risk_assessment.last_assessment_date) <= reassessment_days
}

# R1 (supporting) - Update assessment within 60 days of qualifying changes to
# transmission topology; not a part of CIP-014-3
default assessment_updated_after_changes := false

assessment_updated_after_changes if {
	every change in input.transmission_topology_changes {
		change.assessment_triggered == true
		days_between(change.change_date, change.assessment_completion_date) <= 60
	}
}

# =============================================================================
# R2: Third-Party Verification of Risk Assessment
# =============================================================================

# R2 - Have an unaffiliated third party verify the risk assessment in R1
# Third party must have no affiliation with the Transmission Owner/Operator

third_party_verification_performed if {
	input.transmission_risk_assessment.third_party_verification.performed == true
	input.transmission_risk_assessment.third_party_verification.unaffiliated == true
	input.transmission_risk_assessment.third_party_verification.documented == true
	input.transmission_risk_assessment.third_party_verification.reviewer_qualifications_documented == true
}

# R2.2 - Third-party verification completed within 90 calendar days following
# the completion of the R1 risk assessment (the `timely` flag), and no older than
# the R1.1 assessment cycle (30 or 60 calendar months)
third_party_verification_timely if {
	input.transmission_risk_assessment.third_party_verification.timely == true
	age_days(input.transmission_risk_assessment.third_party_verification.last_verification_date) <= reassessment_days
}

# R3 - "within seven calendar days following completion of Requirement R2, notify the Transmission Operator that has
# operational control of the primary control center" of an identified station when that control center is not under
# the Transmission Owner's operational control. Facts, under transmission_risk_assessment.control_center_notification:
#   required                        boolean; false only when no identified station has such a control center
#   transmission_operator_notified  boolean true when required
#   notification_date               RFC 3339 or epoch ns, 0 to 7 days after third_party_verification.last_verification_date
# With no station identified there is nothing to notify. Any other value of `required` (absent, null, a string) is
# evidence missing and fails.
default transmission_operator_notified := false

transmission_operator_notified if no_applicable_stations

transmission_operator_notified if {
	not no_applicable_stations
	input.transmission_risk_assessment.control_center_notification.required == false
}

transmission_operator_notified if {
	not no_applicable_stations
	cn := input.transmission_risk_assessment.control_center_notification
	cn.required == true
	cn.transmission_operator_notified == true
	days := days_between(input.transmission_risk_assessment.third_party_verification.last_verification_date, cn.notification_date)
	is_number(days)
	days >= 0
	days <= 7
}

# Advisory, not a CIP-014-3 part: notice of verification completion to the Reliability Coordinator.
rc_notified_of_verification if {
	input.transmission_risk_assessment.third_party_verification.rc_notified == true
	input.transmission_risk_assessment.third_party_verification.rc_notification_date
}

# =============================================================================
# R1 and R5: Applicable Transmission Stations and their security plans
# =============================================================================

# R1 - Stations identified by the risk assessment

# A risk assessment that identified no station, documented as such, is a complete identification.
applicable_stations_identified if no_applicable_stations

applicable_stations_identified if {
	count(object.get(input, ["applicable_transmission_stations"], [])) > 0
	every station in input.applicable_transmission_stations {
		_attr_present(station, "station_id")
		_attr_present(station, "station_name")
		_attr_present(station, "risk_assessment_reference")
		_attr_present(station, "impact_level")
	}
}

# A descriptive attribute of an inventory row is evidence only when it holds something: a non-empty string, a
# number, or a non-empty list or object. Absent, null, a boolean, "" and an empty collection are not an
# identifier, a name or a reference (a bare `row.attr` is true for null and for any string).
_attr_present(row, key) if {
	is_string(row[key])
	trim_space(row[key]) != ""
}

_attr_present(row, key) if is_number(row[key])

_attr_present(row, key) if {
	is_array(row[key])
	count(row[key]) > 0
}

_attr_present(row, key) if {
	is_object(row[key])
	count(row[key]) > 0
}

# The station list as a list, or [] when it is absent or not a list: count() of null is an error, which left the
# whole report undefined (as did object.get(input, ...) with no input document at all).
default _stations := []

_stations := input.applicable_transmission_stations if is_array(input.applicable_transmission_stations)

# No applicable stations means no further requirements under CIP-014
no_applicable_stations if {
	count(object.get(input, ["applicable_transmission_stations"], [])) == 0
	input.transmission_risk_assessment.no_applicable_stations_documented == true
}

# R5 - Physical security plan in place for each applicable station
station_physical_security_plans if {
	no_applicable_stations
} else if {
	count(_stations) > 0
	violations := [station |
		station := input.applicable_transmission_stations[_]
		not station_has_security_plan(station)
	]
	count(violations) == 0
}

station_has_security_plan(station) if {
	plan := input.station_security_plans[station.station_id]
	plan.documented == true
	plan.approved == true
	plan.physical_security_enhancements_defined == true
}

# =============================================================================
# R4 and R5: Threat evaluation and Physical Security Plan
# =============================================================================

# R5 - Develop, approve, and implement a physical security plan that covers
# the applicable Transmission stations identified in R1

physical_security_plans_developed if {
	no_applicable_stations
} else if {
	count(_stations) > 0
	violations := [station |
		station := input.applicable_transmission_stations[_]
		not physical_security_plan_adequate(station)
	]
	count(violations) == 0
}

physical_security_plan_adequate(station) if {
	plan := input.station_security_plans[station.station_id]
	plan.documented == true
	plan.cip_senior_manager_approved == true
	plan.physical_threat_assessment_conducted == true
	plan.physical_security_enhancements.perimeter_controls == true
	plan.physical_security_enhancements.access_controls == true
	plan.physical_security_enhancements.monitoring_surveillance == true
	plan.physical_security_enhancements.deterrence_measures == true
}

# R4 - Evaluation of the potential threats and vulnerabilities of a physical
# attack on each station
physical_threat_assessments_performed if {
	no_applicable_stations
} else if {
	count(_stations) > 0
	violations := [station |
		station := input.applicable_transmission_stations[_]
		not threat_assessment_adequate(station)
	]
	count(violations) == 0
}

threat_assessment_adequate(station) if {
	plan := input.station_security_plans[station.station_id]
	plan.threat_assessment.performed == true
	plan.threat_assessment.qualified_expert_conducted == true
	plan.threat_assessment.documented == true
	plan.threat_assessment.attack_vectors_assessed == true
}

# R5 - Plan developed within 120 calendar days of completing R2. CIP-014-3 R5: "The physical security plan(s)
# shall be developed within 120 calendar days following the completion of Requirement R2 and executed according
# to the timeline specified in the physical security plan(s)."
# (https://www.nerc.com/pa/Stand/Reliability%20Standards/CIP-014-3.pdf). Until 2026-12-16 no rule read the
# 120 days: the only limit was 12 months to implementation, so a plan developed 121 to 360 days after R2 passed.
#   station_security_plans[id].development_date   the date the plan was developed (RFC 3339 or epoch ns)
plan_development_timely if {
	no_applicable_stations
} else if {
	count(_stations) > 0
	late := [station |
		some station in input.applicable_transmission_stations
		not plan_developed_timely(station)
	]
	count(late) == 0
}

plan_developed_timely(station) if {
	plan := input.station_security_plans[station.station_id]

	# A development date before the R2 verification, or after the evaluation time, is not within the 120 days
	days := days_between(input.transmission_risk_assessment.third_party_verification.last_verification_date, plan.development_date)
	is_number(days)
	days >= 0
	days <= 120
}

# R5 - Plan executed according to the timeline specified in the plan (Part 5.3: "A timeline for executing the
# physical security enhancements and modifications specified in the physical security plan"). The standard sets
# no number for that timeline: it is the entity's own. The check reads it from
#   station_security_plans[id].execution_timeline_months   the plan's own timeline, in months from completing R2
# and, when the plan does not state one, uses 12 months, a default of this library and not of CIP-014-3 (it was
# described as the standard's reading until 2026-12-16).
default_execution_timeline_months := 12

execution_timeline_months(plan) := plan.execution_timeline_months if {
	is_number(plan.execution_timeline_months)
	plan.execution_timeline_months > 0
}

# absent: the library default. A value that is present and is not a number above 0 gives no timeline at all.
execution_timeline_months(plan) := default_execution_timeline_months if not "execution_timeline_months" in object.keys(plan)

plan_implementation_timely if {
	no_applicable_stations
} else if {
	count(_stations) > 0
	violations := [station |
		station := input.applicable_transmission_stations[_]
		not plan_implemented_timely(station)
	]
	count(violations) == 0
}

plan_implemented_timely(station) if {
	plan := input.station_security_plans[station.station_id]
	plan.implementation_completed == true

	# An implementation dated after the evaluation time has not been completed.
	days_between(input.transmission_risk_assessment.third_party_verification.last_verification_date, plan.implementation_date) / 30 <= execution_timeline_months(plan)
}

# =============================================================================
# R5 (supporting): Physical Security Plan Review
# =============================================================================

# R5 (supporting) - Review and, if necessary, update physical security plan
# within 36 calendar months of last review; CIP-014-3 sets no review interval
# (Part 5.4 requires provisions to evaluate evolving physical threats)

security_plans_reviewed if {
	no_applicable_stations
} else if {
	count(_stations) > 0
	violations := [station |
		station := input.applicable_transmission_stations[_]
		not plan_review_current(station)
	]
	count(violations) == 0
}

plan_review_current(station) if {
	plan := input.station_security_plans[station.station_id]
	age_days(plan.last_review_date) <= 1095 # 36 calendar months
}

# R5 (supporting, not gating) - Update plan if changes to transmission topology
# affect applicable stations
plan_updated_after_topology_changes if {
	every change in input.transmission_topology_changes {
		change.security_plan_impact_assessed == true
		change.plans_updated_if_needed == true
	}
}

# =============================================================================
# R6: Third-Party Review of Physical Security Plan
# =============================================================================

# R6 - Have an unaffiliated third party with relevant expertise review
# the Physical Security Plan

physical_security_plan_third_party_reviewed if {
	no_applicable_stations
} else if {
	count(_stations) > 0
	violations := [station |
		station := input.applicable_transmission_stations[_]
		not plan_third_party_reviewed(station)
	]
	count(violations) == 0
}

plan_third_party_reviewed(station) if {
	plan := input.station_security_plans[station.station_id]
	plan.third_party_review.performed == true
	plan.third_party_review.unaffiliated == true
	plan.third_party_review.relevant_expertise == true
	plan.third_party_review.documented == true

	# R6.2 - Review completed within 90 calendar days of completing the security
	# plan (earlier releases used 60). A review dated after the evaluation time
	# has not been completed.
	days_between(plan.initial_completion_date, plan.third_party_review.date) <= 90
}

# Dated evidence the recency checks read.
dated_evidence contains {
	"requirement": "R1.1",
	"path": "transmission_risk_assessment.last_assessment_date",
	"value": object.get(input, ["transmission_risk_assessment", "last_assessment_date"], null),
}

dated_evidence contains {
	"requirement": "R2.2",
	"path": "transmission_risk_assessment.third_party_verification.last_verification_date",
	"value": object.get(input, ["transmission_risk_assessment", "third_party_verification", "last_verification_date"], null),
}

# Advisory: the 36-month plan review is not a CIP-014-3 part, so its date findings go to advisory_findings.
advisory_dated_evidence contains {
	"requirement": "R5 (advisory)",
	"path": sprintf("station_security_plans[%v].last_review_date", [station.station_id]),
	"value": object.get(input, ["station_security_plans", station.station_id, "last_review_date"], null),
} if {
	some station in input.applicable_transmission_stations
}

dated_evidence contains {
	"requirement": "R5",
	"path": sprintf("station_security_plans[%v].development_date", [station.station_id]),
	"value": object.get(input, ["station_security_plans", station.station_id, "development_date"], null),
} if {
	some station in input.applicable_transmission_stations
}

dated_evidence contains {
	"requirement": "R5",
	"path": sprintf("station_security_plans[%v].implementation_date", [station.station_id]),
	"value": object.get(input, ["station_security_plans", station.station_id, "implementation_date"], null),
} if {
	some station in input.applicable_transmission_stations
	input.station_security_plans[station.station_id].implementation_completed == true
}

dated_evidence contains {
	"requirement": "R6.2",
	"path": sprintf("station_security_plans[%v].%s", [station.station_id, field.name]),
	"value": field.value,
} if {
	some station in input.applicable_transmission_stations
	plan := input.station_security_plans[station.station_id]
	plan.third_party_review.performed == true
	some field in [
		{"name": "initial_completion_date", "value": object.get(plan, "initial_completion_date", null)},
		{"name": "third_party_review.date", "value": object.get(plan, ["third_party_review", "date"], null)},
	]
}

# =============================================================================
# VIOLATIONS
# =============================================================================

_findings contains v if {
	not risk_assessment_performed
	v := {
		"standard": "CIP-014",
		"requirement": "R1",
		"severity": "high",
		"description": "Transmission station risk assessment not performed or not documented",
		"remediation": "Perform and document risk assessment to identify applicable Transmission stations",
	}
}

_findings contains v if {
	not risk_assessment_current
	v := {
		"standard": "CIP-014",
		"requirement": "R1.1",
		"severity": "high",
		"description": sprintf("Transmission risk assessment not updated within %v calendar months (R1.1: 30 months, or 60 when the previous assessment identified no station)", [reassessment_months]),
		"remediation": sprintf("Re-perform the risk assessment at least once every %v calendar months", [reassessment_months]),
	}
}

# Three scored parts failed with no finding of their own (found 2026-12-26 building control_results): the report was
# not compliant with violation_count 0. Every rule that gates compliant has a matching finding (decisions 2026-10-19).
_findings contains v if {
	not risk_assessment_methodology_adequate
	v := {
		"standard": "CIP-014",
		"requirement": "R1",
		"severity": "high",
		"description": "Risk assessment methodology not shown to assess power flow, contingencies, stability impact and cascading potential (transmission_risk_assessment.methodology.power_flow_analysis, .contingency_analysis, .stability_impact_assessed, .cascading_potential_assessed)",
		"remediation": "Document a risk assessment methodology that covers each of the four analyses and report each as true",
	}
}

_findings contains v if {
	not applicable_stations_identified
	count(_stations) > 0
	v := {
		"standard": "CIP-014",
		"requirement": "R1",
		"severity": "high",
		"description": "One or more applicable Transmission stations lack a station_id, station_name, risk_assessment_reference or impact_level",
		"remediation": "Record each station the R1 risk assessment identified with its id, name, risk assessment reference and impact level",
	}
}

_findings contains v if {
	not third_party_verification_timely
	v := {
		"standard": "CIP-014",
		"requirement": "R2.2",
		"severity": "high",
		"description": sprintf("Third-party verification not shown to be timely: transmission_risk_assessment.third_party_verification.timely must be true and last_verification_date within the last %v days", [reassessment_days]),
		"remediation": "Complete the unaffiliated third-party verification within 90 calendar days of the R1 risk assessment and record the date",
	}
}

_findings contains v if {
	not third_party_verification_performed
	v := {
		"standard": "CIP-014",
		"requirement": "R2",
		"severity": "high",
		"description": "Unaffiliated third-party verification of risk assessment not performed",
		"remediation": "Engage unaffiliated third party to verify risk assessment within required timeframe",
	}
}

_findings contains v if {
	not station_physical_security_plans
	v := {
		"standard": "CIP-014",
		"requirement": "R5",
		"severity": "critical",
		"description": "Physical security plan not in place for one or more applicable Transmission stations",
		"remediation": "Develop and implement physical security plans for all applicable Transmission stations",
	}
}

_findings contains v if {
	not physical_security_plans_developed
	v := {
		"standard": "CIP-014",
		"requirement": "R5",
		"severity": "critical",
		"description": "Physical security plan does not meet R5 requirements for one or more applicable stations",
		"remediation": "Ensure plans include CIP Senior Manager approval, threat assessment, and required security controls",
	}
}

_findings contains v if {
	not physical_threat_assessments_performed
	v := {
		"standard": "CIP-014",
		"requirement": "R4",
		"severity": "high",
		"description": "Physical threat assessment not performed by qualified subject matter expert",
		"remediation": "Conduct physical threat assessment by qualified security professional for each applicable station",
	}
}

_findings contains v if {
	not plan_development_timely
	v := {
		"standard": "CIP-014",
		"requirement": "R5",
		"severity": "high",
		"description": "Physical security plan not developed within 120 calendar days following the completion of Requirement R2 for one or more applicable stations",
		"remediation": "Develop the physical security plan within 120 calendar days of the R2 third-party verification and record its development date",
	}
}

_findings contains v if {
	not plan_implementation_timely
	v := {
		"standard": "CIP-014",
		"requirement": "R5",
		"severity": "high",
		"description": "Physical security plan not executed according to the timeline specified in the plan for one or more applicable stations (the timeline is the entity's own, Part 5.3; where the plan states none, this library uses 12 months from completing R2, which is not a CIP-014-3 number)",
		"remediation": "Complete the enhancements and modifications within the plan's own timeline and record the implementation date; state the timeline in execution_timeline_months",
	}
}

_findings contains v if {
	not transmission_operator_notified
	v := {
		"standard": "CIP-014",
		"requirement": "R3",
		"severity": "medium",
		"description": "Transmission Operator of the primary control center not notified within seven calendar days of completing R2, or not stated whether a notice is required (transmission_risk_assessment.control_center_notification.required, .transmission_operator_notified, .notification_date)",
		"remediation": "Notify the Transmission Operator that has operational control of the primary control center within seven calendar days of the R2 verification, or record required: false when no identified station has such a control center",
	}
}

# Advisory checks (not CIP-014-3 parts): reported apart from the findings that decide compliance.
_advisory_findings contains v if {
	not security_plans_reviewed
	v := {
		"standard": "CIP-014",
		"requirement": "R5",
		"severity": "medium",
		"description": "Physical security plan not reviewed within 36 calendar months (R5 supporting check: CIP-014-3 sets no review interval)",
		"remediation": "Review and update physical security plans within every 36 calendar months",
	}
}

_findings contains v if {
	not physical_security_plan_third_party_reviewed
	v := {
		"standard": "CIP-014",
		"requirement": "R6",
		"severity": "high",
		"description": "Physical security plan not reviewed by unaffiliated third party",
		"remediation": "Engage unaffiliated third party with physical security expertise to review security plan within 90 calendar days of completion",
	}
}

_advisory_findings contains v if {
	not assessment_updated_after_changes
	v := {
		"standard": "CIP-014",
		"requirement": "R1",
		"severity": "medium",
		"description": "Transmission risk assessment not updated within 60 days of a qualifying topology change (R1 supporting check, not a part of CIP-014-3)",
		"remediation": "Re-perform the risk assessment within 60 days of any qualifying change to transmission topology",
	}
}

# A dated record that is absent, not a date, or later than the evaluation time
# gets its own finding, so missing evidence is not reported as "overdue" and a
# future date is never read as a completed activity.
_findings contains v if {
	some e in dated_evidence
	date_problem(e.value) == "missing"
	v := {
		"standard": "CIP-014",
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
		"standard": "CIP-014",
		"requirement": e.requirement,
		"severity": "high",
		"description": sprintf("input.%s (%v) is later than the evaluation time — a future date is not evidence of a completed activity", [e.path, e.value]),
		"remediation": sprintf("Record in input.%s the date the activity was actually completed", [e.path]),
	}
}

_advisory_findings contains v if {
	some e in advisory_dated_evidence
	date_problem(e.value) == "missing"
	v := {
		"standard": "CIP-014",
		"requirement": e.requirement,
		"severity": "medium",
		"description": sprintf("evidence missing — input.%s not collected or not an RFC 3339 date", [e.path]),
		"remediation": sprintf("Collect input.%s as an RFC 3339 timestamp", [e.path]),
	}
}

_advisory_findings contains v if {
	some e in advisory_dated_evidence
	date_problem(e.value) == "future"
	v := {
		"standard": "CIP-014",
		"requirement": e.requirement,
		"severity": "high",
		"description": sprintf("input.%s (%v) is later than the evaluation time — a future date is not evidence of a completed activity", [e.path, e.value]),
		"remediation": sprintf("Record in input.%s the date the activity was actually completed", [e.path]),
	}
}

# =============================================================================
# OVERALL COMPLIANCE
# =============================================================================

default compliant := false

# CIP-014-3 section 4.1: the standard applies to Transmission Owners (4.1.1) and to the Transmission Operators they
# notify (4.1.2). An entity that is neither declares transmission_risk_assessment.registered_transmission_owner: false
# and .notified_transmission_operator: false (only those booleans). The standard is then not applicable: compliant, no
# findings, every control not applicable. A Transmission Owner whose assessment identified no station is not exempt.
# nerc_cip_main reads the same facts (validation 2026-12-25), so a direct query and the entry point agree.
default declared_not_applicable := false

declared_not_applicable if {
	input.transmission_risk_assessment.registered_transmission_owner == false
	input.transmission_risk_assessment.notified_transmission_operator == false
}

violations contains v if {
	some v in _findings
	not declared_not_applicable
}

advisory_findings contains v if {
	some v in _advisory_findings
	not declared_not_applicable
}

compliant if declared_not_applicable

# One rule for both cases: with no station identified, R4 to R6 and R1.2 are met by that documented identification,
# and R1, R1.1 (60 months) and R2 are still required (validation 2026-12-25: a "no stations" flag with a 2005
# assessment passed).
compliant if {
	risk_assessment_performed
	risk_assessment_methodology_adequate
	risk_assessment_current
	third_party_verification_performed
	third_party_verification_timely
	transmission_operator_notified
	applicable_stations_identified
	station_physical_security_plans
	physical_security_plans_developed
	physical_threat_assessments_performed
	plan_development_timely
	plan_implementation_timely
	physical_security_plan_third_party_reviewed
}

# A per-item check over a list that is absent, not a list or empty judges nothing and used to read as met (audit
# 2026-12-14 follow-up). The requirement rules above need the list; this names the missing evidence.
_findings contains v if {
	count(_stations) == 0
	not no_applicable_stations
	v := {
		"standard": "CIP-014",
		"requirement": "R1",
		"severity": "high",
		"description": "evidence missing — input.applicable_transmission_stations not collected, not a list or empty; no station could be judged under R4, R5 or R6 (when the risk assessment identified none, set transmission_risk_assessment.no_applicable_stations_documented to true and send an empty list)",
		"remediation": "Collect the applicable Transmission stations the R1 risk assessment identified, or document that there are none",
	}
}

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# The execution timeline is stated per plan (station_security_plans[id].execution_timeline_months), so the report
# lists it once for each applicable station that has a plan: the value applied, this library's default and where
# the value came from. A timeline longer than the default gets a notice, also listed in parameter_notices. A
# notice is information: the plan's own timeline still decides R5, as before.
_op_plan_ids := sort([s.station_id |
	some s in _stations
	is_object(object.get(input, ["station_security_plans", s.station_id], null))
])

_op_raw(id) := object.get(input, ["station_security_plans", id, "execution_timeline_months"], null)

default _op_applied(_) := null

_op_applied(id) := execution_timeline_months(input.station_security_plans[id])

# A value that is present and is not a number above 0 (null included) gives no timeline: "not usable".
_op_source(id) := "not usable" if {
	_op_applied(id) == null
} else := "organization" if {
	_op_applied(id) == _op_raw(id)
} else := "library default"

_op_looser(id) if {
	_op_source(id) == "organization"
	_op_applied(id) > default_execution_timeline_months
}

_op_notice(id) := sprintf("station_security_plans[%v].execution_timeline_months is %v, looser than this library's default of %v; the organization set it", [id, _op_applied(id), default_execution_timeline_months])

_op_notice_part(id) := {"looser_than_default": true, "notice": _op_notice(id)} if {
	_op_looser(id)
} else := {"looser_than_default": false}

organization_parameters := [object.union(
	{
		"name": "execution_timeline_months",
		"path": sprintf("station_security_plans[%v].execution_timeline_months", [id]),
		"value": _op_applied(id),
		"library_default": default_execution_timeline_months,
		"source": _op_source(id),
		"limit": "max",
	},
	_op_notice_part(id),
) |
	some id in _op_plan_ids
]

parameter_notices := [_op_notice(id) |
	some id in _op_plan_ids
	_op_looser(id)
]

report := {
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"standard": "CIP-014-3",
	"title": "Physical Security of Transmission Stations and Substations",
	"compliant": compliant,
	"applicable": declared_not_applicable == false,
	"requirements": {
		"R1_risk_assessment_performed": risk_assessment_performed,
		"R1_methodology_adequate": risk_assessment_methodology_adequate,
		"R1_1_assessment_current": risk_assessment_current,
		"R1_stations_identified": applicable_stations_identified,
		"R1_advisory_assessment_updated_after_changes": assessment_updated_after_changes,
		"R2_third_party_verification": third_party_verification_performed,
		"R2_2_verification_timely": third_party_verification_timely,
		"R2_advisory_rc_notified": rc_notified_of_verification,
		"R3_transmission_operator_notified": transmission_operator_notified,
		"R4_threat_assessments": physical_threat_assessments_performed,
		"R5_security_plans_in_place": station_physical_security_plans,
		"R5_security_plans_adequate": physical_security_plans_developed,
		"R5_development_timely": plan_development_timely,
		"R5_implementation_timely": plan_implementation_timely,
		"R5_advisory_plans_reviewed": security_plans_reviewed,
		"R5_advisory_updated_after_changes": plan_updated_after_topology_changes,
		"R6_third_party_review": physical_security_plan_third_party_reviewed,
	},
	"station_summary": {
		"total_applicable_stations": count(_stations),
		"stations_with_plans": count([s | some s in _stations; input.station_security_plans[s.station_id].documented == true]),
	},
	"reassessment_cycle_months": reassessment_months,
	"violations": violations,
	"violation_count": count(violations),
	"advisory_findings": advisory_findings,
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

not_applicable_controls := total_controls if declared_not_applicable

else := 0

_requirements_not_met := 0 if declared_not_applicable

else := count([k | some k, ok in _scored_requirements; ok != true])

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
not_implemented := ["R3 Part 3.1 (notify the Transmission Operator when a station is removed from the R1 list)"]

compliance_report := object.union(report, {
	"not_implemented": not_implemented,
	"total_controls": total_controls,
	"failed_controls": failed_controls,
	"not_applicable_controls": not_applicable_controls,
	"passed_controls": (total_controls - failed_controls) - not_applicable_controls,
	"control_results": control_results,
	"control_result_counts": control_result_counts,
})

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
	"R1_risk_assessment_performed": {"requirement": ["R1"], "basis": "attestation", "evidence": [["transmission_risk_assessment"]], "profile": ["transmission_station"]},
	"R1_methodology_adequate": {"requirement": ["R1"], "basis": "attestation", "evidence": [["transmission_risk_assessment", "methodology"]], "profile": ["transmission_station"]},
	"R1_1_assessment_current": {"requirement": ["R1.1"], "basis": "evidence", "evidence": [["transmission_risk_assessment", "last_assessment_date"]], "profile": ["transmission_station"]},
	"R1_stations_identified": {"requirement": ["R1"], "basis": "evidence", "evidence": [["applicable_transmission_stations"]], "profile": ["transmission_station"]},
	"R2_third_party_verification": {"requirement": ["R2"], "basis": "evidence", "evidence": [["transmission_risk_assessment", "third_party_verification"]], "profile": ["transmission_station"]},
	"R2_2_verification_timely": {"requirement": ["R2.2"], "basis": "evidence", "evidence": [["transmission_risk_assessment", "third_party_verification", "last_verification_date"]], "profile": ["transmission_station"]},
	"R3_transmission_operator_notified": {"requirement": ["R3"], "basis": "evidence", "evidence": [["transmission_risk_assessment", "control_center_notification"]], "profile": ["transmission_station"]},
	"R4_threat_assessments": {"requirement": ["R4"], "basis": "evidence", "evidence": [["applicable_transmission_stations"], ["station_security_plans"]], "profile": ["transmission_station"]},
	"R5_security_plans_in_place": {"requirement": ["R5"], "basis": "attestation", "evidence": [["applicable_transmission_stations"], ["station_security_plans"]], "profile": ["transmission_station"]},
	"R5_security_plans_adequate": {"requirement": ["R5"], "basis": "attestation", "evidence": [["applicable_transmission_stations"], ["station_security_plans"]], "profile": ["transmission_station"]},
	"R5_development_timely": {"requirement": ["R5"], "basis": "evidence", "evidence": [["applicable_transmission_stations"], ["station_security_plans"]], "profile": ["transmission_station"]},
	"R5_implementation_timely": {"requirement": ["R5"], "basis": "evidence", "evidence": [["applicable_transmission_stations"], ["station_security_plans"]], "profile": ["transmission_station"]},
	"R6_third_party_review": {"requirement": ["R6", "R6.2"], "basis": "evidence", "evidence": [["applicable_transmission_stations"], ["station_security_plans"]], "profile": ["transmission_station"]},
}

# The keys not_applicable_controls counts: every key when the entity declares it is neither a registered Transmission
# Owner nor a notified Transmission Operator. profile here is "transmission_station": CIP-014 applies to Transmission
# stations and substations, not to BES Cyber System impact ratings.
_cr_not_applicable := {k | some k, _ in _scored_requirements; declared_not_applicable}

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
