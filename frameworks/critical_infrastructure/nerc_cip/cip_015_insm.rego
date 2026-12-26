# METADATA
# title: "NERC CIP-015-1: Internal Network Security Monitoring (INSM)"
# custom:
#   class: ot
#   framework: nerc_cip
#   source: nerc
#   domains: [ot, energy, bulk-electric]
#   coverage:
#     checks: 16
#     cited: 4
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.8.0
package nerc_cip_cip015

import rego.v1

# NERC CIP-015-1: Internal Network Security Monitoring (INSM)
# NERC Board adoption 2024-05-09; FERC order issued 2025-06-26 (Docket No.
# RM24-7-000). US status on 2026-11-23: subject to future enforcement, effective
# date of the requirements 2028-10-01 (NERC US Effective Date Status workbook).
# CIP-015-2 is approved (2026-08-10) with an effective date of 2029-10-01.
# Source: https://www.nerc.com/globalassets/standards/reliability-standards/cip/cip-015-1.pdf
#
# Applies to networks protected by the Electronic Security Perimeter(s) of:
#   - High Impact BES Cyber Systems
#   - Medium Impact BES Cyber Systems with External Routable Connectivity (ERC)
#
# Requirements of CIP-015-1:
#   R1 - documented process(es) for INSM: 1.1 network data feeds chosen with a
#        risk-based rationale, 1.2 method(s) to detect anomalous network
#        activity, 1.3 method(s) to evaluate anomalous activity
#   R2 - retain INSM data associated with anomalous activity
#   R3 - protect INSM data from unauthorized deletion or modification
#
# What decides compliance (cip_015_compliant), by CIP-015-1 part:
#   R1      requirement_r1: applicable systems identified (r1_systems_identified), a
#           documented process (r3_documentation_exists: insm.documentation_review
#           .documented and .reviewer), and, for every applicable system:
#   R1.1    part_1_1: network_data_feeds.implemented and
#           network_data_feeds.risk_based_rationale_documented
#   R1.2    r2_2_compliant: anomaly_detection.implemented and .covers_esp
#   R1.3    r2_4_compliant: response_process.documented, .includes_notification,
#           .includes_investigation
#   R2      requirement_r2: insm.data_retention.process_documented and
#           .retains_anomalous_data_until_action_complete
#   R3      requirement_r3: insm.data_protection.process_documented and
#           .mitigates_unauthorized_deletion_or_modification
# Supporting checks, reported in supporting_checks and supporting_findings and not
# part of the verdict (CIP-015-1 does not require them; validation 2026-12-25):
# the network baseline (r2_1, one example of R1.2 evidence in M1), malicious
# communication tools (r2_3), the 365-day scope review (r1_annual_review_current)
# and the 15-month documentation review (r3_review_current).
# The checks keep their historical r1_/r2_/r3_ names; requirement_r1/r2/r3 and the
# findings carry the CIP-015-1 numbering. The aggregates that no longer decide the
# verdict are named supporting_* (supporting_r1_scope_checks,
# supporting_r1_implementation_checks, supporting_r1_documentation_checks,
# supporting_network_baseline, supporting_malicious_comm_detection).
#
# Section 4.2.3.6 exempts "Responsible Entities that identify that they have no BES
# Cyber Systems categorized as high impact or medium impact with External Routable
# Connectivity (ERC)". not_applicable is true only when bes_cyber_systems is a
# non-empty list in which every row is rated low, or medium with
# has_external_routable_connectivity: false, and no other record in the input
# rates a system high, or medium without that boolean false. An unrated row keeps
# the standard in scope.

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

# Why a dated record cannot be used: "future", or "missing" when it is absent,
# of the wrong type or not RFC 3339. Undefined for a usable date.
date_problem(v) := "future" if date_ns(v) > now_ns

date_problem(v) := "missing" if not date_ns(v)

# ---------------------------------------------------------------------------
# R1: INSM Categorization
# Identify BES Cyber Systems with ERC that require INSM, review annually
# ---------------------------------------------------------------------------

supporting_r1_scope_checks if {
	r1_systems_identified
	r1_annual_review_current
}

# At least one system must be evaluated for INSM applicability. Systems that are
# explicitly out of scope (low impact, or no External Routable Connectivity) are
# not judged: listing one must not make R1 false.
# The system id and ESP name must be non-empty strings: bare references passed on 1, true
# and the string "false", and count() of a string systems value is its length (audit
# 2026-11-28 M5).
_nonempty_string(v) if {
	is_string(v)
	v != ""
}

r1_systems_identified if {
	insm_systems_present
	every system in [s | some s in input.insm.systems; not insm_out_of_scope(s)] {
		_nonempty_string(system.system_id)
		_rating(system) in ["high", "medium"]
		system.has_external_routable_connectivity == true
		_nonempty_string(system.esp_name)
	}
}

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

insm_out_of_scope(system) if _rating(system) == "low"

insm_out_of_scope(system) if system.has_external_routable_connectivity == false

r1_annual_review_current if {
	age_days(input.insm.categorization_review_date) <= 365
}

# ---------------------------------------------------------------------------
# R2: INSM Implementation
# For each system in R1, implement monitoring within each ESP
# ---------------------------------------------------------------------------

# No INSM system inventory is no evidence: R2 cannot be reported compliant.
insm_systems_present if {
	is_array(input.insm.systems)
	count(input.insm.systems) > 0
}

# Systems in scope for Parts 1.1 to 1.3: every listed system that is not out of scope (rated low, or medium with
# has_external_routable_connectivity false; see insm_out_of_scope). Until 2026-12-26 only a row rated high or medium
# with ERC exactly true was judged, so a row whose rating could not be read, or whose ERC was not stated, was skipped
# and Parts 1.1 to 1.3 passed over it with nothing judged. An impact rating that cannot be read keeps a system in scope
# (decision 6), as R1 scope (r1_systems_identified) and the 4.2.3.6 exemption already read it.
r2_applicable(system) if not insm_out_of_scope(system)

# Each sub-requirement needs ALL of its elements (they were previously OR-ed, so
# one satisfied element reported the whole sub-requirement as met).
r2_1_ok(system) if {
	system.network_baseline.established == true
	system.network_baseline.documented == true
}

r2_2_ok(system) if {
	system.anomaly_detection.implemented == true
	system.anomaly_detection.covers_esp == true
}

r2_3_ok(system) if {
	system.malicious_comm_detection.capability_documented == true

	# a non-empty list of tools; count() of a string or an object passed (audit 2026-11-28 M5)
	is_array(system.malicious_comm_detection.tools)
	count(system.malicious_comm_detection.tools) > 0
	every tool in system.malicious_comm_detection.tools {
		_tool_named(tool)
	}
}

# The name of the tool, or an object that describes it: null, "" and {} name none.
_tool_named(tool) if _nonempty_string(tool)

_tool_named(tool) if {
	is_object(tool)
	count(tool) > 0
}

r2_4_ok(system) if {
	system.response_process.documented == true
	system.response_process.includes_notification == true
	system.response_process.includes_investigation == true
}

supporting_r1_implementation_checks if {
	insm_systems_present
	count(r2_violations) == 0
}

# CIP-015-1 R1.2: Network baseline established for each applicable system's ESP
supporting_network_baseline if {
	insm_systems_present
	violations := [system |
		system := input.insm.systems[_]
		r2_applicable(system)
		not r2_1_ok(system)
	]
	count(violations) == 0
}

# CIP-015-1 R1.2: Anomaly detection implemented within each ESP
r2_2_compliant if {
	insm_systems_present
	violations := [system |
		system := input.insm.systems[_]
		r2_applicable(system)
		not r2_2_ok(system)
	]
	count(violations) == 0
}

# CIP-015-1 R1.2: Capability to identify malicious communications within the ESP
supporting_malicious_comm_detection if {
	insm_systems_present
	violations := [system |
		system := input.insm.systems[_]
		r2_applicable(system)
		not r2_3_ok(system)
	]
	count(violations) == 0
}

# CIP-015-1 R1.3: Response process for malicious or anomalous communications
r2_4_compliant if {
	insm_systems_present
	violations := [system |
		system := input.insm.systems[_]
		r2_applicable(system)
		not r2_4_ok(system)
	]
	count(violations) == 0
}

# Aggregate R2 sub-requirement violations
r2_violations := violations if {
	r2_1_v := [v |
		system := input.insm.systems[_]
		r2_applicable(system)
		not r2_1_ok(system)
		v := {
			"system_id": object.get(system, "system_id", "unknown"),
			"sub_requirement": "R1.2",
			"finding": "Network baseline not established and documented for ESP (supporting check: one example of R1.2 evidence in M1, not a requirement)",
			"esp": object.get(system, "esp_name", "unknown"),
			"supporting": true,
		}
	]
	r2_2_v := [v |
		system := input.insm.systems[_]
		r2_applicable(system)
		not r2_2_ok(system)
		v := {
			"system_id": object.get(system, "system_id", "unknown"),
			"sub_requirement": "R1.2",
			"finding": "Anomaly detection not implemented across the ESP",
			"esp": object.get(system, "esp_name", "unknown"),
			"supporting": false,
		}
	]
	r2_3_v := [v |
		system := input.insm.systems[_]
		r2_applicable(system)
		not r2_3_ok(system)
		v := {
			"system_id": object.get(system, "system_id", "unknown"),
			"sub_requirement": "R1.2",
			"finding": "Malicious communication detection capability not documented or no tools identified (supporting check, not a part of CIP-015-1)",
			"esp": object.get(system, "esp_name", "unknown"),
			"supporting": true,
		}
	]
	r2_4_v := [v |
		system := input.insm.systems[_]
		r2_applicable(system)
		not r2_4_ok(system)
		v := {
			"system_id": object.get(system, "system_id", "unknown"),
			"sub_requirement": "R1.3",
			"finding": "Response process for anomalous/malicious communications not fully documented (documented, notification, investigation)",
			"esp": object.get(system, "esp_name", "unknown"),
			"supporting": false,
		}
	]
	v_1_2 := array.concat(r2_1_v, r2_2_v)
	v_1_2_3 := array.concat(v_1_2, r2_3_v)
	violations := array.concat(v_1_2_3, r2_4_v)
}

# ---------------------------------------------------------------------------
# R3: Documentation Management
# Review and update INSM documentation within 15 calendar months (455 days)
# ---------------------------------------------------------------------------

supporting_r1_documentation_checks if {
	r3_documentation_exists
	r3_review_current
}

r3_documentation_exists if {
	input.insm.documentation_review.documented == true
	_nonempty_string(input.insm.documentation_review.reviewer)
}

r3_review_current if {
	age_days(input.insm.documentation_review.last_review_date) <= 455
}

# ---------------------------------------------------------------------------
# Overall CIP-015 Compliance
# ---------------------------------------------------------------------------

default supporting_r1_scope_checks := false

default supporting_r1_implementation_checks := false

default supporting_r1_documentation_checks := false

default supporting_network_baseline := false

default r2_2_compliant := false

default supporting_malicious_comm_detection := false

default r2_4_compliant := false

default r3_documentation_exists := false

default r3_review_current := false

default r1_systems_identified := false

default r1_annual_review_current := false

# CIP-015-1 R1 Part 1.1: network data feed(s), chosen with a risk-based rationale, for every applicable system.
default part_1_1 := false

part_1_1_ok(system) if {
	system.network_data_feeds.implemented == true
	system.network_data_feeds.risk_based_rationale_documented == true
}

part_1_1 if {
	insm_systems_present
	every system in [s | some s in input.insm.systems; r2_applicable(s)] {
		part_1_1_ok(system)
	}
}

# CIP-015-1 R1: documented process(es) with Parts 1.1, 1.2 (anomaly detection) and 1.3 (evaluation).
default requirement_r1 := false

requirement_r1 if {
	r1_systems_identified
	r3_documentation_exists
	part_1_1
	r2_2_compliant
	r2_4_compliant
}

# CIP-015-1 R2: retain INSM data associated with anomalous activity until the action is complete.
default requirement_r2 := false

requirement_r2 if {
	input.insm.data_retention.process_documented == true
	input.insm.data_retention.retains_anomalous_data_until_action_complete == true
}

# CIP-015-1 R3: protect INSM data (R1) and retained data (R2) against unauthorized deletion or modification.
default requirement_r3 := false

requirement_r3 if {
	input.insm.data_protection.process_documented == true
	input.insm.data_protection.mitigates_unauthorized_deletion_or_modification == true
}

# Section 4.2.3.6 exemption (see the header).
default not_applicable := false

not_applicable if {
	is_array(input.bes_cyber_systems)
	count(input.bes_cyber_systems) > 0
	every s in input.bes_cyber_systems {
		_exempt_row(s)
	}
	count(_in_scope_elsewhere) == 0
}

_exempt_row(s) if _rating(s) == "low"

_exempt_row(s) if {
	_rating(s) == "medium"
	s.has_external_routable_connectivity == false
}

# Any other record that carries a rating and is not itself exempt (high, medium with ERC true or not stated, or a
# rating that cannot be read) keeps the standard in scope.
_in_scope_elsewhere contains path if {
	walk(input, [path, node])
	count(path) > 0
	path[0] != "bes_cyber_systems"

	# CIP-014 Transmission station records carry an impact_level of the station, not the rating of a BES Cyber System:
	# they never end the 4.2.3.5 / 4.2.3.6 exemptions (validation 2026-12-25)
	not path[0] in {"applicable_transmission_stations", "station_security_plans", "transmission_risk_assessment", "transmission_topology_changes"}
	is_object(node)
	some k in ["impact_categorization", "impact_level"]
	object.get(node, k, null) != null
	not _exempt_row(node)
}

cip_015_compliant if not_applicable

cip_015_compliant if {
	requirement_r1
	requirement_r2
	requirement_r3
}

default cip_015_compliant := false

# ---------------------------------------------------------------------------
# Violations
# ---------------------------------------------------------------------------

r1_violations := [violation |
	not r1_systems_identified
	violation := {
		"standard": "CIP-015",
		"requirement": "R1",
		"sub_requirement": "R1 - INSM scope (supporting check)",
		"severity": "high",
		"description": "BES Cyber Systems requiring INSM not properly identified or documented",
		"remediation": "Identify all High Impact and Medium Impact (with External Routable Connectivity) BES Cyber Systems whose ESP networks need INSM",
	}
]

r1_review_violations := [violation |
	not r1_annual_review_current
	violation := {
		"standard": "CIP-015",
		"requirement": "R1",
		"sub_requirement": "R1 - scope review (supporting check, not a part of CIP-015-1)",
		"severity": "medium",
		"description": "INSM categorization review not performed within the last 365 days",
		"remediation": "Perform and document annual review of INSM categorization",
	}
]

r2_agg_violations := [violation |
	v := r2_violations[_]
	violation := {
		"standard": "CIP-015",
		"requirement": "R1",
		"sub_requirement": v.sub_requirement,
		"severity": "critical",
		"description": v.finding,
		"system_id": v.system_id,
		"esp": v.esp,
		"supporting": v.supporting,
		"remediation": "Implement required INSM capability within the Electronic Security Perimeter",
	}
]

r3_violations := [violation |
	not r3_documentation_exists
	violation := {
		"standard": "CIP-015",
		"requirement": "R1",
		"sub_requirement": "R1 - documented process(es)",
		"severity": "medium",
		"description": "INSM documentation not established or missing required fields",
		"remediation": "Create and maintain INSM documentation with reviewer identification",
	}
]

r3_review_violations := [violation |
	not r3_review_current
	violation := {
		"standard": "CIP-015",
		"requirement": "R1",
		"sub_requirement": "R1 - documentation review (supporting check, not a part of CIP-015-1)",
		"severity": "medium",
		"description": "INSM documentation not reviewed within 15 calendar months (455 days)",
		"remediation": "Review and update INSM documentation every 15 calendar months (an interval of this library: CIP-015-1 sets no review interval)",
	}
]

# Dated evidence the recency checks read. A date that is absent, not a date, or
# later than the evaluation time gets its own finding: missing evidence is not
# reported as "overdue" and a future date is never read as a completed review.
dated_evidence := [
	{"path": "insm.categorization_review_date", "value": object.get(input, ["insm", "categorization_review_date"], null)},
	{"path": "insm.documentation_review.last_review_date", "value": object.get(input, ["insm", "documentation_review", "last_review_date"], null)},
]

date_violations := [violation |
	some e in dated_evidence
	problem := date_problem(e.value)
	violation := {
		"standard": "CIP-015",
		"requirement": "R1",
		"sub_requirement": "R1 - dated evidence (supporting check)",
		"severity": {"missing": "medium", "future": "high"}[problem],
		"description": {
			"missing": sprintf("evidence missing — input.%s not collected or not an RFC 3339 date", [e.path]),
			"future": sprintf("input.%s (%v) is later than the evaluation time — a future date is not evidence of a completed activity", [e.path, e.value]),
		}[problem],
		"remediation": sprintf("Record in input.%s the RFC 3339 date the review was actually completed", [e.path]),
	}
]

part_1_1_violations := [violation |
	some system in input.insm.systems
	r2_applicable(system)
	not part_1_1_ok(system)
	violation := {
		"standard": "CIP-015",
		"requirement": "R1",
		"sub_requirement": "R1.1",
		"severity": "critical",
		"description": "Network data feed(s) not implemented, or no documented risk-based rationale for selecting them (network_data_feeds.implemented, .risk_based_rationale_documented)",
		"system_id": object.get(system, "system_id", "unknown"),
		"esp": object.get(system, "esp_name", "unknown"),
		"remediation": "Implement network data feed(s) monitoring connections, devices and network communications, and document the risk-based rationale used to select them",
	}
]

r2_retention_violations := [violation |
	not requirement_r2
	violation := {
		"standard": "CIP-015",
		"requirement": "R2",
		"sub_requirement": "R2",
		"severity": "high",
		"description": "No documented process to retain INSM data associated with anomalous network activity until the action is complete (insm.data_retention.process_documented, .retains_anomalous_data_until_action_complete)",
		"remediation": "Document and implement retention of INSM data for anomalous activity at a minimum until the R1 Part 1.3 action is complete",
	}
]

r3_protection_violations := [violation |
	not requirement_r3
	violation := {
		"standard": "CIP-015",
		"requirement": "R3",
		"sub_requirement": "R3",
		"severity": "high",
		"description": "No documented process to protect INSM data against unauthorized deletion or modification (insm.data_protection.process_documented, .mitigates_unauthorized_deletion_or_modification)",
		"remediation": "Document and implement protection of collected and retained INSM data against unauthorized deletion or modification",
	}
]

_gating_r2_agg := [v | some v in r2_agg_violations; v.supporting == false]

_supporting_r2_agg := [v | some v in r2_agg_violations; v.supporting == true]

# Findings that decide the verdict. Empty when the standard is not applicable.
cip_015_violations := [] if not_applicable

else := violations if {
	v_r1 := array.concat(r1_violations, r3_violations)
	v_r1_parts := array.concat(v_r1, array.concat(part_1_1_violations, _gating_r2_agg))
	violations := array.concat(v_r1_parts, array.concat(r2_retention_violations, r3_protection_violations))
}

# Supporting checks (not part of CIP-015-1): reported, never part of the verdict.
supporting_findings := [] if not_applicable

else := findings if {
	v_reviews := array.concat(r1_review_violations, r3_review_violations)
	findings := array.concat(array.concat(v_reviews, _supporting_r2_agg), date_violations)
}

# ---------------------------------------------------------------------------
# Compliance Score
# ---------------------------------------------------------------------------

default cip_015_score := 0

cip_015_score := 100 if not_applicable

else := score if {
	checks := [
		r1_systems_identified,
		r3_documentation_exists,
		part_1_1,
		r2_2_compliant,
		r2_4_compliant,
		requirement_r2,
		requirement_r3,
	]
	passed := count([c | c := checks[_]; c == true])
	score := (passed * 100) / count(checks)
}

# ---------------------------------------------------------------------------
# Compliance Report
# ---------------------------------------------------------------------------

# insm.systems: null left count() undefined and the whole report with it (audit 2026-11-28 M5).
_systems_list := input.insm.systems if insm_systems_present

else := []

cip_015_compliance_report := {
	"standard": "CIP-015-1",
	"title": "Internal Network Security Monitoring (INSM)",
	"compliant": cip_015_compliant,
	"score": cip_015_score,
	"applicable": not_applicable == false,
	"requirements": {
		"R1_documented_insm_process": requirement_r1,
		"R2_retention_of_insm_data": requirement_r2,
		"R3_protection_of_insm_data": requirement_r3,
	},
	"sub_requirements": {
		"R1_applicable_systems_identified": r1_systems_identified,
		"R1_documented_process": r3_documentation_exists,
		"R1_1_network_data_feeds": part_1_1,
		"R1_2_anomaly_detection": r2_2_compliant,
		"R1_3_response_process": r2_4_compliant,
	},
	"supporting_checks": {
		"network_baseline": supporting_network_baseline,
		"malicious_comm_detection": supporting_malicious_comm_detection,
		"scope_review_within_365_days": r1_annual_review_current,
		"documentation_review_within_15_months": r3_review_current,
	},
	"not_implemented": [],
	"control_results": control_results,
	"control_result_counts": control_result_counts,
	"supporting_findings": supporting_findings,
	"violations": cip_015_violations,
	"violation_count": count(cip_015_violations),
	"systems_assessed": count(_systems_list),
	"applicable_systems": count([s | s := input.insm.systems[_]; _rating(s) in ["high", "medium"]; s.has_external_routable_connectivity == true]),
	"metadata": {
		"standard": "NERC CIP-015-1",
		"full_title": "Internal Network Security Monitoring",
		"approved": "FERC order issued 2025-06-26 (Docket No. RM24-7-000)",
		"us_status": "subject to future enforcement",
		"us_effective_date": "2028-10-01",
		"regulatory_authority": "NERC / FERC",
		"penalties": "Up to $1M per day per violation",
	},
}

# ---------------------------------------------------------------------------
# Control counts and per-requirement results (control_results / control_result_counts)
# ---------------------------------------------------------------------------
#
# The other NERC CIP section reports carry total_controls / failed_controls / not_applicable_controls /
# passed_controls. This package computes them with the same meaning (2026-12-26) as package rules, and passed_controls
# below; they are not added to cip_015_compliance_report, whose shape the bad-input harness and the product read as a
# gate (a report with failed_controls is judged as a scored section, which needs its own fixture work first). One control is one requirement part:
# the five R1 parts of sub_requirements (R1 itself is their conjunction, so it is not counted again) plus R2
# and R3, seven in all. Not applicable (section 4.2.3.6) makes every part not applicable; with no facts every part
# fails; compliant is exactly "every part met", so a report that is not compliant always has a failed part.
#
# control_results: one row per part, passes included, in key order, read from the same booleans as the report and
# the findings (see the block in nerc_cip.cip_007 for the status rules). The findings of CIP-015 all say
# "requirement": "R1" for the five R1 parts and tell them apart by sub_requirement, so a row's `requirement` lists
# sub_requirement labels here. With no INSM systems listed, Parts 1.1 to 1.3 have nothing to judge and fail on the
# scope finding, which they list. profile: high impact, and medium impact with External Routable Connectivity.

default _facts_supplied := false

_facts_supplied if {
	is_object(input)
	count(object.keys(input)) > 0
}

# The same rules as the report's sub_requirements and its R2 / R3 entries (the report cannot be read here: these rows
# are part of it). test_cip_015_control_results checks the keys and values against the report. Named
# _section_controls, a reporting name the control counter (scripts/rego_ast.py) skips: these are not new checks.
_section_controls := {
	"R1_applicable_systems_identified": r1_systems_identified,
	"R1_documented_process": r3_documentation_exists,
	"R1_1_network_data_feeds": part_1_1,
	"R1_2_anomaly_detection": r2_2_compliant,
	"R1_3_response_process": r2_4_compliant,
	"R2_retention_of_insm_data": requirement_r2,
	"R3_protection_of_insm_data": requirement_r3,
}

_scored_requirements := _section_controls

total_controls := count(_scored_requirements)

not_applicable_controls := total_controls if not_applicable

else := 0

_requirements_not_met := 0 if not_applicable

else := count([k | some k, ok in _scored_requirements; ok != true])

default failed_controls := 0

failed_controls := total_controls if not _facts_supplied

failed_controls := _requirements_not_met if {
	_facts_supplied
	cip_015_compliant
}

failed_controls := max([_requirements_not_met, 1]) if {
	_facts_supplied
	not cip_015_compliant
}

passed_controls := (total_controls - failed_controls) - not_applicable_controls

CONTROL_STATUSES := ["pass", "fail", "evidence_missing", "not_attested", "not_applicable"]

CONTROL_INDEX := {
	"R1_applicable_systems_identified": {"requirement": ["R1 - INSM scope (supporting check)"], "basis": "evidence", "evidence": [["insm", "systems"]], "profile": ["high", "medium"]},
	"R1_documented_process": {"requirement": ["R1 - documented process(es)"], "basis": "attestation", "evidence": [["insm", "documentation_review"]], "profile": ["high", "medium"]},
	"R1_1_network_data_feeds": {"requirement": ["R1.1", "R1 - INSM scope (supporting check)"], "basis": "evidence", "evidence": [["insm", "systems"]], "profile": ["high", "medium"]},
	"R1_2_anomaly_detection": {"requirement": ["R1.2", "R1 - INSM scope (supporting check)"], "basis": "evidence", "evidence": [["insm", "systems"]], "profile": ["high", "medium"]},
	"R1_3_response_process": {"requirement": ["R1.3", "R1 - INSM scope (supporting check)"], "basis": "evidence", "evidence": [["insm", "systems"]], "profile": ["high", "medium"]},
	"R2_retention_of_insm_data": {"requirement": ["R2"], "basis": "attestation", "evidence": [["insm", "data_retention"]], "profile": ["high", "medium"]},
	"R3_protection_of_insm_data": {"requirement": ["R3"], "basis": "attestation", "evidence": [["insm", "data_protection"]], "profile": ["high", "medium"]},
}

_cr_not_applicable := {k | some k, _ in _scored_requirements; not_applicable}

_cr_standard := "CIP-015-1"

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

_cr_findings_by_label[label] contains v if {
	some v in cip_015_violations
	label := v.sub_requirement
}

_cr_row_findings(k, s) := [] if {
	s in {"pass", "not_applicable"}
} else := sort([v | some label in CONTROL_INDEX[k].requirement; some v in object.get(_cr_findings_by_label, label, set())])

control_results := [r |
	some k in sort(object.keys(_scored_requirements))
	e := CONTROL_INDEX[k]
	s := _cr_status(k)
	r := {
		"id": sprintf("%s %s", [_cr_standard, k]),
		"key": k,
		"standard": _cr_standard,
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
