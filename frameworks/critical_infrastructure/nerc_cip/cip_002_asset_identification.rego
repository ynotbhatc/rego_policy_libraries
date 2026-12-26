# METADATA
# title: "CIP-002-5.1a: BES Cyber System Categorization"
# custom:
#   class: ot
#   framework: nerc_cip
#   source: nerc
#   domains: [ot, energy, bulk-electric]
#   coverage:
#     checks: 25
#     cited: 8
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package nerc_cip.cip_002

import rego.v1

# fail-closed: these booleans are referenced by the report and must be false, not undefined, without facts
default all_bes_cyber_systems_categorized := false

default all_bes_cyber_systems_identified := false

default annual_review_performed := false

default categorization_criteria_documented := false

default cip_senior_manager_approval := false

default high_impact_criteria_documented := false

default medium_impact_criteria_documented := false

default review_triggered_by_changes := false

default eacms_classified := false

default pacs_classified := false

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

# CIP-002-5.1a: BES Cyber System Categorization
# Requirement: Identify and categorize BES Cyber Systems and their associated
# BES Cyber Assets according to the impact they could have on the reliability
# of the Bulk Electric System.
#
# Applicability: High Impact, Medium Impact, Low Impact BES Cyber Systems
# NERC Standards Reference: CIP-002-5.1a

# =============================================================================
# R1: BES Cyber System Identification and Categorization
# =============================================================================

# R1 - Each BES Cyber System must be identified (Parts 1.1 high impact, 1.2 medium
# impact, 1.3 assets containing low impact BES Cyber Systems)
# The inventory as a list, or [] when it is absent or not a list (null, a string): count() of anything else is
# an error, which left the whole report undefined.
default _systems := []

_systems := input.bes_cyber_systems if is_array(input.bes_cyber_systems)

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
	every entry in row[key] {
		not entry in {null, ""}
		not entry in [[], {}]
	}
}

_attr_present(row, key) if {
	is_object(row[key])
	count(row[key]) > 0
}

# functional_obligations and cyber_assets are lists: a text or an object in their place is not read.
_list_present(row, key) if {
	is_array(row[key])
	_attr_present(row, key)
}

all_bes_cyber_systems_identified if {
	count(_systems) > 0
	every system in _systems {
		_attr_present(system, "system_id")
		_attr_present(system, "system_name")
		_list_present(system, "functional_obligations")
		_list_present(system, "cyber_assets")
	}
}

# R1 - Each BES Cyber System must be categorized per Attachment 1
all_bes_cyber_systems_categorized if {
	count(_systems) > 0
	violations := [system |
		some system in _systems
		not valid_impact_categorization(_rating(system))
	]
	count(violations) == 0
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

valid_impact_categorization(cat) if cat == "high"
valid_impact_categorization(cat) if cat == "medium"
valid_impact_categorization(cat) if cat == "low"

# R1.1 - High Impact BES Cyber Systems — Attachment 1, Section 1 (the fact keys
# under attachment1.high_impact_criteria keep their historical criterion_2_* names)
high_impact_criteria_documented if {
	count(_systems) > 0 # no inventory shows no system without a high rating
	every system in _systems {
		valid_impact_categorization(_rating(system)) # an uncategorised system is no evidence
		_rating(system) != "high"
	}
} else if {
	high_systems := [s | s := input.bes_cyber_systems[_]; _rating(s) == "high"]
	count(high_systems) > 0
	input.attachment1.high_impact_criteria.criterion_2_1_control_centers.evaluated == true
	input.attachment1.high_impact_criteria.criterion_2_2_transmission_facilities.evaluated == true
	input.attachment1.high_impact_criteria.criterion_2_3_generation.evaluated == true
	input.attachment1.high_impact_criteria.criterion_2_4_systems.evaluated == true
	input.attachment1.high_impact_criteria.criterion_2_5_fca.evaluated == true
	input.attachment1.high_impact_criteria.criterion_2_6_eacms.evaluated == true
	input.attachment1.high_impact_criteria.rationale_documented == true
}

# R1.2 - Medium Impact BES Cyber Systems — Attachment 1, Section 2 (the fact keys
# under attachment1.medium_impact_criteria keep their historical criterion_3_* names)
medium_impact_criteria_documented if {
	count(_systems) > 0
	every system in _systems {
		valid_impact_categorization(_rating(system)) # an uncategorised system is no evidence
		_rating(system) != "medium"
	}
} else if {
	medium_systems := [s | s := input.bes_cyber_systems[_]; _rating(s) == "medium"]
	count(medium_systems) > 0
	input.attachment1.medium_impact_criteria.criterion_3_1_control_centers.evaluated == true
	input.attachment1.medium_impact_criteria.criterion_3_2_transmission.evaluated == true
	input.attachment1.medium_impact_criteria.criterion_3_3_generation.evaluated == true
	input.attachment1.medium_impact_criteria.criterion_3_4_eacms.evaluated == true
	input.attachment1.medium_impact_criteria.rationale_documented == true
}

# Categorization documentation and rationale
categorization_criteria_documented if {
	input.categorization_documentation.criteria_defined == true
	input.categorization_documentation.methodology_documented == true
	input.categorization_documentation.rationale_provided == true
	input.categorization_documentation.attachment1_used == true
}

# =============================================================================
# R2: Review and Approval (Parts 2.1 and 2.2)
# =============================================================================

# R2.1 - Review the identifications in R1 (and update them if there are changes)
# at least once every 15 calendar months
annual_review_performed if {
	age_days(input.categorization_documentation.last_review_date) <= 455 # 15 calendar months
}

# Applicability must be declared (decisions 2026-10-19): an explicit
# bes_environment_changes == false (or an empty list) means no change occurred;
# an absent key is "applicability not determined" and fails closed.
review_triggered_by_changes if {
	input.bes_environment_changes == false
}

review_triggered_by_changes if {
	is_array(input.bes_environment_changes)
	every change in input.bes_environment_changes {
		change.categorization_impact_assessed == true
		change.categorization_updated_if_needed == true
	}
}

# R2.2 - Have the CIP Senior Manager or delegate approve the identifications
# required by R1 at least once every 15 calendar months. (CIP-002-5.1a has two
# requirements; there is no R3.)
cip_senior_manager_approval if {
	input.categorization_documentation.cip_senior_manager_approved == true
	age_days(input.categorization_documentation.approval_date) <= 455 # 15 calendar months
}

dated_evidence contains {
	"requirement": "R2.1",
	"path": "categorization_documentation.last_review_date",
	"value": object.get(input, ["categorization_documentation", "last_review_date"], null),
}

dated_evidence contains {
	"requirement": "R2.2",
	"path": "categorization_documentation.approval_date",
	"value": object.get(input, ["categorization_documentation", "approval_date"], null),
}

# =============================================================================
# EACMS and PACS Classification
# =============================================================================

# Electronic Access Control or Monitoring Systems (EACMS) and
# Physical Access Control Systems (PACS) must also be classified
# Applicability must be declared (decisions 2026-10-19): an explicit
# `false` means the entity has none (not applicable); an absent key fails closed.
eacms_classified if {
	input.electronic_access_control_systems == false
}

eacms_classified if {
	is_array(input.electronic_access_control_systems)
	every eacm in input.electronic_access_control_systems {
		_attr_present(eacm, "associated_bes_system_id")
		valid_impact_categorization(_rating(eacm))
		_attr_present(eacm, "classification_rationale")
	}
}

pacs_classified if {
	input.physical_access_control_systems == false
}

pacs_classified if {
	is_array(input.physical_access_control_systems)
	every pac in input.physical_access_control_systems {
		_attr_present(pac, "associated_bes_system_id")
		valid_impact_categorization(_rating(pac))
	}
}

# =============================================================================
# VIOLATIONS
# =============================================================================

violations contains v if {
	not all_bes_cyber_systems_identified
	v := {
		"standard": "CIP-002",
		"requirement": "R1",
		"severity": "high",
		"description": "BES Cyber Systems not fully identified with required attributes",
		"remediation": "Identify all BES Cyber Systems with system_id, name, functional obligations, and cyber assets",
	}
}

violations contains v if {
	not all_bes_cyber_systems_categorized
	v := {
		"standard": "CIP-002",
		"requirement": "R1",
		"severity": "critical",
		"description": "One or more BES Cyber Systems lack valid impact categorization (high/medium/low)",
		"remediation": "Categorize all BES Cyber Systems per Attachment 1 criteria",
	}
}

violations contains v if {
	not categorization_criteria_documented
	v := {
		"standard": "CIP-002",
		"requirement": "R1",
		"severity": "high",
		"description": "Categorization methodology or rationale not documented",
		"remediation": "Document categorization criteria, methodology, and rationale using Attachment 1",
	}
}

violations contains v if {
	not annual_review_performed
	v := {
		"standard": "CIP-002",
		"requirement": "R2.1",
		"severity": "high",
		"description": "BES Cyber System categorization not reviewed within 15 calendar months",
		"remediation": "Review and update categorization at least every 15 calendar months",
	}
}

violations contains v if {
	not high_impact_criteria_documented
	v := {
		"standard": "CIP-002",
		"requirement": "R1.1",
		"severity": "high",
		"description": "High impact (Attachment 1, Section 1) criteria not evaluated for the identified high impact BES Cyber Systems",
		"remediation": "Evaluate every Attachment 1 Section 1 criterion and document the rationale",
	}
}

violations contains v if {
	not medium_impact_criteria_documented
	v := {
		"standard": "CIP-002",
		"requirement": "R1.2",
		"severity": "high",
		"description": "Medium impact (Attachment 1, Section 2) criteria not evaluated for the identified medium impact BES Cyber Systems",
		"remediation": "Evaluate every Attachment 1 Section 2 criterion and document the rationale",
	}
}

violations contains v if {
	not eacms_classified
	object.get(input, "electronic_access_control_systems", null) != null
	v := {
		"standard": "CIP-002",
		"requirement": "R1",
		"severity": "medium",
		"description": "One or more EACMS are not associated with a BES Cyber System and classified",
		"remediation": "Classify each EACMS with an associated system, impact categorization and rationale",
	}
}

violations contains v if {
	not pacs_classified
	object.get(input, "physical_access_control_systems", null) != null
	v := {
		"standard": "CIP-002",
		"requirement": "R1",
		"severity": "medium",
		"description": "One or more PACS are not associated with a BES Cyber System and classified",
		"remediation": "Classify each PACS with an associated system and impact categorization",
	}
}

violations contains v if {
	not review_triggered_by_changes
	object.get(input, "bes_environment_changes", null) != null
	v := {
		"standard": "CIP-002",
		"requirement": "R2.1",
		"severity": "medium",
		"description": "Changes to the BES environment were not assessed for categorization impact",
		"remediation": "Assess every environment change for categorization impact and update the categorization where needed",
	}
}

violations contains v if {
	not cip_senior_manager_approval
	v := {
		"standard": "CIP-002",
		"requirement": "R2.2",
		"severity": "medium",
		"description": "CIP Senior Manager or delegate has not approved the identifications within 15 calendar months",
		"remediation": "Obtain CIP Senior Manager or delegate approval of the R1 identifications at least once every 15 calendar months",
	}
}

# A dated record that is absent, not a date, or later than the evaluation time
# gets its own finding, so missing evidence is not reported as "overdue" and a
# future date is never read as a completed activity.
violations contains v if {
	some e in dated_evidence
	date_problem(e.value) == "missing"
	v := {
		"standard": "CIP-002",
		"requirement": e.requirement,
		"severity": "medium",
		"description": sprintf("evidence missing — input.%s not collected or not an RFC 3339 date", [e.path]),
		"remediation": sprintf("Collect input.%s as an RFC 3339 timestamp", [e.path]),
	}
}

violations contains v if {
	some e in dated_evidence
	date_problem(e.value) == "future"
	v := {
		"standard": "CIP-002",
		"requirement": e.requirement,
		"severity": "high",
		"description": sprintf("input.%s (%v) is later than the evaluation time — a future date is not evidence of a completed activity", [e.path, e.value]),
		"remediation": sprintf("Record in input.%s the date the activity was actually completed", [e.path]),
	}
}

undeclared := {
	"electronic_access_control_systems": "R1",
	"physical_access_control_systems": "R1",
	"bes_environment_changes": "R2.1",
}

violations contains v if {
	some fact, req in undeclared
	object.get(input, fact, null) == null
	v := {
		"standard": "CIP-002",
		"requirement": req,
		"severity": "medium",
		"description": sprintf("CIP-002 %s: applicability not determined — %s not declared", [req, fact]),
		"remediation": sprintf("Declare %s as a list of items, or set it to false when not applicable", [fact]),
	}
}

# =============================================================================
# OVERALL COMPLIANCE
# =============================================================================

default compliant := false

# R1 - A record outside the inventory (insm.systems, electronic_access_control_systems ...) that rates a system high or
# medium, while the inventory does not hold that system as high or medium, means the identification is incomplete.
# This check was nerc_cip.main's own until 2026-12-25 (regrade 2026-12-20); the main now takes CIP-002 from here.
_rated_higher_elsewhere contains [concat(".", [sprintf("%v", [x]) | some x in path]), id] if {
	walk(input, [path, node])
	count(path) > 0
	path[0] != "bes_cyber_systems"

	# CIP-014 Transmission station records carry an impact_level of the station, not the rating of a BES Cyber System:
	# they never end the 4.2.3.5 / 4.2.3.6 exemptions (validation 2026-12-25)
	not path[0] in {"applicable_transmission_stations", "station_security_plans", "transmission_risk_assessment", "transmission_topology_changes"}
	is_object(node)
	_rating(node) in {"high", "medium"}
	id := _named_system(node)
}

# The BES Cyber System a record names: an EACMS or PACS row names it as associated_bes_system_id (its own system_id is
# the EACMS's), other records as bes_cyber_system_id or system_id. A record that names none is reported by its own
# standard.
_named_system(node) := _id_at(node, "associated_bes_system_id") if {
	_id_at(node, "associated_bes_system_id")
} else := _id_at(node, "bes_cyber_system_id") if {
	_id_at(node, "bes_cyber_system_id")
} else := _id_at(node, "system_id")

_id_at(node, k) := trim_space(node[k]) if {
	is_string(node[k])
	trim_space(node[k]) != ""
}

_inventory_high_medium_ids contains trim_space(s.system_id) if {
	some s in _systems
	_rating(s) in {"high", "medium"}
	is_string(s.system_id)
}

default ratings_consistent := false

# Judged only on an inventory whose rows each name a system and state a readable rating: without that, nothing can be
# compared.
ratings_consistent if {
	count(_systems) > 0
	every s in _systems {
		_id_at(s, "system_id")
		_rating(s) in {"high", "medium", "low"}
	}
	every pair in _rated_higher_elsewhere {
		pair[1] in _inventory_high_medium_ids
	}
}

violations contains v if {
	some [where, id] in _rated_higher_elsewhere
	not id in _inventory_high_medium_ids
	v := {
		"standard": "CIP-002",
		"requirement": "R1",
		"severity": "high",
		"description": sprintf("system %v is rated high or medium in %v but not in bes_cyber_systems", [id, where]),
		"remediation": "Identify and categorize the system in the BES Cyber System inventory, or correct the other record",
	}
}

compliant if {
	ratings_consistent
	all_bes_cyber_systems_identified
	all_bes_cyber_systems_categorized
	categorization_criteria_documented
	annual_review_performed
	cip_senior_manager_approval
	high_impact_criteria_documented
	medium_impact_criteria_documented
	eacms_classified
	pacs_classified
	review_triggered_by_changes
}

# A per-item check over a list that is absent, not a list or empty judges nothing and used to read as met (audit
# 2026-12-14 follow-up). The requirement rules above need the list; this names the missing evidence.
violations contains v if {
	count(_systems) == 0
	v := {
		"standard": "CIP-002",
		"requirement": "R1",
		"severity": "critical",
		"description": "evidence missing — input.bes_cyber_systems not collected, not a list or empty; no BES Cyber System could be categorized",
		"remediation": "Collect the BES Cyber System inventory with an impact categorization for every system",
	}
}

report := {
	"standard": "CIP-002-5.1a",
	"title": "BES Cyber System Categorization",
	"compliant": compliant,
	"requirements": {
		"R1_identification": all_bes_cyber_systems_identified,
		"R1_categorization": all_bes_cyber_systems_categorized,
		"R1_criteria_documented": categorization_criteria_documented,
		"R2_1_review_current": annual_review_performed,
		"R2_2_senior_manager_approval": cip_senior_manager_approval,
		"R1_1_high_impact_criteria": high_impact_criteria_documented,
		"R1_2_medium_impact_criteria": medium_impact_criteria_documented,
		"R1_eacms_classified": eacms_classified,
		"R1_pacs_classified": pacs_classified,
		"R1_ratings_consistent": ratings_consistent,
		"R2_1_changes_assessed": review_triggered_by_changes,
	},
	"systems": {
		"total": count(_systems),
		"high_impact": count([s | some s in _systems; _rating(s) == "high"]),
		"medium_impact": count([s | some s in _systems; _rating(s) == "medium"]),
		"low_impact": count([s | some s in _systems; _rating(s) == "low"]),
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

_requirements_not_met := count([k | some k, ok in _scored_requirements; ok != true])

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
not_implemented := []

compliance_report := object.union(report, {
	"not_implemented": not_implemented,
	"total_controls": total_controls,
	"failed_controls": failed_controls,
	"passed_controls": total_controls - failed_controls,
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
	"R1_identification": {"requirement": ["R1"], "basis": "evidence", "evidence": [["bes_cyber_systems"]], "profile": ["high", "medium", "low"]},
	"R1_categorization": {"requirement": ["R1"], "basis": "evidence", "evidence": [["bes_cyber_systems"]], "profile": ["high", "medium", "low"]},
	"R1_criteria_documented": {"requirement": ["R1"], "basis": "attestation", "evidence": [["categorization_documentation"]], "profile": ["high", "medium", "low"]},
	"R2_1_review_current": {"requirement": ["R2.1"], "basis": "evidence", "evidence": [["categorization_documentation", "last_review_date"]], "profile": ["high", "medium", "low"]},
	"R2_2_senior_manager_approval": {"requirement": ["R2.2"], "basis": "attestation", "evidence": [["categorization_documentation", "approval_date"]], "profile": ["high", "medium", "low"]},
	"R1_1_high_impact_criteria": {"requirement": ["R1.1"], "basis": "attestation", "evidence": [["attachment1"]], "profile": ["high"]},
	"R1_2_medium_impact_criteria": {"requirement": ["R1.2"], "basis": "attestation", "evidence": [["attachment1"]], "profile": ["medium"]},
	"R1_eacms_classified": {"requirement": ["R1"], "basis": "evidence", "evidence": [["electronic_access_control_systems"]], "profile": ["high", "medium"]},
	"R1_pacs_classified": {"requirement": ["R1"], "basis": "evidence", "evidence": [["physical_access_control_systems"]], "profile": ["high", "medium"]},
	"R1_ratings_consistent": {"requirement": ["R1"], "basis": "evidence", "evidence": [["bes_cyber_systems"]], "profile": ["high", "medium", "low"]},
	"R2_1_changes_assessed": {"requirement": ["R2.1"], "basis": "evidence", "evidence": [["bes_environment_changes"]], "profile": ["high", "medium", "low"]},
}

# CIP-002 applies to every Responsible Entity: no key is ever not applicable here (the module counts none).
_cr_not_applicable := set()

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
