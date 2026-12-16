# METADATA
# title: "CMMC 2.0 — Incident Response Domain (IR)"
# custom:
#   class: compliance
#   framework: cmmc
#   source: dod
#   domains: [us-federal, defense]
#   coverage:
#     checks: 15
#     cited: 4
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package cmmc.incident_response

import rego.v1

# =============================================================================
# CMMC 2.0 — Incident Response Domain (IR)
# Practices IR.L2-3.6.1 through IR.L2-3.6.3
#
# Input shape:
#   input.incident_response     - IR program configuration
#   input.cmmc_level            - target maturity level
# =============================================================================

# A missing plan age fails closed: an undated plan cannot be shown to be current.
# The age must be a number: null and strings sort below every number in Rego and would read as current.
plan_reviewed_within(days) if {
	is_number(input.incident_response.plan_age_days)
	input.incident_response.plan_age_days >= 0
	input.incident_response.plan_age_days <= days
}

# NIST SP 800-171 R2 3.6.1 names no review interval, so the interval is the
# organisation's: input.org_defined.incident_response_plan_review_days. When it
# is absent the library default of 365 days applies (the value this module
# used before 2026-12-16, kept as a default; it is not a figure from 3.6.1).
# A value that is supplied but is not a number above zero does not pass.
_ir_plan_review_default_days := 365

_ir_plan_review_supplied := object.get(input, ["org_defined", "incident_response_plan_review_days"], null)

_ir_plan_review_days := _ir_plan_review_default_days if _ir_plan_review_supplied == null

_ir_plan_review_days := _ir_plan_review_supplied if {
	is_number(_ir_plan_review_supplied)
	_ir_plan_review_supplied > 0
}

_ir_plan_review_source := "library default, not a figure from 3.6.1" if _ir_plan_review_supplied == null

_ir_plan_review_source := "organisation-defined, input.org_defined.incident_response_plan_review_days" if _ir_plan_review_supplied != null

# IR.L2-3.6.1 — Establish an operational incident-handling capability
violation_ir_1 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	not input.incident_response.plan_documented == true
	finding := "CMMC IR.L2-3.6.1: No documented incident response plan. An operational IR capability covering preparation, detection, containment, and recovery is required."
	msg := concat("", [finding, _ev_input("incident_response.plan_documented")])
}

violation_ir_1 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	input.incident_response.plan_documented == true
	not input.incident_response.plan_tested == true
	finding := "CMMC IR.L2-3.6.1: Incident response plan has not been tested. An operational incident-handling capability is not shown without an exercised plan (3.6.1 names no interval; the testing practice is IR.L2-3.6.3)."
	msg := concat("", [finding, _ev_input("incident_response.plan_tested")])
}

violation_ir_1 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	input.incident_response.plan_documented == true
	not plan_reviewed_within(_ir_plan_review_days)
	msg := sprintf(
		"CMMC IR.L2-3.6.1: Incident response plan is not shown reviewed within %v days (input.incident_response.plan_age_days is %s). The %v-day review interval is the organisation's value (%s); practice 3.6.1 names no interval.",
		[_ir_plan_review_days, json.marshal(object.get(input.incident_response, "plan_age_days", "not collected")), _ir_plan_review_days, _ir_plan_review_source],
	)
}

violation_ir_1 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	input.incident_response.plan_documented == true
	not _ir_plan_review_days
	msg := sprintf(
		"CMMC IR.L2-3.6.1: evidence missing - input.org_defined.incident_response_plan_review_days is %s; the organisation-defined review interval must be a number above zero (leave it out to use the library default of %v days).",
		[json.marshal(_ir_plan_review_supplied), _ir_plan_review_default_days],
	)
}

# IR.L2-3.6.2 — Track, document, and report incidents
violation_ir_2 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	not input.incident_response.incident_tracking_system == true
	finding := "CMMC IR.L2-3.6.2: No incident tracking system. All incidents affecting CUI must be tracked and documented."
	msg := concat("", [finding, _ev_input("incident_response.incident_tracking_system")])
}

violation_ir_2 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	not input.incident_response.reporting_to_dod_required_when_applicable == true
	finding := "CMMC IR.L2-3.6.2: DoD incident reporting procedure not defined. CUI incidents must be reported to designated officials and authorities. Practice 3.6.2 names no time; the 72-hour period is DFARS 252.204-7012 (rapidly report), which applies where that clause is in the contract."
	msg := concat("", [finding, _ev_input("incident_response.reporting_to_dod_required_when_applicable")])
}

# IR.L2-3.6.3 — Test the organizational incident response capability
violation_ir_3 contains msg if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	not input.incident_response.tabletop_exercise_completed == true
	finding := "CMMC IR.L2-3.6.3: No tabletop exercise completed. Incident response capability must be tested through exercises."
	msg := concat("", [finding, _ev_input("incident_response.tabletop_exercise_completed")])
}

_by_practice := {"3.6.1": violation_ir_1, "3.6.2": violation_ir_2, "3.6.3": violation_ir_3}

violations contains msg if {
	some vs in _by_practice
	some msg in vs
}

# Fail-closed: without the facts this module keys on, it reports a violation rather than silence.
# Every IR practice is gated on cmmc_level >= 2; without the level nothing runs.
# This finding names no practice (data.cmmc reports the missing level itself).
violations contains "CMMC IR input contract: FAIL-CLOSED - input.cmmc_level was not supplied or is not a number (evidence missing); the incident-response practices were not evaluated and the domain is reported non-compliant" if {
	not is_number(object.get(_facts, "cmmc_level", null))
}

violations contains msg if {
	not is_object(object.get(_facts, "incident_response", null))
	some id in ["3.6.1", "3.6.2", "3.6.3"]
	msg := sprintf("CMMC IR.L2-%v: evidence missing - input.incident_response not supplied (or not an object); this practice cannot be evaluated", [id])
}

# fail-closed: non-empty violations (including the no-facts notice) make this false, never undefined
default compliant := false

compliant if count(violations) == 0

_ids := ["3.6.1", "3.6.2", "3.6.3"]

practices := [{"id": id, "level": 2, "compliant": _practice_ok(id)} | some id in _ids]

_practice_ok(id) if {
	is_number(input.cmmc_level)
	input.cmmc_level >= 2
	is_object(object.get(_facts, "incident_response", null))
	count(_by_practice[id]) == 0
}

else := false

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# A parameter block that is present must be an object: a string or an array used to be ignored without a word.
# Every parameter this module applies is listed in the report (organization_parameters) with the value applied,
# this library's default and where the value came from. Each value looser than the default (a larger "max"
# limit, a smaller "min" limit) gets a notice, also listed in parameter_notices. A notice is information: it
# does not change which values pass.
_op_path := "input.org_defined"

_op_spec := {
	"incident_response_plan_review_days": {"default": 365, "limit": "max"},
}

_op_block_not_object := type_name(block) if {
	block := object.get(input, ["org_defined"], {})
	not is_object(block)
}

_op_raw(name) := object.get(input, ["org_defined", name], null)

default _op_applied(_) := null

_op_applied("incident_response_plan_review_days") := _ir_plan_review_days

_op_source(name) := "organization" if {
	_op_raw(name) != null
	_op_applied(name) == _op_raw(name)
} else := "not usable" if {
	_op_raw(name) != null
	_op_applied(name) == null
} else := "library default" if {
	_op_applied(name) != null
} else := "not supplied"

_op_looser(name) if {
	_op_source(name) == "organization"
	is_number(_op_spec[name].default)
	_op_spec[name].limit == "max"
	_op_applied(name) > _op_spec[name].default
}

_op_looser(name) if {
	_op_source(name) == "organization"
	is_number(_op_spec[name].default)
	_op_spec[name].limit == "min"
	_op_applied(name) < _op_spec[name].default
}

_op_notice(name) := sprintf("%s.%s is %v, looser than this library's default of %v; the organization set it", [_op_path, name, _op_applied(name), _op_spec[name].default])

_op_notice_part(name) := {"looser_than_default": true, "notice": _op_notice(name)} if {
	_op_looser(name)
} else := {"looser_than_default": false}

organization_parameters := [object.union(
	{
		"name": name,
		"path": sprintf("%s.%s", [_op_path, name]),
		"value": _op_applied(name),
		"library_default": _op_spec[name].default,
		"source": _op_source(name),
		"limit": _op_spec[name].limit,
	},
	_op_notice_part(name),
) |
	some name in sort(object.keys(_op_spec))
]

parameter_notices := [_op_notice(name) |
	some name in sort(object.keys(_op_spec))
	_op_looser(name)
]

violations contains msg if {
	t := _op_block_not_object
	msg := sprintf("CMMC IR input contract: input.org_defined is not an object (got %s); no organisation-defined value is read from it and the library default applies", [t])
}

compliance_report := {
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"domain": "Incident Response (IR)",
	"cmmc_level": object.get(_facts, "cmmc_level", 0),
	"compliant": compliant,
	"violation_count": count(violations),
	"violations": violations,
	"practices": practices,
	"total_practices": count(practices),
	"passing": count([p | some p in practices; p.compliant == true]),
}

# ---------------------------------------------------------------------------
# Evidence rule: only the boolean true passes a yes/no fact. A fact that is
# absent, null or not a boolean fails its check, and the finding names the
# evidence problem.
# ---------------------------------------------------------------------------

default _facts := {}

_facts := input

_evidence_note(value, name) := "" if {
	is_boolean(value)
} else := sprintf(" (evidence missing: %s not collected)", [name]) if {
	value == null
} else := sprintf(" (evidence invalid: %s is not a boolean, got %s)", [name, type_name(value)])

_ev_input(path) := _evidence_note(object.get(_facts, split(path, "."), null), concat(".", ["input", path]))

_ev_item(item, path) := _evidence_note(object.get(item, split(path, "."), null), path) if {
	is_object(item)
} else := sprintf(" (evidence invalid: item is not an object, got %s; %s not collected)", [type_name(item), path])
