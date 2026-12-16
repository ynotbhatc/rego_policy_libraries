# METADATA
# title: "CMMC 2.0 — Domain 3.12: Security Assessment"
# custom:
#   class: compliance
#   framework: cmmc
#   source: dod
#   domains: [us-federal, defense]
#   coverage:
#     checks: 27
#     cited: 5
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package cmmc.security_assessment

import rego.v1

# Organisation-defined parameters. Where NIST SP 800-171 R2 leaves a period,
# frequency or count to the organisation ("a defined period", "periodically",
# "a specified number"; NIST SP 800-171A objectives "... is defined"), the
# organisation's value is read from input.org_defined.<name> and the observed
# value is compared with it. Either one missing, or not a number, is a finding.
# is_number guards every comparison: OPA orders null below numbers and strings
# above them.
# An organisation-defined value of zero or less is not a period, frequency or
# count: it would make an "at least" check pass on anything and stands for
# "never" or "no limit" on most platforms, so it is treated as not supplied.
_odp(name) := v if {
	v := input.org_defined[name]
	is_number(v)
	v > 0
}

_actual(path) := v if {
	v := object.get(_facts, path, null)
	is_number(v)
}

# _at_most is for intervals, timeouts and inactivity periods: an observed value
# of zero or less means "never" or "disabled" and does not pass.
# _elapsed_at_most is for time already elapsed (days since a review, days taken
# to remediate), where zero is a real value and only a negative one is refused.
_at_most(path, name) if {
	_actual(path) > 0
	_actual(path) <= _odp(name)
}

_elapsed_at_most(path, name) if {
	_actual(path) >= 0
	_actual(path) <= _odp(name)
}

_at_least(path, name) if _actual(path) >= _odp(name)

# 32 CFR 170.14(d): "periodically" means an organisation-defined interval of no
# more than one year.
_periodic_ok(name) if _odp(name) <= 365

# =============================================================================
# CMMC 2.0 — Domain 3.12: Security Assessment
# NIST SP 800-171 Rev 2 — 4 Practices
# =============================================================================

# 3.12.1 — Periodically assess the security controls in organizational systems
#           to determine if the controls are effective in their application. (L2)
default compliant_3_12_1 := false

compliant_3_12_1 if {
	input.assessment.security_controls_assessed == true
	_at_most(["assessment", "assessment_frequency_days"], "control_assessment_interval_days")
	_periodic_ok("control_assessment_interval_days")
	input.assessment.assessment_results_documented == true
}

violation_3_12_1 contains msg if {
	not input.assessment.security_controls_assessed == true
	finding := "3.12.1: Security controls in CUI systems have not been periodically assessed"
	msg := concat("", [finding, _ev_input("assessment.security_controls_assessed")])
}

violation_3_12_1 contains "3.12.1: evidence missing - input.org_defined.control_assessment_interval_days (organisation-defined value, NIST SP 800-171A 3.12.1[a]) not supplied or not a number above zero" if {
	not _odp("control_assessment_interval_days")
}

violation_3_12_1 contains "3.12.1: evidence missing - input.assessment.assessment_frequency_days not collected or not a number" if {
	not _actual(["assessment", "assessment_frequency_days"])
}

violation_3_12_1 contains msg if {
	_actual(["assessment", "assessment_frequency_days"]) <= 0
	msg := sprintf("3.12.1: input.assessment.assessment_frequency_days is %v; zero or less means never or disabled, not a period, and does not pass", [_actual(["assessment", "assessment_frequency_days"])])
}

violation_3_12_1 contains msg if {
	_actual(["assessment", "assessment_frequency_days"]) > _odp("control_assessment_interval_days")
	msg := sprintf("3.12.1: security controls assessed every %v days, beyond the organisation-defined interval of %v days", [_actual(["assessment", "assessment_frequency_days"]), _odp("control_assessment_interval_days")])
}

violation_3_12_1 contains msg if {
	_odp("control_assessment_interval_days") > 365
	msg := sprintf("3.12.1: the organisation-defined interval of %v days exceeds one year; 32 CFR 170.14(d) limits a periodic interval to one year", [_odp("control_assessment_interval_days")])
}

violation_3_12_1 contains msg if {
	not input.assessment.assessment_results_documented == true
	finding := "3.12.1: Security control assessment results are not documented"
	msg := concat("", [finding, _ev_input("assessment.assessment_results_documented")])
}

# 3.12.2 — Develop and implement plans of action designed to correct deficiencies
#           and reduce or eliminate vulnerabilities in organizational systems. (L2)
default compliant_3_12_2 := false

compliant_3_12_2 if {
	input.assessment.plan_of_action_exists == true
	input.assessment.poam_tracks_deficiencies == true
	input.assessment.poam_reviewed_regularly == true
}

violation_3_12_2 contains msg if {
	not input.assessment.plan_of_action_exists == true
	finding := "3.12.2: No Plan of Action and Milestones (POA&M) exists to address security deficiencies"
	msg := concat("", [finding, _ev_input("assessment.plan_of_action_exists")])
}

violation_3_12_2 contains msg if {
	not input.assessment.poam_tracks_deficiencies == true
	finding := "3.12.2: POA&M does not track all identified security deficiencies and vulnerabilities"
	msg := concat("", [finding, _ev_input("assessment.poam_tracks_deficiencies")])
}

violation_3_12_2 contains msg if {
	not input.assessment.poam_reviewed_regularly == true
	finding := "3.12.2: POA&M is not reviewed and updated on a regular basis"
	msg := concat("", [finding, _ev_input("assessment.poam_reviewed_regularly")])
}

# 3.12.3 — Monitor security controls on an ongoing basis to ensure the continued
#           effectiveness of the controls. (L2)
default compliant_3_12_3 := false

compliant_3_12_3 if {
	input.assessment.continuous_monitoring_program == true
	input.assessment.security_metrics_collected == true
	input.assessment.control_effectiveness_reviewed == true
}

violation_3_12_3 contains msg if {
	not input.assessment.continuous_monitoring_program == true
	finding := "3.12.3: No continuous monitoring program for CUI system security controls"
	msg := concat("", [finding, _ev_input("assessment.continuous_monitoring_program")])
}

violation_3_12_3 contains msg if {
	not input.assessment.security_metrics_collected == true
	finding := "3.12.3: Security metrics are not collected to assess ongoing control effectiveness"
	msg := concat("", [finding, _ev_input("assessment.security_metrics_collected")])
}

violation_3_12_3 contains msg if {
	not input.assessment.control_effectiveness_reviewed == true
	finding := "3.12.3: Security control effectiveness is not reviewed on an ongoing basis"
	msg := concat("", [finding, _ev_input("assessment.control_effectiveness_reviewed")])
}

# 3.12.4 — Develop, document, and periodically update system security plans
#           that describe system boundaries, system environments of operation,
#           how security requirements are implemented, and the relationships
#           with or connections to other systems. (L2)
default compliant_3_12_4 := false

compliant_3_12_4 if {
	input.assessment.system_security_plan_exists == true
	input.assessment.ssp_documents_boundaries == true
	input.assessment.ssp_documents_cui_environment == true
	input.assessment.ssp_updated_annually == true
}

violation_3_12_4 contains msg if {
	not input.assessment.system_security_plan_exists == true
	finding := "3.12.4: No System Security Plan (SSP) exists for CUI systems"
	msg := concat("", [finding, _ev_input("assessment.system_security_plan_exists")])
}

violation_3_12_4 contains msg if {
	not input.assessment.ssp_documents_boundaries == true
	finding := "3.12.4: SSP does not document system boundaries and connections to other systems"
	msg := concat("", [finding, _ev_input("assessment.ssp_documents_boundaries")])
}

violation_3_12_4 contains msg if {
	not input.assessment.ssp_documents_cui_environment == true
	finding := "3.12.4: SSP does not describe CUI operating environment and security requirement implementation"
	msg := concat("", [finding, _ev_input("assessment.ssp_documents_cui_environment")])
}

violation_3_12_4 contains msg if {
	not input.assessment.ssp_updated_annually == true
	finding := "3.12.4: System Security Plan is not reviewed and updated at least annually"
	msg := concat("", [finding, _ev_input("assessment.ssp_updated_annually")])
}

# ---------------------------------------------------------------------------
# Aggregate
# ---------------------------------------------------------------------------

base_violations := array.concat(
	array.concat(
		[v | some v in violation_3_12_1],
		[v | some v in violation_3_12_2],
	),
	array.concat(
		[v | some v in violation_3_12_3],
		[v | some v in violation_3_12_4],
	),
)

# ---------------------------------------------------------------------------
# Unmet practices without a specific finding (fail closed)
#   A practice whose compliant_N rule is false because a required fact is
#   missing or failing must surface a violation, so that the domain verdict
#   (count(all_violations) == 0) can never be true while a practice fails.
# ---------------------------------------------------------------------------

violation_unmet contains msg if {
	not compliant_3_12_1
	count(violation_3_12_1) == 0
	msg := "3.12.1: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_12_2
	count(violation_3_12_2) == 0
	msg := "3.12.2: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_12_3
	count(violation_3_12_3) == 0
	msg := "3.12.3: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_12_4
	count(violation_3_12_4) == 0
	msg := "3.12.4: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

all_violations := array.concat(array.concat(base_violations, [m | some m in violation_unmet]), [m | some m in violation_org_defined])

practices := [
	{"id": "3.12.1", "level": 2, "compliant": compliant_3_12_1},
	{"id": "3.12.2", "level": 2, "compliant": compliant_3_12_2},
	{"id": "3.12.3", "level": 2, "compliant": compliant_3_12_3},
	{"id": "3.12.4", "level": 2, "compliant": compliant_3_12_4},
]

passing_count := count([p | some p in practices; p.compliant == true])

default compliant := false

compliant if count(all_violations) == 0

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# input.org_defined, when present, must be an object: a string or an array used to be read as "no value
# supplied" without a word about the block itself. Every organisation-defined parameter this module reads is
# listed in the report (organization_parameters) with the value applied and where it came from. This module
# has no library default for them (library_default is null), so no value can be looser than a default and
# parameter_notices stays empty; a parameter with a library default gets a notice when the organisation's
# value is looser (a larger "max" limit, a smaller "min" limit). A notice does not change which values pass.
_op_path := "input.org_defined"

_op_spec := {
	"control_assessment_interval_days": {"default": null, "limit": "max"},
}

_op_block_not_object := type_name(block) if {
	block := object.get(input, ["org_defined"], {})
	not is_object(block)
}

_op_raw(name) := object.get(input, ["org_defined", name], null)

default _op_applied(_) := null

_op_applied(name) := _odp(name)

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

violation_org_defined contains msg if {
	t := _op_block_not_object
	msg := sprintf("CMMC CA input contract: input.org_defined is not an object (got %s); no organisation-defined value is read from it", [t])
}

compliance_report := {
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"domain": "Security Assessment",
	"domain_id": "3.12",
	"total_practices": 4,
	"passing": passing_count,
	"failing": 4 - passing_count,
	"compliant": compliant,
	"violations": all_violations,
	"practices": practices,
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
