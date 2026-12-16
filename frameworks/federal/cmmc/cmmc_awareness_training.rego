# METADATA
# title: "CMMC 2.0 — Domain 3.2: Awareness & Training"
# custom:
#   class: compliance
#   framework: cmmc
#   source: dod
#   domains: [us-federal, defense]
#   coverage:
#     checks: 20
#     cited: 4
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package cmmc.awareness_training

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
# CMMC 2.0 — Domain 3.2: Awareness & Training
# NIST SP 800-171 Rev 2 — 3 Practices
# =============================================================================

# ---------------------------------------------------------------------------
# 3.2.1 — Ensure that managers, systems administrators, and users of
#          organizational systems are made aware of the security risks
#          associated with their activities. (L2)
# ---------------------------------------------------------------------------

default compliant_3_2_1 := false

compliant_3_2_1 if {
	input.training.security_awareness_program == true
	input.training.all_users_trained == true
	_at_most(["training", "training_frequency_days"], "awareness_training_interval_days")
}

violation_3_2_1 contains msg if {
	not input.training.security_awareness_program == true
	finding := "3.2.1: No organizational security awareness program established"
	msg := concat("", [finding, _ev_input("training.security_awareness_program")])
}

violation_3_2_1 contains msg if {
	not input.training.all_users_trained == true
	finding := "3.2.1: Not all users have completed security awareness training"
	msg := concat("", [finding, _ev_input("training.all_users_trained")])
}

violation_3_2_1 contains "3.2.1: evidence missing - input.org_defined.awareness_training_interval_days (organisation-defined value, NIST SP 800-171A (R2 3.2.1 names no period)) not supplied or not a number above zero" if {
	not _odp("awareness_training_interval_days")
}

violation_3_2_1 contains "3.2.1: evidence missing - input.training.training_frequency_days not collected or not a number" if {
	not _actual(["training", "training_frequency_days"])
}

violation_3_2_1 contains msg if {
	_actual(["training", "training_frequency_days"]) <= 0
	msg := sprintf("3.2.1: input.training.training_frequency_days is %v; zero or less means never or disabled, not a period, and does not pass", [_actual(["training", "training_frequency_days"])])
}

violation_3_2_1 contains msg if {
	_actual(["training", "training_frequency_days"]) > _odp("awareness_training_interval_days")
	msg := sprintf("3.2.1: security awareness delivered every %v days, beyond the organisation-defined interval of %v days", [_actual(["training", "training_frequency_days"]), _odp("awareness_training_interval_days")])
}

# ---------------------------------------------------------------------------
# 3.2.2 — Ensure that personnel are trained to carry out their assigned
#          information security responsibilities. (L2)
# ---------------------------------------------------------------------------

default compliant_3_2_2 := false

compliant_3_2_2 if {
	input.training.role_based_training == true
	input.training.privileged_user_training == true
	input.training.training_records_maintained == true
}

violation_3_2_2 contains msg if {
	not input.training.role_based_training == true
	finding := "3.2.2: Role-based security training is not implemented"
	msg := concat("", [finding, _ev_input("training.role_based_training")])
}

violation_3_2_2 contains msg if {
	not input.training.privileged_user_training == true
	finding := "3.2.2: Privileged users have not received specialized security training"
	msg := concat("", [finding, _ev_input("training.privileged_user_training")])
}

violation_3_2_2 contains msg if {
	not input.training.training_records_maintained == true
	finding := "3.2.2: Training completion records are not maintained"
	msg := concat("", [finding, _ev_input("training.training_records_maintained")])
}

# ---------------------------------------------------------------------------
# 3.2.3 — Provide security awareness training on recognizing and reporting
#          potential threats, such as social engineering and phishing. (L2)
# ---------------------------------------------------------------------------

default compliant_3_2_3 := false

compliant_3_2_3 if {
	input.training.phishing_awareness_training == true
	input.training.social_engineering_training == true
	input.training.insider_threat_training == true
}

violation_3_2_3 contains msg if {
	not input.training.phishing_awareness_training == true
	finding := "3.2.3: Phishing awareness training is not included in security program"
	msg := concat("", [finding, _ev_input("training.phishing_awareness_training")])
}

violation_3_2_3 contains msg if {
	not input.training.social_engineering_training == true
	finding := "3.2.3: Social engineering recognition training is not provided"
	msg := concat("", [finding, _ev_input("training.social_engineering_training")])
}

violation_3_2_3 contains msg if {
	not input.training.insider_threat_training == true
	finding := "3.2.3: Insider threat awareness training is not provided"
	msg := concat("", [finding, _ev_input("training.insider_threat_training")])
}

# ---------------------------------------------------------------------------
# Aggregate compliance
# ---------------------------------------------------------------------------

base_violations := array.concat(
	[v | some v in violation_3_2_1],
	array.concat(
		[v | some v in violation_3_2_2],
		[v | some v in violation_3_2_3],
	),
)

# ---------------------------------------------------------------------------
# Unmet practices without a specific finding (fail closed)
#   A practice whose compliant_N rule is false because a required fact is
#   missing or failing must surface a violation, so that the domain verdict
#   (count(all_violations) == 0) can never be true while a practice fails.
# ---------------------------------------------------------------------------

violation_unmet contains msg if {
	not compliant_3_2_1
	count(violation_3_2_1) == 0
	msg := "3.2.1: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_2_2
	count(violation_3_2_2) == 0
	msg := "3.2.2: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_2_3
	count(violation_3_2_3) == 0
	msg := "3.2.3: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

all_violations := array.concat(array.concat(base_violations, [m | some m in violation_unmet]), [m | some m in violation_org_defined])

practices := [
	{"id": "3.2.1", "level": 2, "compliant": compliant_3_2_1},
	{"id": "3.2.2", "level": 2, "compliant": compliant_3_2_2},
	{"id": "3.2.3", "level": 2, "compliant": compliant_3_2_3},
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
	"awareness_training_interval_days": {"default": null, "limit": "max"},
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
	msg := sprintf("CMMC AT input contract: input.org_defined is not an object (got %s); no organisation-defined value is read from it", [t])
}

compliance_report := {
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"domain": "Awareness & Training",
	"domain_id": "3.2",
	"total_practices": 3,
	"passing": passing_count,
	"failing": 3 - passing_count,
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
