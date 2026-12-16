# METADATA
# title: "CMMC 2.0 — Domain 3.10: Physical Protection"
# custom:
#   class: compliance
#   framework: cmmc
#   source: dod
#   domains: [us-federal, defense]
#   coverage:
#     checks: 34
#     cited: 7
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package cmmc.physical_protection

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
# CMMC 2.0 — Domain 3.10: Physical Protection
# NIST SP 800-171 Rev 2 — 6 Practices
# =============================================================================

# 3.10.1 — Limit physical access to organizational systems, equipment, and
#           respective operating environments to authorized individuals. (L1)
default compliant_3_10_1 := false

compliant_3_10_1 if {
	input.physical.access_control_implemented == true
	input.physical.authorized_personnel_list_maintained == true
	input.physical.physical_access_logs_kept == true
}

violation_3_10_1 contains msg if {
	not input.physical.access_control_implemented == true
	finding := "3.10.1: Physical access controls are not implemented for CUI systems/equipment"
	msg := concat("", [finding, _ev_input("physical.access_control_implemented")])
}

violation_3_10_1 contains msg if {
	not input.physical.authorized_personnel_list_maintained == true
	finding := "3.10.1: No maintained list of individuals authorized for physical access"
	msg := concat("", [finding, _ev_input("physical.authorized_personnel_list_maintained")])
}

violation_3_10_1 contains msg if {
	not input.physical.physical_access_logs_kept == true
	finding := "3.10.1: Physical access logs are not maintained"
	msg := concat("", [finding, _ev_input("physical.physical_access_logs_kept")])
}

# 3.10.2 — Protect and monitor the physical facility and support infrastructure
#           for organizational systems. (L2)
default compliant_3_10_2 := false

compliant_3_10_2 if {
	input.physical.facility_monitoring == true
	input.physical.cctv_or_equivalent == true
	input.physical.environmental_controls == true
}

violation_3_10_2 contains msg if {
	not input.physical.facility_monitoring == true
	finding := "3.10.2: Physical facility housing CUI systems is not monitored"
	msg := concat("", [finding, _ev_input("physical.facility_monitoring")])
}

violation_3_10_2 contains msg if {
	not input.physical.cctv_or_equivalent == true
	finding := "3.10.2: No surveillance (CCTV or equivalent) protecting CUI facility"
	msg := concat("", [finding, _ev_input("physical.cctv_or_equivalent")])
}

violation_3_10_2 contains msg if {
	not input.physical.environmental_controls == true
	finding := "3.10.2: Environmental controls (temperature, humidity, fire suppression) not implemented"
	msg := concat("", [finding, _ev_input("physical.environmental_controls")])
}

# 3.10.3 — Escort visitors and monitor visitor activity. (L1: PE.L1-b.1.ix)
default compliant_3_10_3 := false

compliant_3_10_3 if {
	input.physical.visitor_escort_required == true
	input.physical.visitor_log_maintained == true
	input.physical.visitor_badges_issued == true
}

violation_3_10_3 contains msg if {
	not input.physical.visitor_escort_required == true
	finding := "3.10.3: Visitors to CUI areas are not required to be escorted"
	msg := concat("", [finding, _ev_input("physical.visitor_escort_required")])
}

violation_3_10_3 contains msg if {
	not input.physical.visitor_log_maintained == true
	finding := "3.10.3: Visitor activity logs are not maintained"
	msg := concat("", [finding, _ev_input("physical.visitor_log_maintained")])
}

violation_3_10_3 contains msg if {
	not input.physical.visitor_badges_issued == true
	finding := "3.10.3: Visitors are not issued distinguishing badges or credentials"
	msg := concat("", [finding, _ev_input("physical.visitor_badges_issued")])
}

# 3.10.4 — Maintain audit logs of physical access. (L1: PE.L1-b.1.ix)
default compliant_3_10_4 := false

compliant_3_10_4 if {
	input.physical.physical_access_audit_logs == true
	_at_least(["physical", "access_log_retention_days"], "physical_access_log_retention_days")
	input.physical.access_logs_reviewed_regularly == true
}

violation_3_10_4 contains msg if {
	not input.physical.physical_access_audit_logs == true
	finding := "3.10.4: Audit logs of physical access to CUI areas are not maintained"
	msg := concat("", [finding, _ev_input("physical.physical_access_audit_logs")])
}

violation_3_10_4 contains "3.10.4: evidence missing - input.org_defined.physical_access_log_retention_days (organisation-defined value, NIST SP 800-171A (R2 3.10.4 names no period)) not supplied or not a number above zero" if {
	not _odp("physical_access_log_retention_days")
}

violation_3_10_4 contains "3.10.4: evidence missing - input.physical.access_log_retention_days not collected or not a number" if {
	not _actual(["physical", "access_log_retention_days"])
}

violation_3_10_4 contains msg if {
	_actual(["physical", "access_log_retention_days"]) < _odp("physical_access_log_retention_days")
	msg := sprintf("3.10.4: physical access logs retained %v days, less than the organisation-defined %v days", [_actual(["physical", "access_log_retention_days"]), _odp("physical_access_log_retention_days")])
}

violation_3_10_4 contains msg if {
	not input.physical.access_logs_reviewed_regularly == true
	finding := "3.10.4: Physical access audit logs are not reviewed on a regular basis"
	msg := concat("", [finding, _ev_input("physical.access_logs_reviewed_regularly")])
}

# 3.10.5 — Control and manage physical access devices. (L1: PE.L1-b.1.ix)
default compliant_3_10_5 := false

compliant_3_10_5 if {
	input.physical.access_devices_inventoried == true
	input.physical.lost_credentials_revoked == true
	input.physical.access_devices_audited_annually == true
}

violation_3_10_5 contains msg if {
	not input.physical.access_devices_inventoried == true
	finding := "3.10.5: Physical access devices (keycards, badges) are not inventoried"
	msg := concat("", [finding, _ev_input("physical.access_devices_inventoried")])
}

violation_3_10_5 contains msg if {
	not input.physical.lost_credentials_revoked == true
	finding := "3.10.5: Lost or stolen physical access credentials are not immediately revoked"
	msg := concat("", [finding, _ev_input("physical.lost_credentials_revoked")])
}

violation_3_10_5 contains msg if {
	not input.physical.access_devices_audited_annually == true
	finding := "3.10.5: Physical access device inventory is not audited at least annually"
	msg := concat("", [finding, _ev_input("physical.access_devices_audited_annually")])
}

# 3.10.6 — Enforce safeguarding measures for CUI at alternate work sites. (L2)
default compliant_3_10_6 := false

compliant_3_10_6 if {
	input.physical.remote_work_policy == true
	input.physical.alternate_site_controls_defined == true
	input.physical.vpn_required_for_remote_cui_access == true
}

violation_3_10_6 contains msg if {
	not input.physical.remote_work_policy == true
	finding := "3.10.6: No policy for safeguarding CUI at alternate work sites (remote work)"
	msg := concat("", [finding, _ev_input("physical.remote_work_policy")])
}

violation_3_10_6 contains msg if {
	not input.physical.alternate_site_controls_defined == true
	finding := "3.10.6: Physical and technical controls at alternate CUI sites are not defined"
	msg := concat("", [finding, _ev_input("physical.alternate_site_controls_defined")])
}

violation_3_10_6 contains msg if {
	not input.physical.vpn_required_for_remote_cui_access == true
	finding := "3.10.6: VPN or equivalent is not required for CUI access at alternate sites"
	msg := concat("", [finding, _ev_input("physical.vpn_required_for_remote_cui_access")])
}

# ---------------------------------------------------------------------------
# Aggregate
# ---------------------------------------------------------------------------

base_violations := array.concat(
	array.concat(
		[v | some v in violation_3_10_1],
		[v | some v in violation_3_10_2],
	),
	array.concat(
		array.concat(
			[v | some v in violation_3_10_3],
			[v | some v in violation_3_10_4],
		),
		array.concat(
			[v | some v in violation_3_10_5],
			[v | some v in violation_3_10_6],
		),
	),
)

# ---------------------------------------------------------------------------
# Unmet practices without a specific finding (fail closed)
#   A practice whose compliant_N rule is false because a required fact is
#   missing or failing must surface a violation, so that the domain verdict
#   (count(all_violations) == 0) can never be true while a practice fails.
# ---------------------------------------------------------------------------

violation_unmet contains msg if {
	not compliant_3_10_1
	count(violation_3_10_1) == 0
	msg := "3.10.1: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_10_2
	count(violation_3_10_2) == 0
	msg := "3.10.2: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_10_3
	count(violation_3_10_3) == 0
	msg := "3.10.3: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_10_4
	count(violation_3_10_4) == 0
	msg := "3.10.4: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_10_5
	count(violation_3_10_5) == 0
	msg := "3.10.5: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_10_6
	count(violation_3_10_6) == 0
	msg := "3.10.6: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

all_violations := array.concat(array.concat(base_violations, [m | some m in violation_unmet]), [m | some m in violation_org_defined])

practices := [
	{"id": "3.10.1", "level": 1, "compliant": compliant_3_10_1},
	{"id": "3.10.2", "level": 2, "compliant": compliant_3_10_2},
	{"id": "3.10.3", "level": 1, "compliant": compliant_3_10_3},
	{"id": "3.10.4", "level": 1, "compliant": compliant_3_10_4},
	{"id": "3.10.5", "level": 1, "compliant": compliant_3_10_5},
	{"id": "3.10.6", "level": 2, "compliant": compliant_3_10_6},
]

passing_count := count([p | some p in practices; p.compliant == true])

default compliant := false

compliant if count(all_violations) == 0

# Level 1 practices only (FAR 52.204-21 subset). Used by cmmc_main for
# cmmc_level_1_compliant so Level 2 practices in this domain do not gate Level 1.
default level_1_passing := false

level_1_passing if {
	level_1_practices := [p | some p in practices; p.level == 1]
	count(level_1_practices) > 0
	every p in level_1_practices {
		p.compliant == true
	}
}

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# input.org_defined, when present, must be an object: a string or an array used to be read as "no value
# supplied" without a word about the block itself. Every organisation-defined parameter this module reads is
# listed in the report (organization_parameters) with the value applied and where it came from. This module
# has no library default for them (library_default is null), so no value can be looser than a default and
# parameter_notices stays empty; a parameter with a library default gets a notice when the organisation's
# value is looser (a larger "max" limit, a smaller "min" limit). A notice does not change which values pass.
_op_path := "input.org_defined"

_op_spec := {
	"physical_access_log_retention_days": {"default": null, "limit": "min"},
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
	msg := sprintf("CMMC PE input contract: input.org_defined is not an object (got %s); no organisation-defined value is read from it", [t])
}

compliance_report := {
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"domain": "Physical Protection",
	"domain_id": "3.10",
	"total_practices": 6,
	"passing": passing_count,
	"failing": 6 - passing_count,
	"compliant": compliant,
	"violations": all_violations,
	"practices": practices,
	"level_1_passing": level_1_passing,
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
