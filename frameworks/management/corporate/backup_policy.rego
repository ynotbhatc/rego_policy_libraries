# METADATA
# title: "Corporate Backup and Recovery Policy Implementation"
# custom:
#   class: compliance
#   framework: corporate
#   source: aac
#   domains: [corporate]
#   coverage:
#     checks: 31
#     cited: 14
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: n/a
#     as_of: v2.7.0
package corporate.backup

import rego.v1

# Corporate Backup and Recovery Policy Implementation
# Validates backup procedures, retention, testing, and recovery capabilities

# Yes/no facts (every `enabled`, `complete`, `procedures_documented`, `rbac_enabled`, `mfa_required`,
# `encryption_in_transit`, `data_residency_compliant`) pass only as the boolean true: the library rule
# since #358 / #361. A missing fact, null or another type ("true", "false", 1) does not pass (audit
# 2026-11-29 sweep: `not x` read the string "false" as true, so it counted as enabled).
# RTO and RPO hours must be numbers.
_true(v) if v == true

_bool_problem(obj, path) := "" if {
	object.get(obj, path, null) == false
} else := sprintf(" [evidence missing: %s not collected]", [concat(".", path)]) if {
	object.get(obj, path, null) == null
} else := sprintf(" [evidence invalid: %s is not a boolean (got %s)]", [concat(".", path), type_name(object.get(obj, path, null))])

# Date normaliser: RFC3339 string or epoch nanoseconds; anything else is
# undefined, so callers fail closed (a missing or unparseable date is never a pass).
date_ns(v) := n if {
	is_string(v)
	n := time.parse_rfc3339_ns(v)
}

date_ns(v) := v if is_number(v)

# Whole days since a dated activity, for the recency checks. Undefined when the date is missing, unparseable or
# later than the evaluation time: a test dated in the future has not happened, and until 2026-12-16 its negative
# age passed every "within N days" check.
elapsed_days(v) := d if {
	now_ns := time.now_ns()
	date_ns(v) <= now_ns
	d := (now_ns - date_ns(v)) / (((24 * 60) * 60) * 1000000000)
}

# Whole days since a timestamp, or "unknown" when it is missing/unparseable, so a
# violation object is still produced instead of being silently dropped.
days_since(v) := d if {
	d := (time.now_ns() - date_ns(v)) / (((24 * 60) * 60) * 1000000000)
} else := "unknown"

# Not compliant until every part below holds: without the default the verdict was undefined on empty input, and
# an undefined verdict is not a failed one to a consumer that reads it (audit 2026-12-14 carry-over, smoke tests).
default backup_compliant := false

# False, not undefined, until it holds: an undefined verdict is not a failed one to a consumer that reads it, and it
# left a score or report that embeds it undefined (audit 2026-12-14 follow-up).
default backup_schedule_compliant := false

default retention_policy_compliant := false

default backup_testing_compliant := false

default recovery_procedures_compliant := false

default backup_security_compliant := false

default offsite_backup_compliant := false

default offsite_vendor_compliant := false

default pci_dss_backup_compliant := false

default sox_backup_compliant := false

default iso27001_backup_compliant := false

# A per-item check over a list that is absent, not a list or empty judges nothing: it used to read as met and to
# leave every violation list empty (audit 2026-12-14 follow-up). The list is evidence, and its absence is a finding.
# The rows may be a list or an object keyed by id (both are iterated with [_]); a string, number, boolean or null is
# neither.
_rows(v) if is_array(v)

_rows(v) if is_object(v)

_systems_collected if {
	_rows(input.systems)
	count(input.systems) > 0
}

# The offsite vendors: a list. An empty list is a readable "no offsite vendor"; absent or not a list is not collected.
_backup_vendors_collected if _rows(input.backup_vendors)

# Per-row evidence (review of 2026-12-16, defect 14). A system row without `id`, `name` or the values a finding
# quotes used to produce no finding at all (the finding object was undefined and dropped), so an empty row left
# backup_compliant false with nothing in backup_violations; and a row without a known `criticality_level` was not
# judged by the checks that select critical and important systems. A row without a field the checks read is now a
# finding that names the row and the field. A system row needs `id` (unless input.systems is an object keyed by
# id), `criticality_level` (critical, important, standard or low), `data_types`, `backup_config` and
# `recovery_config`; a vendor row needs `certifications`, `sla` and `contract`.
_text(v) if {
	is_string(v)
	trim_space(v) != ""
}

_criticality_levels := {"critical", "important", "standard", "low"}

# Whether a collection is an object keyed by id (the key is then the row's id). A rule with a default, so the
# negated field checks below never read a reference that can be undefined.
default _systems_keyed := false

_systems_keyed if is_object(input.systems)

_system_field_ok(keyed, _, "id") if keyed == true

_system_field_ok(_, row, "id") if _text(row.id)

_system_field_ok(_, row, "id") if is_number(row.id)

_system_field_ok(_, row, "criticality_level") if _word(row.criticality_level) in _criticality_levels

_system_field_ok(_, row, "data_types") if is_array(row.data_types)

_system_field_ok(_, row, "backup_config") if is_object(row.backup_config)

_system_field_ok(_, row, "recovery_config") if is_object(row.recovery_config)

_system_field_note := {
	"id": "findings about this system cannot name it",
	"criticality_level": "the backup frequency, window, testing, recovery, immutable storage and offsite distance required of this system could not be determined (critical, important, standard or low)",
	"data_types": "the retention period required of this system could not be determined",
	"backup_config": "the backup schedule, retention, testing, security and offsite copy of this system could not be judged",
	"recovery_config": "the recovery objectives, procedures and disaster recovery test of this system could not be judged",
}

_system_row_gaps contains {"row": k, "field": f, "reads": f, "note": _system_field_note[f]} if {
	_systems_collected
	some k, row in input.systems
	some f, _ in _system_field_note
	not _system_field_ok(_systems_keyed, row, f)
}

_vendor_field_ok(row, "certifications") if is_array(row.certifications)

_vendor_field_ok(row, "sla") if is_object(row.sla)

_vendor_field_ok(row, "contract") if is_object(row.contract)

_vendor_field_note := {
	"certifications": "whether this vendor holds SOC 2, ISO 27001 or PCI DSS could not be judged",
	"sla": "the availability this vendor commits to could not be judged",
	"contract": "the data residency terms of this vendor could not be judged",
}

_vendor_row_gaps contains {"row": k, "field": f, "reads": f, "note": _vendor_field_note[f]} if {
	_backup_vendors_collected
	some k, row in input.backup_vendors
	some f, _ in _vendor_field_note
	not _vendor_field_ok(row, f)
}

# every system row carries the fields a check reads (true when there are no rows: _systems_collected is its own check)
_systems_have(fields) if count([g | some g in _system_row_gaps; g.reads in fields]) == 0

_row_gap_violation(path, gap) := {
	"type": "evidence_missing",
	"severity": "high",
	"row": sprintf("input.%s[%v]", [path, gap.row]),
	"field": gap.field,
	"description": sprintf("evidence missing: input.%s[%v] has no usable %s; %s", [path, gap.row, gap.field, gap.note]),
	"remediation": sprintf("Collect %s for every row of input.%s", [gap.field, path]),
}

row_evidence_violations := array.concat(
	[_row_gap_violation("systems", gap) | some gap in _system_row_gaps],
	[_row_gap_violation("backup_vendors", gap) | some gap in _vendor_row_gaps],
)

# The name of a row in a finding: its id, else its key when the rows are keyed by id, else its position.
_row_name(_, _, row) := row.id if _text(row.id)

_row_name(_, _, row) := row.id if is_number(row.id)

_row_name(rows, k, row) := k if {
	not _text(object.get(row, "id", null))
	not is_number(object.get(row, "id", null))
	is_object(rows)
}

_row_name(rows, k, row) := sprintf("<row %v, id not collected>", [k]) if {
	not _text(object.get(row, "id", null))
	not is_number(object.get(row, "id", null))
	not is_object(rows)
}

# what a finding calls the system: its name, else the name of its row
_shown_name(_, _, row) := row.name if _text(row.name)

_shown_name(rows, k, row) := sprintf("%v", [_row_name(rows, k, row)]) if not _text(object.get(row, "name", null))

# a value a finding quotes, or "not collected"
_shown(obj, path) := object.get(obj, path, "not collected")

_shown_number(obj, path, unit) := sprintf("%d %s", [object.get(obj, path, null), unit]) if {
	is_number(object.get(obj, path, null))
} else := "not collected"

# False, not undefined, until it holds: each named check is listed by name in a "control_not_met" finding when it
# does not hold (see unmet_control_violations).
default _systems_collected := false

default all_systems_have_backup_schedule := false

default backup_frequencies_meet_requirements := false

default backup_windows_appropriate := false

default all_systems_have_retention_policy := false

default retention_periods_meet_requirements := false

default automated_deletion_configured := false

default all_systems_tested_regularly := false

default restore_test_success_rates_adequate := false

default restore_test_documentation_complete := false

default rto_objectives_defined := false

default rpo_objectives_defined := false

default recovery_procedures_documented := false

default recovery_procedures_tested := false

default backup_encryption_enabled := false

default backup_access_controls_implemented := false

default immutable_storage_configured := false

default backup_integrity_verified := false

default geographic_separation_adequate := false

default secure_transmission_configured := false

# Main backup policy compliance evaluation
backup_compliant if {
	backup_schedule_compliant
	retention_policy_compliant
	backup_testing_compliant
	recovery_procedures_compliant
	backup_security_compliant
	offsite_backup_compliant

	# every system and vendor row carries the fields the checks read
	count(row_evidence_violations) == 0
}

# Backup Schedule Compliance
# Corporate Policy: "Critical systems daily, important systems weekly, standard systems monthly"
backup_schedule_compliant if {
	all_systems_have_backup_schedule
	backup_frequencies_meet_requirements
	backup_windows_appropriate
}

all_systems_have_backup_schedule if {
	count(input.systems) > 0
	count([system |
		system := input.systems[_]
		not _schedule_stated(system)
	]) == 0
}

# a text (cron expression, name of the schedule) or an object that describes it; null, "" and {} are no schedule
_schedule_stated(system) if _text(system.backup_config.schedule)

_schedule_stated(system) if {
	some entry in system.backup_config.schedule
	entry != null
}

backup_frequencies_meet_requirements if {
	violations := [system |
		system := input.systems[_]
		not backup_frequency_adequate(system)
	]
	count(violations) == 0
}

backup_frequency_adequate(system) if {
	_word(system.criticality_level) == "critical"
	_word(system.backup_config.frequency) in ["daily", "twice_daily", "continuous"]
}

backup_frequency_adequate(system) if {
	_word(system.criticality_level) == "important"
	_word(system.backup_config.frequency) in ["daily", "weekly"]
}

backup_frequency_adequate(system) if {
	_word(system.criticality_level) == "standard"
	_word(system.backup_config.frequency) in ["daily", "weekly", "monthly"]
}

backup_frequency_adequate(system) if {
	_word(system.criticality_level) == "low"
	_word(system.backup_config.frequency) in ["weekly", "monthly", "quarterly"]
}

backup_windows_appropriate if {
	every system in input.systems {
		is_number(system.backup_config.backup_window.duration_hours)
		system.backup_config.backup_window.duration_hours > 0
		system.backup_config.backup_window.duration_hours <= maximum_backup_window(system)
	}
}

maximum_backup_window(system) := 4 if {
	_word(system.criticality_level) == "critical"
}

maximum_backup_window(system) := 8 if {
	_word(system.criticality_level) == "important"
}

maximum_backup_window(system) := 12 if {
	_word(system.criticality_level) in ["standard", "low"]
}

# Retention Policy Compliance
# Corporate Policy: "Financial data 7 years, operational data 3 years, personal data per privacy law"
retention_policy_compliant if {
	_systems_collected
	all_systems_have_retention_policy
	retention_periods_meet_requirements
	automated_deletion_configured
}

all_systems_have_retention_policy if {
	violations := [system |
		system := input.systems[_]
		not system.backup_config.retention_policy
	]
	count(violations) == 0
}

retention_periods_meet_requirements if {
	violations := [system |
		system := input.systems[_]
		not retention_period_adequate(system)
	]
	count(violations) == 0
}

# A system must keep backups for the LONGEST period any of its data types or
# regulations requires (the clauses used to be OR-ed, so a SOX personal-data system
# passed on the 3-year operational minimum). data_types must have been reported.
retention_period_adequate(system) if {
	is_array(system.data_types)
	every data_type in system.data_types {
		_word(data_type) in _data_types # a type nobody knows could be one with a longer period
	}

	# a string sorts above every number in OPA: "1" or "n/a" passed as 7 years or more until 2026-12-16
	is_number(system.backup_config.retention_policy.years)
	system.backup_config.retention_policy.years >= required_retention_years(system)
}

required_retention_years(system) := max(array.concat([1], [n |
	some data_type in system.data_types
	n := data_type_minimum_years(system, _word(data_type))
]))

# The types with a period of their own, and the ones the one-year minimum covers.
_data_types := {"financial", "operational", "personal", "cardholder_data", "public", "temporary", "log", "logs", "configuration", "test"}

data_type_minimum_years(_, "financial") := 7

data_type_minimum_years(_, "operational") := 3

data_type_minimum_years(system, "personal") := minimum_personal_data_retention(system)

# Personal data: the strictest applicable regulation wins; 2 years (the corporate default) when none applies.
# GDPR sets no minimum: Art. 5(1)(e) storage limitation is a maximum (no longer than necessary), so it was removed
# from this table on 2026-12-25 (a 3-year GDPR minimum pushed retention the wrong way). HIPAA 6 years is the
# library's reading of 164.316(b)(2)(i), which binds required documentation, not PHI as such; SOX 7 years follows
# the audit-record retention of 17 CFR 210.2-06.
personal_retention_by_regulation := {"HIPAA": 6, "SOX": 7}

minimum_personal_data_retention(system) := max(array.concat([2], [n |
	some regulation in object.get(system, "regulatory_requirements", [])
	n := personal_retention_by_regulation[upper(trim_space(regulation))]
]))

automated_deletion_configured if {
	violations := [system |
		system := input.systems[_]
		not _true(object.get(system, ["backup_config", "automated_deletion", "enabled"], null))
	]
	count(violations) == 0
}

# Backup Testing Compliance
# Corporate Policy: restore tests every 30 days for critical systems, 60 for important, 90 for standard and low
backup_testing_compliant if {
	_systems_collected
	all_systems_tested_regularly
	restore_test_success_rates_adequate
	restore_test_documentation_complete
}

all_systems_tested_regularly if {
	violations := [system |
		system := input.systems[_]
		not restore_testing_frequent_enough(system)
	]
	count(violations) == 0
}

restore_testing_frequent_enough(system) if {
	_word(system.criticality_level) == "critical"
	days_since_last_test := elapsed_days(system.backup_config.last_restore_test)
	is_number(days_since_last_test)
	days_since_last_test <= 30
}

restore_testing_frequent_enough(system) if {
	_word(system.criticality_level) == "important"
	days_since_last_test := elapsed_days(system.backup_config.last_restore_test)
	is_number(days_since_last_test)
	days_since_last_test <= 60
}

restore_testing_frequent_enough(system) if {
	_word(system.criticality_level) in ["standard", "low"]
	days_since_last_test := elapsed_days(system.backup_config.last_restore_test)
	is_number(days_since_last_test)
	days_since_last_test <= 90
}

restore_test_success_rates_adequate if {
	violations := [system |
		system := input.systems[_]

		# A missing test_success_rate is not a pass.
		not success_rate_adequate(system)
	]
	count(violations) == 0
}

success_rate_adequate(system) if {
	# a percentage: text and lists sort above every number in OPA
	is_number(system.backup_config.test_success_rate)
	system.backup_config.test_success_rate >= minimum_success_rate(system)
	system.backup_config.test_success_rate <= 100
}

minimum_success_rate(system) := 98 if {
	_word(system.criticality_level) == "critical"
}

minimum_success_rate(system) := 95 if {
	_word(system.criticality_level) == "important"
}

minimum_success_rate(system) := 90 if {
	_word(system.criticality_level) in ["standard", "low"]
}

restore_test_documentation_complete if {
	violations := [system |
		system := input.systems[_]
		not _true(object.get(system, ["backup_config", "test_documentation", "complete"], null))
	]
	count(violations) == 0
}

# Recovery Procedures Compliance
# Corporate Policy: "Documented RTO/RPO objectives, tested recovery procedures"
recovery_procedures_compliant if {
	_systems_collected
	rto_objectives_defined
	rpo_objectives_defined
	recovery_procedures_documented
	recovery_procedures_tested
}

rto_objectives_defined if {
	violations := [system |
		system := input.systems[_]
		not _hours(object.get(system, ["recovery_config", "rto_hours"], null))
	]
	count(violations) == 0
}

_hours(v) if {
	is_number(v)
	v >= 0
}

rpo_objectives_defined if {
	violations := [system |
		system := input.systems[_]
		not _hours(object.get(system, ["recovery_config", "rpo_hours"], null))
	]
	count(violations) == 0
}

recovery_procedures_documented if {
	violations := [system |
		system := input.systems[_]
		not _true(object.get(system, ["recovery_config", "procedures_documented"], null))
	]
	count(violations) == 0
}

recovery_procedures_tested if {
	violations := [system |
		system := input.systems[_]
		not disaster_recovery_testing_current(system)
	]
	count(violations) == 0
}

disaster_recovery_testing_current(system) if {
	days_since_dr_test := elapsed_days(system.recovery_config.last_dr_test)
	days_since_dr_test <= dr_test_frequency_days(system)
}

dr_test_frequency_days(system) := 180 if { # 6 months
	_word(system.criticality_level) == "critical"
}

dr_test_frequency_days(system) := 365 if { # 1 year
	_word(system.criticality_level) in ["important", "standard", "low"]
}

# Backup Security Compliance
# Corporate Policy: "Encrypted backups, access controls, immutable storage"
backup_security_compliant if {
	_systems_collected
	backup_encryption_enabled
	backup_access_controls_implemented
	immutable_storage_configured
	backup_integrity_verified
}

backup_encryption_enabled if {
	violations := [system |
		system := input.systems[_]
		not _true(object.get(system, ["backup_config", "encryption", "enabled"], null))
	]
	count(violations) == 0
}

backup_access_controls_implemented if {
	violations := [system |
		system := input.systems[_]
		not adequate_backup_access_controls(system)
	]
	count(violations) == 0
}

adequate_backup_access_controls(system) if {
	system.backup_config.access_controls.rbac_enabled == true
	system.backup_config.access_controls.mfa_required == true
	is_array(system.backup_config.access_controls.authorized_users)
	every user in system.backup_config.access_controls.authorized_users {
		not user in [null, "", {}, []]
	}
	count(system.backup_config.access_controls.authorized_users) <= max_backup_admins(system)
}

max_backup_admins(system) := 2 if {
	_word(system.criticality_level) == "critical"
}

max_backup_admins(system) := 3 if {
	_word(system.criticality_level) == "important"
}

max_backup_admins(system) := 5 if {
	_word(system.criticality_level) in ["standard", "low"]
}

immutable_storage_configured if {
	# a row with no known criticality is not selected below, so it is not judged
	_systems_have({"criticality_level"})
	violations := [system |
		system := input.systems[_]
		_word(system.criticality_level) in ["critical", "important"]
		not _true(object.get(system, ["backup_config", "immutable_storage", "enabled"], null))
	]
	count(violations) == 0
}

backup_integrity_verified if {
	violations := [system |
		system := input.systems[_]
		not _true(object.get(system, ["backup_config", "integrity_verification", "enabled"], null))
	]
	count(violations) == 0
}

# Offsite Backup Compliance
# Corporate Policy: "Geographic separation, secure transmission, vendor management"
offsite_backup_compliant if {
	_systems_collected
	geographic_separation_adequate
	secure_transmission_configured
	offsite_vendor_compliant
}

geographic_separation_adequate if {
	_systems_have({"criticality_level"})
	violations := [system |
		system := input.systems[_]
		_word(system.criticality_level) in ["critical", "important"]
		not adequate_geographic_separation(system)
	]
	count(violations) == 0
}

adequate_geographic_separation(system) if {
	is_number(system.backup_config.offsite.distance_km)
	system.backup_config.offsite.distance_km >= minimum_separation_distance(system)
}

minimum_separation_distance(system) := 500 if { # 500km minimum
	_word(system.criticality_level) == "critical"
}

minimum_separation_distance(system) := 200 if { # 200km minimum
	_word(system.criticality_level) == "important"
}

minimum_separation_distance(system) := 50 if { # 50km minimum
	_word(system.criticality_level) in ["standard", "low"]
}

secure_transmission_configured if {
	violations := [system |
		system := input.systems[_]
		not _true(object.get(system, ["backup_config", "offsite", "encryption_in_transit"], null))
	]
	count(violations) == 0
}

offsite_vendor_compliant if {
	_backup_vendors_collected
	violations := [vendor |
		vendor := input.backup_vendors[_]
		not vendor_compliance_adequate(vendor)
	]
	count(violations) == 0
}

vendor_compliance_adequate(vendor) if {
	vendor.certifications[_] in ["SOC 2", "ISO 27001", "PCI DSS"]
	is_number(vendor.sla.availability)
	vendor.sla.availability >= 99.9
	vendor.contract.data_residency_compliant == true
}

# Backup Performance Metrics
# No systems, no evidence: score 0 rather than a division by zero.
default backup_performance_score := 0

backup_performance_score := score if {
	total_systems := count(input.systems)
	total_systems > 0

	schedule_score := (count([system |
		system := input.systems[_]
		backup_frequency_adequate(system)
	]) * 100) / total_systems

	retention_score := (count([system |
		system := input.systems[_]
		retention_period_adequate(system)
	]) * 100) / total_systems

	testing_score := (count([system |
		system := input.systems[_]
		restore_testing_frequent_enough(system)
	]) * 100) / total_systems

	security_score := (count([system |
		system := input.systems[_]
		system.backup_config.encryption.enabled == true
		adequate_backup_access_controls(system)
	]) * 100) / total_systems

	score := (((schedule_score + retention_score) + testing_score) + security_score) / 4
}

# Backup Policy Violations and Remediation
backup_violations := violations if {
	violations := array.concat(
		schedule_violations,
		array.concat(
			retention_violations,
			array.concat(
				testing_violations,
				array.concat(
					recovery_violations,
					array.concat(
						security_violations,
						array.concat(
							offsite_violations,
							array.concat(
								evidence_violations,
								array.concat(vendor_violations, array.concat(row_evidence_violations, unmet_control_violations)),
							),
						),
					),
				),
			),
		),
	)
}

evidence_violations := array.concat(
	[violation |
		not _systems_collected
		violation := {
			"type": "evidence_missing",
			"severity": "high",
			"description": "evidence missing: input.systems not collected, not a list (or an object keyed by id) or empty; no system's backup schedule, retention, testing, recovery, security or offsite copy could be judged",
			"remediation": "Collect input.systems as a non-empty list of systems with their backup configuration",
		}
	],
	[violation |
		not _backup_vendors_collected
		violation := {
			"type": "evidence_missing",
			"severity": "high",
			"description": "evidence missing: input.backup_vendors not collected or not a list or object of vendors; no offsite backup vendor could be judged (send an empty list when there is none)",
			"remediation": "Collect input.backup_vendors as a list",
		}
	],
)

schedule_violations := [violation |
	some k, system in input.systems
	not backup_frequency_adequate(system)
	violation := {
		"system_id": _row_name(input.systems, k, system),
		"type": "backup_schedule",
		"severity": "high",
		"description": sprintf("Backup frequency for %s system does not meet %s level requirements", [_shown_name(input.systems, k, system), _shown(system, ["criticality_level"])]),
		"current_frequency": _shown(system, ["backup_config", "frequency"]),
		"required_frequency": _required_frequency(system),
		"remediation": "Update backup schedule to meet criticality level requirements",
	}
]

retention_violations := [violation |
	some k, system in input.systems
	not retention_period_adequate(system)
	violation := {
		"system_id": _row_name(input.systems, k, system),
		"type": "retention_policy",
		"severity": "medium",
		"description": sprintf("Retention period for %s does not meet data type requirements", [_shown_name(input.systems, k, system)]),
		"current_retention": _shown_number(system, ["backup_config", "retention_policy", "years"], "years"),
		"required_retention": sprintf("%d years minimum", [required_retention_years(system)]),
		"remediation": "Extend backup retention period to meet regulatory and policy requirements",
	}
]

testing_violations := [violation |
	some k, system in input.systems
	not restore_testing_frequent_enough(system)
	violation := {
		"system_id": _row_name(input.systems, k, system),
		"type": "backup_testing",
		"severity": "high",
		"description": sprintf("Restore testing for %s is overdue%s", [_shown_name(input.systems, k, system), restore_test_evidence_note(system)]),
		"days_overdue": days_since(object.get(system, ["backup_config", "last_restore_test"], null)),
		"remediation": "Schedule and perform restore testing immediately",
	}
]

# The date of the last restore test is evidence. When it is missing, not a date (RFC 3339 or epoch ns) or later
# than the evaluation time, the age cannot be computed: the finding says so instead of reading as a plain "overdue".
restore_test_evidence_note(system) := "" if {
	is_number(elapsed_days(object.get(system, ["backup_config", "last_restore_test"], null)))
} else := " [evidence missing: backup_config.last_restore_test not collected, not a date, or later than the evaluation time]"

recovery_violations := [violation |
	some k, system in input.systems
	not disaster_recovery_testing_current(system)
	violation := {
		"system_id": _row_name(input.systems, k, system),
		"type": "disaster_recovery",
		"severity": "critical",
		"description": sprintf("Disaster recovery testing for %s is overdue", [_shown_name(input.systems, k, system)]),
		"days_overdue": days_since(object.get(system, ["recovery_config", "last_dr_test"], null)),
		"remediation": "Conduct full disaster recovery test and update procedures",
	}
]

security_violations := [violation |
	some k, system in input.systems
	not _true(object.get(system, ["backup_config", "encryption", "enabled"], null))
	violation := {
		"system_id": _row_name(input.systems, k, system),
		"type": "backup_security",
		"severity": "critical",
		"description": sprintf("Backup encryption not enabled for %s%s", [object.get(system, "name", "unknown"), _bool_problem(system, ["backup_config", "encryption", "enabled"])]),
		"remediation": "Enable backup encryption using AES-256 or equivalent",
	}
]

offsite_violations := [violation |
	some k, system in input.systems
	_word(system.criticality_level) in ["critical", "important"]
	not adequate_geographic_separation(system)
	violation := {
		"system_id": _row_name(input.systems, k, system),
		"type": "offsite_backup",
		"severity": "high",
		"description": sprintf("Offsite backup for %s does not meet geographic separation requirements", [_shown_name(input.systems, k, system)]),
		"current_distance": _shown_number(system, ["backup_config", "offsite", "distance_km"], "km"),
		"required_distance": sprintf("%d km minimum", [minimum_separation_distance(system)]),
		"remediation": "Configure offsite backup location with adequate geographic separation",
	}
]

# An offsite vendor that does not meet the requirements had no finding: offsite_vendor_compliant was false and
# nothing in backup_violations said which vendor or why (review of 2026-12-16, defect 14).
vendor_violations := [violation |
	some k, vendor in input.backup_vendors
	not vendor_compliance_adequate(vendor)
	violation := {
		"vendor": _vendor_name(k, vendor),
		"type": "offsite_vendor",
		"severity": "high",
		"description": sprintf("Offsite backup vendor %v does not meet the vendor requirements: a SOC 2, ISO 27001 or PCI DSS certification, an SLA availability of at least 99.9 percent and a data residency compliant contract", [_vendor_name(k, vendor)]),
		"remediation": "Obtain the vendor's certification, SLA and data residency evidence, or move the offsite copy to a vendor that meets the requirements",
	}
]

_vendor_name(_, vendor) := vendor.name if _text(vendor.name)

_vendor_name(k, vendor) := _row_name(input.backup_vendors, k, vendor) if not _text(object.get(vendor, "name", null))

# A verdict that is false always comes with a finding (review of 2026-12-16, defect 14): each of the six parts of
# the policy that does not hold is reported with the names of its checks that did not hold. Before, a part could
# fail on a check that has no per-item finding (backup window, automated deletion, RTO and RPO, access controls,
# integrity verification, transmission, the vendors) and leave backup_violations empty.
_control_parts := {
	"backup_schedule_compliant": {
		"all_systems_have_backup_schedule": all_systems_have_backup_schedule,
		"backup_frequencies_meet_requirements": backup_frequencies_meet_requirements,
		"backup_windows_appropriate": backup_windows_appropriate,
	},
	"retention_policy_compliant": {
		"systems_collected": _systems_collected,
		"all_systems_have_retention_policy": all_systems_have_retention_policy,
		"retention_periods_meet_requirements": retention_periods_meet_requirements,
		"automated_deletion_configured": automated_deletion_configured,
	},
	"backup_testing_compliant": {
		"systems_collected": _systems_collected,
		"all_systems_tested_regularly": all_systems_tested_regularly,
		"restore_test_success_rates_adequate": restore_test_success_rates_adequate,
		"restore_test_documentation_complete": restore_test_documentation_complete,
	},
	"recovery_procedures_compliant": {
		"systems_collected": _systems_collected,
		"rto_objectives_defined": rto_objectives_defined,
		"rpo_objectives_defined": rpo_objectives_defined,
		"recovery_procedures_documented": recovery_procedures_documented,
		"recovery_procedures_tested": recovery_procedures_tested,
	},
	"backup_security_compliant": {
		"systems_collected": _systems_collected,
		"backup_encryption_enabled": backup_encryption_enabled,
		"backup_access_controls_implemented": backup_access_controls_implemented,
		"immutable_storage_configured": immutable_storage_configured,
		"backup_integrity_verified": backup_integrity_verified,
	},
	"offsite_backup_compliant": {
		"systems_collected": _systems_collected,
		"geographic_separation_adequate": geographic_separation_adequate,
		"secure_transmission_configured": secure_transmission_configured,
		"offsite_vendor_compliant": offsite_vendor_compliant,
	},
}

unmet_control_violations := [violation |
	some control, parts in _control_parts
	failed := sort([name | some name, held in parts; held != true])
	count(failed) > 0
	violation := {
		"type": "control_not_met",
		"severity": "high",
		"control": control,
		"failed_checks": failed,
		"description": sprintf("%s does not hold: %s not met", [control, concat(", ", failed)]),
		"remediation": "See the per-system, vendor and evidence findings for the rows concerned; where there is none, collect the facts the named checks read and correct what they report",
	}
]

# Helper Functions
_required_frequency(system) := required_frequency_for_criticality(system.criticality_level) if {
	_word(system.criticality_level) in _criticality_levels
} else := "unknown (criticality_level not collected)"

required_frequency_for_criticality("critical") := "daily"
required_frequency_for_criticality("important") := "daily or weekly"
required_frequency_for_criticality("standard") := "weekly or monthly"
required_frequency_for_criticality("low") := "monthly"

minimum_retention_for_data_types(data_types) := 7 if {
	"financial" in data_types
} else := 3 if {
	"operational" in data_types
} else := 2 if {
	"personal" in data_types
} else := 1

# Compliance Framework Mapping
pci_dss_backup_compliant if {
	backup_compliant

	# Only systems holding cardholder data are in PCI DSS scope.
	every system in [s | some s in input.systems; "cardholder_data" in s.data_types] {
		system.backup_config.encryption.enabled == true
		system.backup_config.access_controls.mfa_required == true
	}
}

sox_backup_compliant if {
	backup_compliant

	# Only financial systems are in SOX scope.
	every system in [s | some s in input.systems; "financial" in s.data_types] {
		is_number(system.backup_config.retention_policy.years)
		system.backup_config.retention_policy.years >= 7
		disaster_recovery_testing_current(system)
	}
}

iso27001_backup_compliant if {
	backup_compliant
	backup_security_compliant
	all_systems_tested_regularly
}

# Policy Metadata
backup_policy_metadata := {
	"policy_name": "Corporate Backup and Recovery Policy",
	"version": "1.6",
	"effective_date": "2025-01-01",
	"last_updated": "2025-10-05",
	"policy_owner": "Chief Information Officer",
	"compliance_frameworks": ["SOX", "PCI DSS", "ISO 27001", "GDPR"],
	"enforcement_level": "mandatory",
	"review_frequency": "annual",
	"exception_approval_required": true,
}

# A word as it is compared: without letter case, blanks and hyphens. "Production" is production, "Terminated" terminated.
_word(v) := replace(replace(lower(trim_space(v)), " ", "_"), "-", "_") if {
	is_string(v)
} else := null
