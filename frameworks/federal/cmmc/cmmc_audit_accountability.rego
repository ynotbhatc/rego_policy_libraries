# METADATA
# title: "CMMC 2.0 — Domain 3.3: Audit & Accountability"
# custom:
#   class: compliance
#   framework: cmmc
#   source: dod
#   domains: [us-federal, defense]
#   coverage:
#     checks: 55
#     cited: 12
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cmmc.audit_accountability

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
# CMMC 2.0 — Domain 3.3: Audit & Accountability
# NIST SP 800-171 Rev 2 — 9 Practices
# =============================================================================

# ---------------------------------------------------------------------------
# 3.3.1 — Create and retain system audit logs and records to the extent needed
#          to enable the monitoring, analysis, investigation, and reporting of
#          unlawful or unauthorized system activity. (L2)
# ---------------------------------------------------------------------------

default compliant_3_3_1 := false

compliant_3_3_1 if {
	input.audit.logging_enabled == true
	_at_least(["audit", "log_retention_days"], "audit_log_retention_days")
	input.audit.auditd_active == true
}

violation_3_3_1 contains msg if {
	not input.audit.logging_enabled == true
	finding := "3.3.1: System audit logging is not enabled"
	msg := concat("", [finding, _ev_input("audit.logging_enabled")])
}

violation_3_3_1 contains "3.3.1: evidence missing - input.org_defined.audit_log_retention_days (organisation-defined value, NIST SP 800-171A 3.3.1[e]) not supplied or not a number above zero" if {
	not _odp("audit_log_retention_days")
}

violation_3_3_1 contains "3.3.1: evidence missing - input.audit.log_retention_days not collected or not a number" if {
	not _actual(["audit", "log_retention_days"])
}

violation_3_3_1 contains msg if {
	_actual(["audit", "log_retention_days"]) < _odp("audit_log_retention_days")
	msg := sprintf("3.3.1: audit records retained %v days, less than the organisation-defined %v days", [_actual(["audit", "log_retention_days"]), _odp("audit_log_retention_days")])
}

violation_3_3_1 contains msg if {
	not input.audit.auditd_active == true
	finding := "3.3.1: auditd service is not active"
	msg := concat("", [finding, _ev_input("audit.auditd_active")])
}

# ---------------------------------------------------------------------------
# 3.3.2 — Ensure that the actions of individual system users can be uniquely
#          traced to those users so they can be held accountable. (L2)
# ---------------------------------------------------------------------------

default compliant_3_3_2 := false

compliant_3_3_2 if {
	input.audit.user_activity_tracked == true
	input.audit.audit_rules_configured == true
	count(input.audit.privileged_command_rules) > 0
}

violation_3_3_2 contains msg if {
	not input.audit.user_activity_tracked == true
	finding := "3.3.2: Individual user activity is not uniquely tracked in audit logs"
	msg := concat("", [finding, _ev_input("audit.user_activity_tracked")])
}

violation_3_3_2 contains msg if {
	not input.audit.audit_rules_configured == true
	finding := "3.3.2: Audit rules are not configured to trace user actions"
	msg := concat("", [finding, _ev_input("audit.audit_rules_configured")])
}

violation_3_3_2 contains msg if {
	count(_audit_list("privileged_command_rules")) == 0
	msg := "3.3.2: No audit rules configured for privileged command execution"
}

# A row that is no text (null, an object) or a blank text names no rule; until 2026-12-25 it counted as one.
violation_3_3_2 contains msg if {
	some i, r in _audit_list("privileged_command_rules")
	not _audit_text(r)
	msg := sprintf("3.3.2: evidence invalid - input.audit.privileged_command_rules[%d] is not an audit rule (got %s)", [i, _audit_row_type(r)])
}

# ---------------------------------------------------------------------------
# 3.3.3 — Review and update logged events. (L2)
# ---------------------------------------------------------------------------

default compliant_3_3_3 := false

compliant_3_3_3 if {
	input.audit.event_review_process == true
	_elapsed_at_most(["audit", "last_review_days_ago"], "audit_event_review_interval_days")
}

violation_3_3_3 contains msg if {
	not input.audit.event_review_process == true
	finding := "3.3.3: No documented process for reviewing and updating logged audit events"
	msg := concat("", [finding, _ev_input("audit.event_review_process")])
}

violation_3_3_3 contains "3.3.3: evidence missing - input.org_defined.audit_event_review_interval_days (organisation-defined value, NIST SP 800-171A 3.3.3[a]) not supplied or not a number above zero" if {
	not _odp("audit_event_review_interval_days")
}

violation_3_3_3 contains "3.3.3: evidence missing - input.audit.last_review_days_ago not collected or not a number" if {
	not _actual(["audit", "last_review_days_ago"])
}

violation_3_3_3 contains msg if {
	_actual(["audit", "last_review_days_ago"]) < 0
	msg := sprintf("3.3.3: input.audit.last_review_days_ago is %v; a negative number of days is not a measurement and does not pass", [_actual(["audit", "last_review_days_ago"])])
}

violation_3_3_3 contains msg if {
	_actual(["audit", "last_review_days_ago"]) > _odp("audit_event_review_interval_days")
	msg := sprintf("3.3.3: logged event types last reviewed %v days ago, beyond the organisation-defined review interval of %v days", [_actual(["audit", "last_review_days_ago"]), _odp("audit_event_review_interval_days")])
}

# ---------------------------------------------------------------------------
# 3.3.4 — Alert in the event of audit logging process failures. (L2)
# ---------------------------------------------------------------------------

default compliant_3_3_4 := false

# auditd.conf takes the actions in any letter case; "ignore", null, a blank or a yes/no word names no action.
_action_taken(value) if {
	is_string(value)
	not lower(trim_space(value)) in {"", "ignore", "none", "null", "true", "false", "yes", "no"}
}

compliant_3_3_4 if {
	input.audit.failure_alerting_enabled == true
	_action_taken(input.audit.space_left_action)
	_action_taken(input.audit.admin_space_left_action)
}

violation_3_3_4 contains msg if {
	not input.audit.failure_alerting_enabled == true
	finding := "3.3.4: Alerting for audit log process failures is not configured"
	msg := concat("", [finding, _ev_input("audit.failure_alerting_enabled")])
}

violation_3_3_4 contains msg if {
	not _action_taken(object.get(input, ["audit", "space_left_action"], null))
	msg := "3.3.4: auditd space_left_action is not collected or is set to 'ignore' — disk full events will not be alerted"
}

violation_3_3_4 contains msg if {
	not _action_taken(object.get(input, ["audit", "admin_space_left_action"], null))
	msg := "3.3.4: auditd admin_space_left_action is not collected or is set to 'ignore' — critical disk events will not be alerted"
}

# ---------------------------------------------------------------------------
# 3.3.5 — Correlate audit record review, analysis, and reporting processes
#          for investigation and response. (L2)
# ---------------------------------------------------------------------------

default compliant_3_3_5 := false

compliant_3_3_5 if {
	input.audit.centralized_logging == true
	input.audit.siem_integrated == true
}

violation_3_3_5 contains msg if {
	not input.audit.centralized_logging == true
	finding := "3.3.5: Audit logs are not centralized — cannot correlate across systems"
	msg := concat("", [finding, _ev_input("audit.centralized_logging")])
}

violation_3_3_5 contains msg if {
	not input.audit.siem_integrated == true
	finding := "3.3.5: No SIEM or log correlation tool integrated for audit analysis"
	msg := concat("", [finding, _ev_input("audit.siem_integrated")])
}

# ---------------------------------------------------------------------------
# 3.3.6 — Provide audit record reduction and report generation to support
#          on-demand analysis and reporting. (L2)
# ---------------------------------------------------------------------------

default compliant_3_3_6 := false

compliant_3_3_6 if {
	input.audit.report_generation_capability == true
	_log_analysis_tool_named
}

violation_3_3_6 contains msg if {
	not input.audit.report_generation_capability == true
	finding := "3.3.6: No capability for audit record reduction and report generation"
	msg := concat("", [finding, _ev_input("audit.report_generation_capability")])
}

violation_3_3_6 contains "3.3.6: No log analysis tool configured for on-demand audit reporting (input.audit.log_analysis_tool is not the name of a tool)" if {
	not _log_analysis_tool_named
}

# The name of the tool: null, true or a list is not one.
_log_analysis_tool_named if {
	is_string(input.audit.log_analysis_tool)
	not lower(trim_space(input.audit.log_analysis_tool)) in {"", "true", "false", "yes", "no", "null"}
}

# ---------------------------------------------------------------------------
# 3.3.7 — Provide a system capability that compares and synchronizes internal
#          system clocks with an authoritative source. (L2)
# ---------------------------------------------------------------------------

default compliant_3_3_7 := false

compliant_3_3_7 if {
	input.audit.ntp_configured == true
	count(input.audit.ntp_servers) >= 1
	input.audit.time_sync_active == true
}

violation_3_3_7 contains msg if {
	not input.audit.ntp_configured == true
	finding := "3.3.7: NTP/chrony is not configured for clock synchronization"
	msg := concat("", [finding, _ev_input("audit.ntp_configured")])
}

violation_3_3_7 contains msg if {
	count(_audit_list("ntp_servers")) == 0
	msg := "3.3.7: No authoritative NTP time sources configured"
}

# A row that is no text or a blank text names no time source; until 2026-12-25 it counted as one.
violation_3_3_7 contains msg if {
	some i, r in _audit_list("ntp_servers")
	not _audit_text(r)
	msg := sprintf("3.3.7: evidence invalid - input.audit.ntp_servers[%d] is not a time source name (got %s)", [i, _audit_row_type(r)])
}

violation_3_3_7 contains msg if {
	not input.audit.time_sync_active == true
	finding := "3.3.7: Time synchronization service (chronyd/ntpd) is not active"
	msg := concat("", [finding, _ev_input("audit.time_sync_active")])
}

# ---------------------------------------------------------------------------
# 3.3.8 — Protect audit information and audit tools from unauthorized access,
#          modification, and deletion. (L2)
# ---------------------------------------------------------------------------

default compliant_3_3_8 := false

compliant_3_3_8 if {
	input.audit.log_file_permissions_correct == true
	input.audit.log_dir_permissions_correct == true
	input.audit.auditd_immutable_config == true
}

violation_3_3_8 contains msg if {
	not input.audit.log_file_permissions_correct == true
	finding := "3.3.8: Audit log file permissions allow unauthorized access"
	msg := concat("", [finding, _ev_input("audit.log_file_permissions_correct")])
}

violation_3_3_8 contains msg if {
	not input.audit.log_dir_permissions_correct == true
	finding := "3.3.8: Audit log directory permissions allow unauthorized access"
	msg := concat("", [finding, _ev_input("audit.log_dir_permissions_correct")])
}

violation_3_3_8 contains msg if {
	not input.audit.auditd_immutable_config == true
	finding := "3.3.8: auditd configuration is not protected from modification (missing -e 2)"
	msg := concat("", [finding, _ev_input("audit.auditd_immutable_config")])
}

# ---------------------------------------------------------------------------
# 3.3.9 — Limit management of audit logging to a subset of privileged users. (L2)
# ---------------------------------------------------------------------------

default compliant_3_3_9 := false

compliant_3_3_9 if {
	input.audit.management_restricted == true
	count(input.audit.audit_admins) > 0
	_admins_within_defined_subset
}

# 3.3.9: the subset of privileged users is organisation-defined (NIST SP 800-171A
# 3.3.9[a]); the former fixed maximum of 5 is replaced by membership of that subset.
_defined_subset := {u | some u in input.org_defined.audit_logging_managers} if is_array(input.org_defined.audit_logging_managers)

_admins_within_defined_subset if {
	_defined_subset
	is_array(input.audit.audit_admins)
	every a in input.audit.audit_admins {
		a in _defined_subset
	}
}

violation_3_3_9 contains "3.3.9: evidence missing - input.org_defined.audit_logging_managers (organisation-defined subset of privileged users, NIST SP 800-171A 3.3.9[a]) not supplied or not an array" if {
	not is_array(object.get(_facts, ["org_defined", "audit_logging_managers"], null))
}

# a row of the subset that is no name (null, an object, a blank text) says nothing about who may manage audit logging
violation_3_3_9 contains msg if {
	some i, m in object.get(_facts, ["org_defined", "audit_logging_managers"], [])
	is_array(input.org_defined.audit_logging_managers)
	not _audit_text(m)
	msg := sprintf("3.3.9: evidence invalid - input.org_defined.audit_logging_managers[%d] is not a user name (got %s)", [i, _audit_row_type(m)])
}

violation_3_3_9 contains msg if {
	_defined_subset
	some a in input.audit.audit_admins
	not a in _defined_subset
	msg := sprintf("3.3.9: '%v' manages audit logging but is not in the organisation-defined subset of privileged users", [a])
}

violation_3_3_9 contains msg if {
	not input.audit.management_restricted == true
	finding := "3.3.9: Audit log management is not restricted to privileged users"
	msg := concat("", [finding, _ev_input("audit.management_restricted")])
}

violation_3_3_9 contains msg if {
	count(_audit_list("audit_admins")) == 0
	msg := "3.3.9: No designated privileged users for audit management"
}

# ---------------------------------------------------------------------------
# Aggregate compliance
# ---------------------------------------------------------------------------

base_violations := array.concat(
	array.concat(
		array.concat(
			[v | some v in violation_3_3_1],
			[v | some v in violation_3_3_2],
		),
		array.concat(
			[v | some v in violation_3_3_3],
			[v | some v in violation_3_3_4],
		),
	),
	array.concat(
		array.concat(
			[v | some v in violation_3_3_5],
			[v | some v in violation_3_3_6],
		),
		array.concat(
			array.concat(
				[v | some v in violation_3_3_7],
				[v | some v in violation_3_3_8],
			),
			[v | some v in violation_3_3_9],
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
	not compliant_3_3_1
	count(violation_3_3_1) == 0
	msg := "3.3.1: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_3_2
	count(violation_3_3_2) == 0
	msg := "3.3.2: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_3_3
	count(violation_3_3_3) == 0
	msg := "3.3.3: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_3_4
	count(violation_3_3_4) == 0
	msg := "3.3.4: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_3_5
	count(violation_3_3_5) == 0
	msg := "3.3.5: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_3_6
	count(violation_3_3_6) == 0
	msg := "3.3.6: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_3_7
	count(violation_3_3_7) == 0
	msg := "3.3.7: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_3_8
	count(violation_3_3_8) == 0
	msg := "3.3.8: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

violation_unmet contains msg if {
	not compliant_3_3_9
	count(violation_3_3_9) == 0
	msg := "3.3.9: evidence missing or requirement not met — all facts required by this practice must be present and passing"
}

all_violations := array.concat(array.concat(base_violations, [m | some m in violation_unmet]), [m | some m in violation_org_defined])

practices := [
	{"id": "3.3.1", "level": 2, "compliant": compliant_3_3_1},
	{"id": "3.3.2", "level": 2, "compliant": compliant_3_3_2},
	{"id": "3.3.3", "level": 2, "compliant": compliant_3_3_3},
	{"id": "3.3.4", "level": 2, "compliant": compliant_3_3_4},
	{"id": "3.3.5", "level": 2, "compliant": compliant_3_3_5},
	{"id": "3.3.6", "level": 2, "compliant": compliant_3_3_6},
	{"id": "3.3.7", "level": 2, "compliant": compliant_3_3_7},
	{"id": "3.3.8", "level": 2, "compliant": compliant_3_3_8},
	{"id": "3.3.9", "level": 2, "compliant": compliant_3_3_9},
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
	"audit_event_review_interval_days": {"default": null, "limit": "max"},
	"audit_log_retention_days": {"default": null, "limit": "min"},
	"audit_logging_managers": {"default": null, "limit": "list"},
}

_op_block_not_object := type_name(block) if {
	block := object.get(input, ["org_defined"], {})
	not is_object(block)
}

_op_raw(name) := object.get(input, ["org_defined", name], null)

default _op_applied(_) := null

_op_applied(name) := _odp(name)

_op_applied("audit_logging_managers") := v if {
	v := _op_raw("audit_logging_managers")
	is_array(v)
}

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
	msg := sprintf("CMMC AU input contract: input.org_defined is not an object (got %s); no organisation-defined value is read from it", [t])
}

compliance_report := {
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"domain": "Audit & Accountability",
	"domain_id": "3.3",
	"total_practices": 9,
	"passing": passing_count,
	"failing": 9 - passing_count,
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

# A list fact that is missing (or not a list) counts as empty: `count(input.audit.x) == 0` is undefined when x is
# missing, so the finding used to vanish.
_audit_list(key) := v if {
	v := object.get(input, ["audit", key], [])
	is_array(v)
} else := []

_audit_text(v) if {
	is_string(v)
	trim_space(v) != ""
}

_audit_row_type(v) := "blank text" if {
	is_string(v)
	trim_space(v) == ""
} else := type_name(v)

_ev_input(path) := _evidence_note(object.get(_facts, split(path, "."), null), concat(".", ["input", path]))

_ev_item(item, path) := _evidence_note(object.get(item, split(path, "."), null), path) if {
	is_object(item)
} else := sprintf(" (evidence invalid: item is not an object, got %s; %s not collected)", [type_name(item), path])
