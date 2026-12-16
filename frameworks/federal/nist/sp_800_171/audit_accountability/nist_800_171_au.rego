# METADATA
# title: "NIST SP 800-171 Rev 3 - Audit and Accountability (AU) Requirements"
# custom:
#   class: compliance
#   framework: nist_sp_800_171
#   source: nist
#   domains: [us-federal, security-controls]
#   coverage:
#     checks: 19
#     cited: 9
#     expected: 8
#     found: 19
#     scope: module
#     density: over
#     basis: declared-total
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.7.0
package nist.sp800_171.audit_accountability

import rego.v1

# NIST SP 800-171 Rev 3 - Audit and Accountability (AU) Requirements
#
# Ids are NIST SP 800-171 Rev 3 element identifiers from the NIST CPRT export
# (https://csrc.nist.gov/extensions/nudp/services/json/nudp/framework/version/SP_800_171_3_0_0/export/json?element=all, sha256 19d18ef88700e468..., retrieved 2026-10-13).
# The fact checks below were written against the Rev 2 statements; each is re-keyed to the Rev 3
# requirement that carries its Rev 2 slot. A Rev 2 slot withdrawn in Rev 3 with "Incorporated into"
# is keyed to the incorporating requirement(s); one withdrawn as "Addressed by", recategorized as
# NCO, technology-specific or for consistency with SP 800-53 is retired: its rule is kept for lineage
# but it emits no violation and is not a Rev 3 control. Where the Rev 3 requirement in a Rev 2 slot is a
# different duty (audit 2026-12-14), the Rev 3 requirement has its own check written against the Rev 3
# statements and the Rev 2 rule is marked SUPERSEDED: kept for lineage, it decides no Rev 3 requirement. Rev 3 status per requirement (attestation
# plus these facts) is computed by nist_800_171_main.rego (package nist_800_171.main).
# Family: 03.03 Audit and Accountability — Protecting Controlled Unclassified Information (CUI)

# 03.03.03 Audit Record Generation (Rev 2 3.3.1; re-keyed 2026-12-14: Rev 3 03.03.03 is "generate audit records ... retain
#         audit records", the duty this rule tests; Rev 3 03.03.01 is the selection and review of event types): Create and retain system audit logs and records to the extent needed to enable
#         monitoring, analysis, investigation, and reporting of unlawful or unauthorized
#         system activity

# Organization-defined parameters (threshold review 2026-12-04). NIST SP 800-171 Rev 3 leaves these values to
# the organization ("[Assignment: organization-defined ...]", SP 800-171A ODP statements "... is defined";
# NIST CPRT export cited above). The organization's value is read from input.nist_800_171.org_defined.<name>.
# When a name is absent, the library default below applies: it is the number this module compared against
# before 2026-12-16 and is NOT a figure from SP 800-171. A value that is supplied but is not a number above
# zero does not pass (0 and negative values stand for "never" or "no limit" on most platforms).
_odp_defaults := {
	"audit_record_retention_days": 90, # 03.03.03.b: "Retain audit records for a time period consistent with the records retention policy."
}

_odp_supplied(name) := object.get(input, ["nist_800_171", "org_defined", name], null)

_odp(name) := _odp_defaults[name] if _odp_supplied(name) == null

_odp(name) := v if {
	v := _odp_supplied(name)
	is_number(v)
	v > 0
}

_odp_text(name) := sprintf("%v (library default, not a figure from SP 800-171; set input.nist_800_171.org_defined.%s)", [_odp_defaults[name], name]) if _odp_supplied(name) == null

_odp_text(name) := sprintf("%v (organization-defined, input.nist_800_171.org_defined.%s)", [_odp(name), name]) if {
	_odp_supplied(name) != null
	_odp(name)
}

_odp_text(name) := sprintf("not usable: input.nist_800_171.org_defined.%s is %s, and it must be a number above zero", [name, json.marshal(_odp_supplied(name))]) if {
	_odp_supplied(name) != null
	not _odp(name)
}

default audit_logs_created_retained := false

audit_logs_created_retained if {
	input.nist_800_171.audit_accountability.audit_logs.logging_enabled == true
	is_number(input.nist_800_171.audit_accountability.audit_logs.retention_period_days)
	input.nist_800_171.audit_accountability.audit_logs.retention_period_days >= _odp("audit_record_retention_days")
	input.nist_800_171.audit_accountability.audit_logs.covers_all_systems == true
}

# SUPERSEDED, decides no Rev 3 requirement (Rev 2 3.3.2; 03.03.02 is decided by audit_record_content below): Ensure that the actions of individual users can be uniquely traced to those users,
#         so they can be held accountable for their actions
default user_accountability := false

user_accountability if {
	input.nist_800_171.audit_accountability.user_tracing.unique_user_ids == true
	input.nist_800_171.audit_accountability.user_tracing.shared_accounts_prohibited == true
	input.nist_800_171.audit_accountability.user_tracing.audit_trail_complete == true
}

# 03.03.01 Event Logging (Rev 2 3.3.3; re-keyed 2026-12-14: Rev 3 03.03.01 is "specify the event types selected for
#         logging; review and update the event types", the duty this rule tests): Review and update logged events
default logged_events_reviewed := false

logged_events_reviewed if {
	input.nist_800_171.audit_accountability.event_review.events_defined == true
	input.nist_800_171.audit_accountability.event_review.periodic_review_performed == true
	input.nist_800_171.audit_accountability.event_review.updates_documented == true
}

# 03.03.04 Response to Audit Logging Process Failures (Rev 2 3.3.4): Alert in the event of an audit logging process failure
default audit_failure_alerting := false

audit_failure_alerting if {
	input.nist_800_171.audit_accountability.failure_alerting.alerts_configured == true
	input.nist_800_171.audit_accountability.failure_alerting.responsible_personnel_notified == true
	input.nist_800_171.audit_accountability.failure_alerting.response_procedures_documented == true
}

# 03.03.05 Audit Record Review, Analysis, and Reporting (Rev 2 3.3.5): Correlate audit record review, analysis, and reporting processes for investigation
#         and response to indications of unlawful, unauthorized, suspicious, or unusual activity
default audit_correlation := false

audit_correlation if {
	input.nist_800_171.audit_accountability.correlation.correlation_capability == true
	input.nist_800_171.audit_accountability.correlation.cross_system_analysis == true
	input.nist_800_171.audit_accountability.correlation.reporting_integrated == true
}

# 03.03.06 Audit Record Reduction and Report Generation (Rev 2 3.3.6): Provide audit record reduction and report generation to support on-demand analysis
#         and reporting
default audit_reduction_reporting := false

audit_reduction_reporting if {
	input.nist_800_171.audit_accountability.reduction.reduction_capability == true
	input.nist_800_171.audit_accountability.reduction.report_generation == true
	input.nist_800_171.audit_accountability.reduction.on_demand_analysis == true
}

# SUPERSEDED, decides no Rev 3 requirement (Rev 2 3.3.7; 03.03.07 is decided by audit_time_stamps below; Rev 3 does not
#         require synchronization with an authoritative source): Provide a system capability that compares and synchronizes internal system clocks
#         with an authoritative source to generate time stamps for audit records
default time_synchronization := false

time_synchronization if {
	input.nist_800_171.audit_accountability.time_sync.ntp_configured == true
	input.nist_800_171.audit_accountability.time_sync.authoritative_source == true
	input.nist_800_171.audit_accountability.time_sync.all_systems_synchronized == true
}

# 03.03.08 Protection of Audit Information (Rev 2 3.3.8): Protect audit information and audit tools from unauthorized access, modification,
#         and deletion
default audit_protection := false

audit_protection if {
	input.nist_800_171.audit_accountability.audit_protection.access_restricted == true
	input.nist_800_171.audit_accountability.audit_protection.integrity_protected == true
	input.nist_800_171.audit_accountability.audit_protection.deletion_prevented == true
}

# 03.03.08 (Rev 2 3.3.9, withdrawn in Rev 3: Incorporated into 03.03.08.): Limit management of audit logging to a subset of privileged users
default audit_management_limited := false

audit_management_limited if {
	input.nist_800_171.audit_accountability.audit_management.restricted_to_privileged == true
	input.nist_800_171.audit_accountability.audit_management.access_list_documented == true
	input.nist_800_171.audit_accountability.audit_management.separation_of_duties == true
}

# 03.03.02 Audit Record Content (Rev 3; source control AU-3): a. Include the following content in audit records:
# what type of event occurred, when, where, the source of the event, the outcome of the event, and the identity
# of the individuals, subjects, objects, or entities associated with the event. b. Provide additional information
# for audit records as needed. Facts under input.nist_800_171.audit_accountability.record_content.
default audit_record_content := false

audit_record_content if {
	input.nist_800_171.audit_accountability.record_content.event_type_recorded == true
	input.nist_800_171.audit_accountability.record_content.event_time_recorded == true
	input.nist_800_171.audit_accountability.record_content.event_location_recorded == true
	input.nist_800_171.audit_accountability.record_content.event_source_recorded == true
	input.nist_800_171.audit_accountability.record_content.event_outcome_recorded == true
	input.nist_800_171.audit_accountability.record_content.identity_recorded == true
	input.nist_800_171.audit_accountability.record_content.additional_information_provided == true
}

# 03.03.07 Time Stamps (Rev 3; source control AU-8): a. Use internal system clocks to generate time stamps for
# audit records. b. Record time stamps that meet the organization-defined granularity of time measurement and
# that use UTC, have a fixed local time offset from UTC, or include the local time offset as part of the time
# stamp. Facts under input.nist_800_171.audit_accountability.time_stamps.
default audit_time_stamps := false

audit_time_stamps if {
	input.nist_800_171.audit_accountability.time_stamps.internal_clocks_used == true
	input.nist_800_171.audit_accountability.time_stamps.granularity_meets_defined == true
	input.nist_800_171.audit_accountability.time_stamps.utc_or_offset_recorded == true
}

# Violations set
violations contains msg if {
	not logged_events_reviewed
	msg := "NIST SP 800-171 03.03.01: fact check failed — Specify the event types selected for logging within the system; review and update the event types selected for logging"
}

violations contains msg if {
	not audit_record_content
	msg := "NIST SP 800-171 03.03.02: fact check failed — Include the following content in audit records: what type of event occurred, when the event occurred, where the event occurred, source of the event, outcome of the event, identity of the individuals, subjects, objects, or entities associated with the event; provide additional information for audit records as needed"
}

violations contains msg if {
	not audit_logs_created_retained
	msg := sprintf("NIST SP 800-171 03.03.03: fact check failed — Generate audit records for the selected event types and audit record content on every system; retain audit records for a time period consistent with the records retention policy (03.03.03.b names no number; this check requires at least %s days)", [_odp_text("audit_record_retention_days")])
}

violations contains msg if {
	not audit_failure_alerting
	msg := "NIST SP 800-171 03.03.04: Alerts must be configured for audit logging process failures and responsible personnel must be notified"
}

violations contains msg if {
	not audit_correlation
	msg := "NIST SP 800-171 03.03.05: Audit records must be correlated across systems to support investigation of suspicious activity"
}

violations contains msg if {
	not audit_reduction_reporting
	msg := "NIST SP 800-171 03.03.06: Audit record reduction and report generation capability must be available for on-demand analysis"
}

violations contains msg if {
	not audit_time_stamps
	msg := "NIST SP 800-171 03.03.07: fact check failed — Use internal system clocks to generate time stamps for audit records; record time stamps that meet the organization-defined granularity of time measurement and that use Coordinated Universal Time (UTC), have a fixed local time offset from UTC, or include the local time offset as part of the time stamp"
}

violations contains msg if {
	not audit_protection
	msg := "NIST SP 800-171 03.03.08: Audit information and tools must be protected from unauthorized access, modification, and deletion"
}

violations contains msg if {
	not audit_management_limited
	msg := "NIST SP 800-171 03.03.08 (Rev 2 3.3.9, withdrawn in Rev 3: Incorporated into 03.03.08.): Management of audit logging must be restricted to a subset of privileged users with documented access list"
}

# Compliance aggregation
default compliant := false

compliant if count(violations) == 0

# ── Organization parameters in the report (review 2026-12-16) ────────────────────────────────
# A parameter block that is present must be an object: a string or an array used to be ignored without a word.
# Every parameter this module applies is listed in the report (organization_parameters) with the value applied,
# this library's default and where the value came from. Each value looser than the default (a larger "max"
# limit, a smaller "min" limit) gets a notice, also listed in parameter_notices. A notice is information: it
# does not change which values pass.
_op_path := "input.nist_800_171.org_defined"

_op_limits := {"audit_record_retention_days": "min"}

_op_spec := {name: {"default": d, "limit": _op_limits[name]} | some name, d in _odp_defaults}

_op_block_not_object := type_name(block) if {
	block := object.get(input, ["nist_800_171", "org_defined"], {})
	not is_object(block)
}

_op_raw(name) := _odp_supplied(name)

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

violations contains msg if {
	t := _op_block_not_object
	msg := sprintf("NIST SP 800-171 organization-defined parameters: input.nist_800_171.org_defined is not an object (got %s); this library's defaults apply", [t])
}

compliance_report := {
	"organization_parameters": organization_parameters,
	"parameter_notices": parameter_notices,
	"family": "03.03 Audit and Accountability",
	"standard": "NIST SP 800-171 Rev 3",
	"total_controls": 8,
	"violations": violations,
	"compliant": compliant,
	"superseded_rev2_checks": {
		"rev2_3.3.2_user_accountability": user_accountability,
		"rev2_3.3.7_time_synchronization": time_synchronization,
	},
	"controls": {
		"03.03.01_logged_events_reviewed": logged_events_reviewed,
		"03.03.02_audit_record_content": audit_record_content,
		"03.03.03_audit_logs_created_retained": audit_logs_created_retained,
		"03.03.04_audit_failure_alerting": audit_failure_alerting,
		"03.03.05_audit_correlation": audit_correlation,
		"03.03.06_audit_reduction_reporting": audit_reduction_reporting,
		"03.03.07_audit_time_stamps": audit_time_stamps,
		"03.03.08_audit_protection": audit_protection,
		"03.03.08_audit_management_limited": audit_management_limited,
	},
}
