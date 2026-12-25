# CIS Microsoft 365 Foundations Benchmark v7.0.0
# Section 3 -- Microsoft Purview
#
# Input contract (from the aac.m365 collection):
#   input.purview.audit_log_accessible - bool; a directoryAudits probe
#                                        returned at least one record
#
# DLP and sensitivity-label controls come from Security & Compliance
# PowerShell (aac.m365.m365_purview_ps_facts) -- a DIFFERENT endpoint from
# Exchange Online PowerShell despite shipping in the same module.
#
# NOT EVALUATED: 3.4 (Insider Risk Management) and 3.5 (Communication
# Compliance) are empty subsection headers in v7.0.0 with no
# recommendations under them, so there is nothing to evaluate.
#
# Input contract (aac.m365.m365_purview_ps_facts):
#   input.purview_ps.dlp_policies[]   - {Name, Mode, Enabled, Workload,
#                                        TeamsLocation, ...}
#   input.purview_ps.label_policies[] - {Name, Mode, Enabled, Labels}
#   input.purview_ps.unavailable      - {key: reason}
#
# Fields added 2026-12-07, when every value was checked against the benchmark text:
#   input.purview.unified_audit_log_ingestion_enabled - bool; Get-AdminAuditLogConfig
#       UnifiedAuditLogIngestionEnabled (Exchange Online PowerShell), the value 3.1.1 audits
#   input.purview_ps.dlp_policies[].ExchangeLocation, .SharePointLocation, .OneDriveLocation
#       (Get-DlpCompliancePolicy; a list, or null when the location is not used), read by 3.2.1
#   input.purview_ps.dlp_policies[].EnforcementPlanes, .LocationInclusions
#       (Get-DlpCompliancePolicy), read by 3.2.3
#   input.purview_ps.label_policies[].Type (Get-LabelPolicy), read by 3.3.1

# METADATA
# title: "CIS Microsoft 365 Foundations Benchmark v7.0.0"
# custom:
#   class: security
#   framework: cis_saas
#   source: cis
#   domains: [saas, m365]
#   coverage:
#     checks: 7
#     cited: 5
#     density: section
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.6.0
package cis_m365_v7.purview

import rego.v1

default compliant := false

# Every rule below compares a field only when it has the type the rule expects
# and iterates a list only when it is a list; a missing field or a wrong shape
# leaves the control out of `decidable`, and the evidence rules at the end of
# the file report it by id. It is never read as a pass or as a failure.

default facts_present := false

facts_present if {
	is_boolean(input.purview.audit_log_accessible)
}

# CIS 3.1.1 -- audit log search enabled. The benchmark reads
# UnifiedAuditLogIngestionEnabled from Get-AdminAuditLogConfig; that flag
# decides the control. The directoryAudits probe is a different log (Entra's)
# and cannot establish that the unified audit log is ingesting, so on its own
# it is not evidence of a pass; a probe that returned nothing is still reported.
violation contains msg if {
	input.purview.unified_audit_log_ingestion_enabled == false
	msg := "CIS 3.1.1: audit log search is not enabled (UnifiedAuditLogIngestionEnabled is False), so tenant activity is not recorded for investigation"
}

# Reported when the ingestion flag has not already failed the control: with the flag False the line above says
# why, and a second line for the same control adds nothing.
violation contains msg if {
	input.purview.audit_log_accessible == false
	not input.purview.unified_audit_log_ingestion_enabled == false
	msg := "CIS 3.1.1: unified audit log search returned no records -- audit logging is not enabled, so tenant activity is not retained for investigation"
}

default ps_unavailable := {}

ps_unavailable := input.purview_ps.unavailable if is_object(input.purview_ps.unavailable)

# The collector always sends this map ({} when everything was read). Sent as anything else, it may have named any fact, so
# every fact it can name is taken as not collected.
ps_unavailable := {key: sprintf("the list of facts that could not be collected is not an object (got %s)", [type_name(input.purview_ps.unavailable)]) | some key in object.keys(FACT_CONTROLS)} if {
	not is_object(input.purview_ps.unavailable)
}

default ps_collected := false

ps_collected if {
	input.purview_ps.collected == true
}

ps_available(key) if {
	ps_collected
	not ps_unavailable[key]
}

_ps_list(key) := input.purview_ps[key] if {
	ps_available(key)
	is_array(input.purview_ps[key])
}

dlp_policies := _ps_list("dlp_policies")

label_policies := _ps_list("label_policies")

# A DLP policy enforces when it is enabled and its Mode is Enable. The test
# modes report matches without preventing anything and Disable does nothing.
enforcing(p) if {
	p.Enabled == true
	p.Mode == "Enable"
}

_dlp_readable(p) if {
	is_boolean(p.Enabled)
	is_string(p.Mode)
}

# a location or inclusion property: a list; null is "not used". Absent is not read.
_location(p, field) := p[field] if is_array(p[field])

_location(p, field) := [] if object.get(p, field, false) == null

# the list names every account ("All"), as a string or as an object carrying it
_includes_all(entries) if {
	some e in entries
	_is_all(e)
}

_is_all(e) if e == "All"

_is_all(e) if e.Name == "All"

_is_all(e) if e.DisplayName == "All"

DLP_LOCATIONS := ["ExchangeLocation", "SharePointLocation", "OneDriveLocation", "TeamsLocation"]

_has_location(p) if {
	some field in DLP_LOCATIONS
	count(_location(p, field)) > 0
}

# CIS 3.2.1: a DLP policy that is enforcing, with at least one of the four locations defined
_protects_a_location(p) if {
	enforcing(p)
	_has_location(p)
}

# CIS 3.2.2: enforcing, for all Teams accounts
_covers_teams(p) if {
	enforcing(p)
	_includes_all(_location(p, "TeamsLocation"))
}

# EnforcementPlanes: one string or a list of strings
_planes(p) := [p.EnforcementPlanes] if is_string(p.EnforcementPlanes)

_planes(p) := [e | some e in p.EnforcementPlanes; is_string(e)] if is_array(p.EnforcementPlanes)

_planes(p) := [] if object.get(p, "EnforcementPlanes", false) == null

_copilot_policy(p) if {
	some e in _planes(p)
	contains(lower(e), "copilotexperiences")
}

# CIS 3.2.3: enforcing, on the Copilot enforcement plane, for all accounts
_covers_copilot(p) if {
	enforcing(p)
	_copilot_policy(p)
	_includes_all(_location(p, "LocationInclusions"))
}

# a control that asks for SOME qualifying policy fails only when every policy
# could be read and none qualifies
_dlp_all_readable(control) if {
	every p in dlp_policies {
		_dlp_readable(p)
		_dlp_decidable(p, control)
	}
}

# a policy that does not enforce cannot meet any of the three, whatever it covers
_dlp_decidable(p, _) if not enforcing(p)

_dlp_decidable(p, control) if {
	enforcing(p)
	_dlp_fields_readable(p, control)
}

_dlp_fields_readable(p, "3.2.1") if {
	every field in DLP_LOCATIONS {
		is_array(_location(p, field))
	}
}

_dlp_fields_readable(p, "3.2.2") if is_array(_location(p, "TeamsLocation"))

# a policy that is not on the Copilot plane needs no inclusions to be ruled out
_dlp_fields_readable(p, "3.2.3") if {
	is_array(_planes(p))
	not _copilot_policy(p)
}

_dlp_fields_readable(p, "3.2.3") if {
	_copilot_policy(p)
	is_array(_location(p, "LocationInclusions"))
}

violation contains msg if {
	_dlp_all_readable("3.2.1")
	count([p | some p in dlp_policies; _protects_a_location(p)]) == 0
	msg := "CIS 3.2.1: no DLP policy is in Mode Enable with an Exchange, SharePoint, OneDrive or Teams location -- a policy in a test mode reports matches but does not prevent the data loss it detects"
}

violation contains msg if {
	_dlp_all_readable("3.2.2")
	count([p | some p in dlp_policies; _covers_teams(p)]) == 0
	msg := "CIS 3.2.2: no DLP policy in Mode Enable covers all Microsoft Teams accounts, so sensitive content shared in chats and channels is not inspected"
}

violation contains msg if {
	_dlp_all_readable("3.2.3")
	count([p | some p in dlp_policies; _covers_copilot(p)]) == 0
	msg := "CIS 3.2.3: no DLP policy in Mode Enable covers Copilot interactions for all accounts, so content Copilot can surface is not covered by data loss prevention"
}

# CIS 3.3.1 -- a published sensitivity label policy (Type PublishedSensitivityLabel)
PUBLISHED_LABEL_POLICY := "PublishedSensitivityLabel"

_published_label_policy(p) if {
	p.Enabled == true
	p.Type == PUBLISHED_LABEL_POLICY
}

_labels_readable if {
	every p in label_policies {
		is_boolean(p.Enabled)
		is_string(p.Type)
	}
}

violation contains msg if {
	_labels_readable
	count([p | some p in label_policies; _published_label_policy(p)]) == 0
	msg := "CIS 3.3.1: no Information Protection sensitivity label policy is published, so users have no labels to classify content with"
}

compliant if {
	facts_present
	count(violation) == 0
}

compliance_report := {
	"benchmark": "CIS Microsoft 365 Foundations Benchmark",
	"benchmark_version": "7.0.0",
	"section": "3",
	"name": "Microsoft Purview",
	"section_total_controls": 5,
	"controls_evaluated": 5,
	"controls": ["3.1.1", "3.2.1", "3.2.2", "3.2.3", "3.3.1"],
	"facts_present": facts_present,
	"violations": violation,
	"violation_count": count(violation),
	"compliant": compliant,
}

# ── Per-control results ──────────────────────────────────────────────
# `decidable` holds the controls of this section whose facts were all
# collected; CONTROL_EVIDENCE names the input paths each one reads ("[]"
# = every element of a list). A control that is not decidable is reported
# by id as evidence missing (rules at the end of the file) and the main
# report marks it "evidence_missing": an absent fact must never read as a
# pass. Each gate restates the condition of its rule above; change them
# together.
CONTROL_EVIDENCE := {
	"3.1.1": ["purview.audit_log_accessible", "purview.unified_audit_log_ingestion_enabled"],
	"3.2.1": array.concat(["purview_ps.dlp_policies[].Enabled", "purview_ps.dlp_policies[].Mode"], [concat("", ["purview_ps.dlp_policies[].", f]) | some f in DLP_LOCATIONS]),
	"3.2.2": ["purview_ps.dlp_policies[].Enabled", "purview_ps.dlp_policies[].Mode", "purview_ps.dlp_policies[].TeamsLocation"],
	"3.2.3": ["purview_ps.dlp_policies[].Enabled", "purview_ps.dlp_policies[].EnforcementPlanes", "purview_ps.dlp_policies[].LocationInclusions", "purview_ps.dlp_policies[].Mode"],
	"3.3.1": ["purview_ps.label_policies[].Enabled", "purview_ps.label_policies[].Type"],
}

# the ingestion flag decides 3.1.1; the probe alone does not, but it is part of
# the collected evidence and must be readable too
decidable contains "3.1.1" if {
	facts_present
	is_boolean(input.purview.unified_audit_log_ingestion_enabled)
}

# some qualifying policy decides on its own; otherwise every policy must be readable
decidable contains "3.2.1" if {
	some p in dlp_policies
	_protects_a_location(p)
}

decidable contains "3.2.1" if _dlp_all_readable("3.2.1")

decidable contains "3.2.2" if {
	some p in dlp_policies
	_covers_teams(p)
}

decidable contains "3.2.2" if _dlp_all_readable("3.2.2")

decidable contains "3.2.3" if {
	some p in dlp_policies
	_covers_copilot(p)
}

decidable contains "3.2.3" if _dlp_all_readable("3.2.3")

decidable contains "3.3.1" if {
	some p in label_policies
	_published_label_policy(p)
}

decidable contains "3.3.1" if _labels_readable

# ── Evidence gaps, reported by control id ─────────────────────────────
# A gap names every control it blocks, so the per-control results and an
# exporter reading the ids agree on what was not evaluated. A key this module
# does not know is reported on its own, attributed to no control.
FACT_CONTROLS := {
	"dlp_policies": ["3.2.1", "3.2.2", "3.2.3"],
	"label_policies": ["3.3.1"],
}

PS_CONTROLS := ["3.2.1", "3.2.2", "3.2.3", "3.3.1"]

_gap(ids, why) := sprintf("CIS %s: evidence missing -- %s (this is not a pass)", [concat("/", ids), why])

_source_gaps contains [PS_CONTROLS, "Purview DLP and label facts were not collected (purview_ps.collected is not true)"] if not ps_collected

_source_gaps contains [FACT_CONTROLS[key], sprintf("purview_ps.unavailable.%s: %v", [key, reason])] if {
	ps_collected
	some key, reason in ps_unavailable
}

_gap_ids contains id if {
	some g in _source_gaps
	some id in g[0]
}

# a source gap names each control it leaves undecided in a message of its own, so the
# violation count is never smaller than the number of controls that are not a pass
_evidence_gaps contains _gap([id], concat("; ", sort(whys))) if {
	some id in _gap_ids
	not id in decidable
	whys := {g[1] | some g in _source_gaps; id in g[0]}
}

_evidence_gaps contains msg if {
	some key, reason in ps_unavailable
	not FACT_CONTROLS[key]
	msg := sprintf("M365 section 3 (Purview): unrecognised unavailable key '%s' (%v) -- this module reads no fact of that name, so it is attributed to no control (this is not a pass)", [key, reason])
}

_evidence_gaps contains _gap([id], why) if {
	some id, paths in CONTROL_EVIDENCE
	not id in decidable
	not id in _gap_ids
	why := sprintf("%s not collected or not of the expected type", [concat(", ", paths)])
}

violation contains msg if some msg in _evidence_gaps
