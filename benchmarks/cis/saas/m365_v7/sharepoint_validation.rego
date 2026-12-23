# CIS Microsoft 365 Foundations Benchmark v7.0.0
# Section 7 -- SharePoint admin center
#
# All 12 of section 7's recommendations are evaluated here, from a single
# tenant object.
#
# DELIBERATE, PERMANENT DEVIATION FROM THE BENCHMARK'S PROCEDURE:
# CIS audits these with Get-SPOTenant, which lives in
# Microsoft.Online.SharePoint.PowerShell -- a Windows-only module that
# cannot be installed in a Linux execution environment (verified absent
# from aac-m365-ee). Facts come from Get-PnPTenant instead, which reads
# the same CSOM tenant properties. Values are equivalent; the tool is not
# the one CIS documents, so the report carries an evidence note for the
# whole section rather than implying the benchmark's own procedure was
# followed.
#
# This also SUPERSEDES the previous Graph-based evaluation of 7.2.1,
# 7.2.6, 7.2.7 and 7.2.11 via /admin/sharepoint/settings. Those reached
# the right answer by a path CIS does not document at all; the tenant
# properties below are at least the same underlying settings CIS reads.
#
# Input contract (aac.m365.m365_sharepoint_ps_facts):
#   input.sharepoint.tenant              - the collected tenant properties
#   input.sharepoint.missing_properties[] - expected properties ABSENT from
#                                           the object (fail closed on these)
#   input.sharepoint.unavailable         - {key: reason}
#
# Tenant properties added 2026-12-07, when every value was checked against the
# benchmark text (Get-SPOTenant / Get-PnPTenant property of the same name):
#   ExternalUserExpireInDays                 7.2.9  (number of days)
#   EmailAttestationReAuthDays               7.2.10 (number of days)
#   SharingAllowedDomainList                 7.2.6  (space-separated string, or a list)
#   WhoCanShareAuthenticatedGuestAllowList   7.2.8  (list of security group ids)
# 7.2.6 and 7.2.8 also read SharingCapability; 7.2.6 reads SharingDomainRestrictionMode.

# METADATA
# title: "CIS Microsoft 365 Foundations Benchmark v7.0.0"
# custom:
#   class: security
#   framework: cis_saas
#   source: cis
#   domains: [saas, m365]
#   coverage:
#     checks: 16
#     cited: 12
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.6.0
package cis_m365_v7.sharepoint

import rego.v1

default compliant := false

# SharingCapability, most to least permissive: ExternalUserAndGuestSharing
# (anyone), ExternalUserSharingOnly (new and existing guests),
# ExistingExternalUserSharingOnly (existing guests), Disabled (only people in
# the organisation). A value outside the accepted set fails, whatever it is.
RESTRICTED_SHARING := {"ExternalUserSharingOnly", "ExistingExternalUserSharingOnly", "Disabled"}

SHARING_OFF := "Disabled"

MAX_GUEST_ACCESS_DAYS := 30

MAX_REAUTHENTICATION_DAYS := 15

default unavailable := {}

unavailable := input.sharepoint.unavailable if is_object(input.sharepoint.unavailable)

# The collector always sends this map ({} when everything was read). Sent as anything else, it may have named any fact, so
# every fact it can name is taken as not collected.
unavailable := {key: sprintf("the list of facts that could not be collected is not an object (got %s)", [type_name(input.sharepoint.unavailable)]) | some key in object.keys(FACT_CONTROLS)} if {
	not is_object(input.sharepoint.unavailable)
}

default collected := false

collected if {
	input.sharepoint.collected == true
}

default tenant := {}

tenant := input.sharepoint.tenant if is_object(input.sharepoint.tenant)

# A control is evaluable only when the collector actually returned the
# property it depends on. A property that PnP did not return is recorded
# by the collector, so a renamed or wrong property name fails closed here
# rather than reading as null and passing.
available(prop) if {
	collected
	not unavailable[prop]
	not unavailable.tenant
	_ := tenant[prop]
}

# ── CIS 7.2.1 -- modern authentication required ──────────────────────
violation contains msg if {
	available("LegacyAuthProtocolsEnabled")
	tenant.LegacyAuthProtocolsEnabled == true
	msg := "CIS 7.2.1: legacy authentication protocols are permitted, so modern authentication is not required for SharePoint applications and clients can bypass Conditional Access"
}

# ── CIS 7.2.2 -- Azure AD B2B integration ────────────────────────────
violation contains msg if {
	available("EnableAzureADB2BIntegration")
	tenant.EnableAzureADB2BIntegration == false
	msg := "CIS 7.2.2: SharePoint and OneDrive integration with Azure AD B2B is not enabled, so external guests are not governed by Entra guest identities"
}

# ── CIS 7.2.3 -- external content sharing ────────────────────────────
violation contains msg if {
	available("SharingCapability")
	is_string(tenant.SharingCapability)
	not tenant.SharingCapability in RESTRICTED_SHARING
	msg := sprintf("CIS 7.2.3: external content sharing is '%s'; the benchmark expects new and existing guests or a less permissive level", [tenant.SharingCapability])
}

# ── CIS 7.2.4 -- OneDrive sharing: only people in the organisation ───
violation contains msg if {
	available("OneDriveSharingCapability")
	is_string(tenant.OneDriveSharingCapability)
	tenant.OneDriveSharingCapability != SHARING_OFF
	msg := sprintf("CIS 7.2.4: OneDrive content sharing is '%s' rather than Disabled (only people in the organization)", [tenant.OneDriveSharingCapability])
}

# ── CIS 7.2.5 -- guests resharing items they do not own ──────────────
violation contains msg if {
	available("PreventExternalUsersFromResharing")
	tenant.PreventExternalUsersFromResharing == false
	msg := "CIS 7.2.5: SharePoint guest users can share items they don't own, so access granted to one external party can be forwarded to another"
}

# the entries of a list property: a list, a string of space- or comma-separated
# entries, or null (nothing set)
_entries(v) := [e | some e in v; is_string(e); trim_space(e) != ""] if is_array(v)

_entries(v) := [e | some e in regex.split(`[\s,;]+`, v); e != ""] if is_string(v)

_entries(v) := [] if v == null

# external sharing is on: SharingCapability was read and is not Disabled
_sharing_on if {
	available("SharingCapability")
	is_string(tenant.SharingCapability)
	tenant.SharingCapability != SHARING_OFF
}

_sharing_off if {
	available("SharingCapability")
	tenant.SharingCapability == SHARING_OFF
}

# ── CIS 7.2.6 -- external sharing limited to an allow list of domains ─
# Met when sharing is off altogether, or the domain restriction mode is
# AllowList and the list names at least one domain.
violation contains msg if {
	_sharing_on
	available("SharingDomainRestrictionMode")
	is_string(tenant.SharingDomainRestrictionMode)
	tenant.SharingDomainRestrictionMode != "AllowList"
	msg := sprintf("CIS 7.2.6: SharePoint external sharing is not limited to allowed domains -- SharingDomainRestrictionMode is '%s' rather than AllowList", [tenant.SharingDomainRestrictionMode])
}

violation contains msg if {
	_sharing_on
	available("SharingDomainRestrictionMode")
	tenant.SharingDomainRestrictionMode == "AllowList"
	available("SharingAllowedDomainList")
	count(_entries(tenant.SharingAllowedDomainList)) == 0
	msg := "CIS 7.2.6: SharePoint external sharing is set to an allow list of domains but the list is empty"
}

# ── CIS 7.2.7 -- default link type: specific people or the organisation ─
violation contains msg if {
	available("DefaultSharingLinkType")
	is_string(tenant.DefaultSharingLinkType)
	not tenant.DefaultSharingLinkType in {"Direct", "Internal"}
	msg := sprintf("CIS 7.2.7: the default sharing link type in SharePoint and OneDrive is '%s' rather than Direct (specific people) or Internal (the organization)", [tenant.DefaultSharingLinkType])
}

# ── CIS 7.2.8 -- sharing restricted by security group ────────────────
# Met when sharing is off altogether, or at least one security group is named
# as allowed to share with authenticated guests. An empty or null list means
# every user may share.
violation contains msg if {
	_sharing_on
	available("WhoCanShareAuthenticatedGuestAllowList")
	count(_entries(tenant.WhoCanShareAuthenticatedGuestAllowList)) == 0
	msg := "CIS 7.2.8: external sharing is not restricted by security group -- no group is named in WhoCanShareAuthenticatedGuestAllowList, so any user may share externally"
}

# ── CIS 7.2.9 -- guest access expiry: required, at 30 days ───────────
violation contains msg if {
	available("ExternalUserExpirationRequired")
	tenant.ExternalUserExpirationRequired == false
	msg := "CIS 7.2.9: guest access to a site or OneDrive does not expire automatically, so external access persists indefinitely after a project ends"
}

violation contains msg if {
	available("ExternalUserExpirationRequired")
	tenant.ExternalUserExpirationRequired == true
	available("ExternalUserExpireInDays")
	_days_out_of_range(tenant.ExternalUserExpireInDays, MAX_GUEST_ACCESS_DAYS)
	msg := sprintf("CIS 7.2.9: guest access to a site or OneDrive expires after %v days; the benchmark expects %d days", [tenant.ExternalUserExpireInDays, MAX_GUEST_ACCESS_DAYS])
}

# a number of days that is above the limit, or below 1 (not an expiry at all)
_days_out_of_range(n, limit) if {
	is_number(n)
	n > limit
}

_days_out_of_range(n, _) if {
	is_number(n)
	n < 1
}

# ── CIS 7.2.10 -- reauthentication with verification code: 15 days or less ─
violation contains msg if {
	available("EmailAttestationRequired")
	tenant.EmailAttestationRequired == false
	msg := "CIS 7.2.10: reauthentication with a verification code is not restricted, so an external recipient's link stays valid without re-proving control of the mailbox"
}

violation contains msg if {
	available("EmailAttestationRequired")
	tenant.EmailAttestationRequired == true
	available("EmailAttestationReAuthDays")
	_days_out_of_range(tenant.EmailAttestationReAuthDays, MAX_REAUTHENTICATION_DAYS)
	msg := sprintf("CIS 7.2.10: people who use a verification code reauthenticate after %v days; the benchmark expects %d days or less", [tenant.EmailAttestationReAuthDays, MAX_REAUTHENTICATION_DAYS])
}

# ── CIS 7.2.11 -- default sharing link permission: View ──────────────
violation contains msg if {
	available("DefaultLinkPermission")
	is_string(tenant.DefaultLinkPermission)
	tenant.DefaultLinkPermission != "View"
	msg := sprintf("CIS 7.2.11: the SharePoint default sharing link permission is '%s' rather than View; a default of View limits accidental modification by recipients", [tenant.DefaultLinkPermission])
}

# ── CIS 7.3.1 -- infected file download ──────────────────────────────
violation contains msg if {
	available("DisallowInfectedFileDownload")
	tenant.DisallowInfectedFileDownload == false
	msg := "CIS 7.3.1: Office 365 SharePoint infected files are not disallowed for download, so a file Defender has flagged can still be retrieved"
}

compliant if {
	collected
	count(violation) == 0
}

compliance_report := {
	"benchmark": "CIS Microsoft 365 Foundations Benchmark",
	"benchmark_version": "7.0.0",
	"section": "7",
	"name": "SharePoint admin center",
	"section_total_controls": 12,
	"controls_evaluated": 12,
	"controls": [
		"7.2.1", "7.2.2", "7.2.3", "7.2.4", "7.2.5", "7.2.6",
		"7.2.7", "7.2.8", "7.2.9", "7.2.10", "7.2.11", "7.3.1",
	],
	"facts_present": collected,
	"unavailable_facts": unavailable,
	"evidence_strength": {"section": "collected with Get-PnPTenant, not the Get-SPOTenant the benchmark documents -- Microsoft.Online.SharePoint.PowerShell is Windows-only and cannot run in a Linux execution environment. The same CSOM tenant properties are read."},
	"violations": violation,
	"violation_count": count(violation),
	"compliant": compliant,
}

# ── Per-control results ──────────────────────────────────────────────
# `decidable` holds the controls of this section whose facts were all
# collected; CONTROL_EVIDENCE names the input paths each one reads ("[]"
# = every element of a list). The main report marks a control that is not
# decidable "evidence_missing" even where no violation above names it: an
# absent fact must never read as a pass. Each gate restates the condition
# of its rule above; change them together.
# every tenant property a control reads
SHAREPOINT_CONTROL_PROPERTIES := {
	"7.2.1": ["LegacyAuthProtocolsEnabled"],
	"7.2.2": ["EnableAzureADB2BIntegration"],
	"7.2.3": ["SharingCapability"],
	"7.2.4": ["OneDriveSharingCapability"],
	"7.2.5": ["PreventExternalUsersFromResharing"],
	"7.2.6": ["SharingAllowedDomainList", "SharingCapability", "SharingDomainRestrictionMode"],
	"7.2.7": ["DefaultSharingLinkType"],
	"7.2.8": ["SharingCapability", "WhoCanShareAuthenticatedGuestAllowList"],
	"7.2.9": ["ExternalUserExpirationRequired", "ExternalUserExpireInDays"],
	"7.2.10": ["EmailAttestationReAuthDays", "EmailAttestationRequired"],
	"7.2.11": ["DefaultLinkPermission"],
	"7.3.1": ["DisallowInfectedFileDownload"],
}

CONTROL_EVIDENCE := {id: paths |
	some id, props in SHAREPOINT_CONTROL_PROPERTIES
	paths := [concat(".", ["sharepoint", "tenant", prop]) | some prop in props]
}

# the tenant properties that are enum strings; the others are booleans. A value
# of the wrong type (an enum sent as a number, a null) is not read.
STRING_PROPERTIES := {"SharingCapability", "OneDriveSharingCapability", "DefaultSharingLinkType", "SharingDomainRestrictionMode", "DefaultLinkPermission"}

_typed(v, prop) if {
	prop in STRING_PROPERTIES
	is_string(v)
}

_typed(v, prop) if {
	not prop in STRING_PROPERTIES
	is_boolean(v)
}

# the controls decided by one property: the rule's own gate (the property was
# returned and not reported unavailable), with its type
decidable contains id if {
	some id, props in SHAREPOINT_CONTROL_PROPERTIES
	count(props) == 1
	prop := props[0]
	available(prop)
	_typed(tenant[prop], prop)
}

# 7.2.6: sharing off decides it; otherwise the mode, and for AllowList the list
decidable contains "7.2.6" if _sharing_off

decidable contains "7.2.6" if {
	_sharing_on
	available("SharingDomainRestrictionMode")
	is_string(tenant.SharingDomainRestrictionMode)
	tenant.SharingDomainRestrictionMode != "AllowList"
}

decidable contains "7.2.6" if {
	_sharing_on
	available("SharingDomainRestrictionMode")
	tenant.SharingDomainRestrictionMode == "AllowList"
	available("SharingAllowedDomainList")
	is_array(_entries(tenant.SharingAllowedDomainList))
}

# 7.2.8: sharing off decides it; otherwise the group list (null is an empty list)
decidable contains "7.2.8" if _sharing_off

decidable contains "7.2.8" if {
	_sharing_on
	available("WhoCanShareAuthenticatedGuestAllowList")
	is_array(_entries(tenant.WhoCanShareAuthenticatedGuestAllowList))
}

# 7.2.9 / 7.2.10: switched off is a decided failure; switched on, the number of
# days must be a number
DAY_LIMITED := {
	"7.2.9": ["ExternalUserExpirationRequired", "ExternalUserExpireInDays"],
	"7.2.10": ["EmailAttestationRequired", "EmailAttestationReAuthDays"],
}

decidable contains id if {
	some id, props in DAY_LIMITED
	available(props[0])
	tenant[props[0]] == false
}

decidable contains id if {
	some id, props in DAY_LIMITED
	available(props[0])
	tenant[props[0]] == true
	available(props[1])
	is_number(tenant[props[1]])
}

# ── Evidence gaps, reported by control id ─────────────────────────────
# A gap names every control it blocks (SharingCapability blocks 7.2.3, 7.2.6
# and 7.2.8), so the per-control results and an exporter reading the ids agree on
# what was not evaluated. An unavailable key that is neither "tenant" nor a
# property read here is reported on its own, attributed to no control.
FACT_CONTROLS := object.union(
	{prop: ids |
		some _, props in SHAREPOINT_CONTROL_PROPERTIES
		some prop in props
		ids := _natural_sort({id | some id, ps in SHAREPOINT_CONTROL_PROPERTIES; prop in ps})
	},
	{"tenant": _section_controls},
)

_section_controls := _natural_sort(object.keys(CONTROL_EVIDENCE))

# ids in benchmark order (7.2.2 before 7.2.10)
_natural_sort(ids) := [pair[1] | some pair in sort([[key, id] |
	some id in ids
	parts := split(id, ".")
	key := concat(".", [sprintf("%03d", [to_number(x)]) | some x in parts])
])]

_gap(ids, why) := sprintf("CIS %s: evidence missing -- %s (this is not a pass)", [concat("/", ids), why])

_source_gaps contains [_section_controls, "SharePoint tenant facts were not collected (sharepoint.collected is not true)"] if not collected

_source_gaps contains [FACT_CONTROLS[key], sprintf("sharepoint.unavailable.%s: %v", [key, reason])] if {
	collected
	some key, reason in unavailable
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
	some key, reason in unavailable
	not FACT_CONTROLS[key]
	msg := sprintf("M365 section 7 (SharePoint): unrecognised unavailable key '%s' (%v) -- this module reads no property of that name, so it is attributed to no control (this is not a pass)", [key, reason])
}

_evidence_gaps contains _gap([id], why) if {
	some id, paths in CONTROL_EVIDENCE
	not id in decidable
	not id in _gap_ids
	why := sprintf("%s not collected or not of the expected type", [concat(", ", paths)])
}

violation contains msg if some msg in _evidence_gaps
