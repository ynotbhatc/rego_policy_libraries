# CIS Microsoft 365 Foundations Benchmark — Section 6 (SharePoint Online)
#
# Evaluates the facts emitted by aac.m365.m365_sharepoint_facts.
# Uses Secure Score as the primary surface, with /admin/sharepoint/
# settings as a richer secondary source where reachable (beta API).

# METADATA
# title: "CIS Microsoft 365 Foundations Benchmark — Section 6 (SharePoint Online) (deprecated: ids are not the benchmark's)"
# custom:
#   deprecated: true
#   superseded_by: cis_m365_v7.main
#   class: security
#   framework: cis_saas
#   source: cis
#   domains: [saas, m365]
#   coverage:
#     checks: 18
#     cited: 6
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package cis_m365.sharepoint

# DEPRECATED (validation 2026-12-25, decision 3): the control ids and titles in this module are the module's own and
# do not follow the published benchmark, so they cannot be matched to it. Kept, unchanged in its ids, so that
# existing callers keep working. Replacement: benchmarks/cis/saas/m365_v7/ (CIS Microsoft 365 Foundations Benchmark v7.0.0).
# Still called from the compliance repo (examples, docs or deployment), so it stays in the OSCAL export for now.

import rego.v1

default compliant := false

control_implemented(control_id) if {
	input.controls_by_id[control_id] == "Implemented"
}

# The /admin/sharepoint/settings facts. settings_reachable says whether the beta API answered. Only the boolean
# false leaves the three settings checks out (Secure Score still decides each control). The boolean true, and a
# value of any other type, require the three settings; a value that is not a boolean is reported and is never
# read as "not reachable". When settings_reachable was not collected that is reported once, and the settings
# that are present are still checked.
default _settings_in_scope := true

_settings_in_scope := false if input.settings_reachable == false

default _settings_required := false

_settings_required if {
	input.settings_reachable != null
	input.settings_reachable != false
}

default _settings_reachable_collected := false

_settings_reachable_collected if input.settings_reachable != null

violations contains "6: evidence missing — settings_reachable not collected; the tenant settings (6.1.1, 6.1.2, 6.4.1) are checked where present" if {
	not _settings_reachable_collected
}

violations contains msg if {
	_settings_reachable_collected
	not is_boolean(input.settings_reachable)
	msg := sprintf("6: evidence invalid — settings_reachable is not a boolean (got %s); the tenant settings (6.1.1, 6.1.2, 6.4.1) are checked", [type_name(input.settings_reachable)])
}

# why a required setting did not count
_setting_problem(field, kind) := sprintf("evidence invalid — %s is not a %s (got %s)", [field, kind, type_name(v)]) if {
	v := object.get(input, field, null)
	v != null
} else := sprintf("evidence missing — %s not collected", [field])

# 6.1.1 — legacy auth disabled
violation_6_1_1 contains msg if {
	not control_implemented("SharePointLegacyAuthDisabled")
	msg := "CIS 6.1.1: legacy authentication protocols enabled for SharePoint; modern-auth-only policy not enforced"
}

# Secondary check from /admin/sharepoint/settings (richer signal)
violation_6_1_1 contains msg if {
	_settings_in_scope
	input.legacy_auth_protocols_enabled == true
	msg := "CIS 6.1.1: legacyAuthProtocolsEnabled=true at the tenant level"
}

# only the boolean false passes
violation_6_1_1 contains msg if {
	_settings_required
	not is_boolean(object.get(input, "legacy_auth_protocols_enabled", null))
	msg := sprintf("CIS 6.1.1: %s", [_setting_problem("legacy_auth_protocols_enabled", "boolean")])
}

# present with another type is reported whether or not the settings are required
violation_6_1_1 contains msg if {
	_settings_in_scope
	not _settings_required
	v := input.legacy_auth_protocols_enabled
	v != null
	not is_boolean(v)
	msg := sprintf("CIS 6.1.1: %s", [_setting_problem("legacy_auth_protocols_enabled", "boolean")])
}

# 6.1.2 — external sharing scope
violation_6_1_2 contains msg if {
	not control_implemented("SharePointExternalSharing")
	msg := "CIS 6.1.2: external sharing not restricted; default is most-permissive"
}

# Stricter check: sharingCapability should be "ExternalUserAndGuestSharing"
# or stricter (NOT "ExistingExternalUserSharingOnly" alone, NOT
# "Disabled" unless that's the goal).
violation_6_1_2 contains msg if {
	_settings_required
	not is_string(object.get(input, "sharing_capability", null))
	msg := sprintf("CIS 6.1.2: %s", [_setting_problem("sharing_capability", "string")])
}

violation_6_1_2 contains msg if {
	_settings_in_scope
	not _settings_required
	v := input.sharing_capability
	v != null
	not is_string(v)
	msg := sprintf("CIS 6.1.2: %s", [_setting_problem("sharing_capability", "string")])
}

violation_6_1_2 contains msg if {
	_settings_in_scope
	input.sharing_capability == "ExternalUserAndGuestSharing"
	msg := "CIS 6.1.2: sharingCapability=ExternalUserAndGuestSharing is the most-permissive setting; restrict to ExistingExternalUserSharingOnly or Disabled"
}

# 6.2.1 — guest reshare
violation_6_2_1 contains msg if {
	not control_implemented("SharePointGuestSharing")
	msg := "CIS 6.2.1: guest users not restricted from resharing"
}

# 6.3.1 — re-auth for shared links
violation_6_3_1 contains msg if {
	not control_implemented("SharePointLinkReauth")
	msg := "CIS 6.3.1: re-authentication for shared links not enforced"
}

# 6.4.1 — default link type not anyone
violation_6_4_1 contains msg if {
	not control_implemented("SharePointDefaultLinkType")
	msg := "CIS 6.4.1: default shared link type isn't 'specific people' or 'organization-only'"
}

# Stricter check from settings
violation_6_4_1 contains msg if {
	_settings_required
	not is_string(object.get(input, "default_sharing_link_type", null))
	msg := sprintf("CIS 6.4.1: %s", [_setting_problem("default_sharing_link_type", "string")])
}

violation_6_4_1 contains msg if {
	_settings_in_scope
	not _settings_required
	v := input.default_sharing_link_type
	v != null
	not is_string(v)
	msg := sprintf("CIS 6.4.1: %s", [_setting_problem("default_sharing_link_type", "string")])
}

violation_6_4_1 contains msg if {
	_settings_in_scope
	input.default_sharing_link_type == "AnonymousAccess"
	msg := "CIS 6.4.1: defaultSharingLinkType=AnonymousAccess; new links create world-readable URLs by default"
}

violations contains v if some v in violation_6_1_1
violations contains v if some v in violation_6_1_2
violations contains v if some v in violation_6_2_1
violations contains v if some v in violation_6_3_1
violations contains v if some v in violation_6_4_1

compliant if count(violations) == 0

compliance_report := {
	"section": "6",
	"name": "Microsoft SharePoint",
	"controls_evaluated": 5,
	"violations": violations,
	"violation_count": count(violations),
	"compliant": compliant,
}
