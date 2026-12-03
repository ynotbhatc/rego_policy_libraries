# Bad evidence never passes the deprecated CIS M365 sections (identity, purview, sharepoint, fabric, exchange).
# Same rule as tests/test_exchange_validation_bool_facts.rego: a yes/no fact passes only as the boolean that is
# the good answer; the wrong boolean keeps the plain finding; a missing fact is "evidence missing"; any other
# type is "evidence invalid". One all-pass input per section, one json.patch per case, the exact finding asserted.

package cis_m365.bad_input_facts_test

import rego.v1

import data.cis_m365.exchange
import data.cis_m365.fabric
import data.cis_m365.identity
import data.cis_m365.purview
import data.cis_m365.sharepoint

_set(doc, path, value) := json.patch(doc, [{"op": "replace", "path": path, "value": value}])

_del(doc, path) := json.patch(doc, [{"op": "remove", "path": path}])

_types := {"false": "string", "true": "string", "no": "string", 1: "number"}

# ── identity ─────────────────────────────────────────────────────────

identity_pass := {
	"security_defaults_enabled": false,
	"global_admins": [
		{"display_name": "alice", "has_strong_mfa": true},
		{"display_name": "bob", "has_strong_mfa": true},
	],
	"conditional_access_policies": [{"id": "ca-1", "state": "enabled", "grant_controls": {"builtInControls": ["mfa"]}}],
	"pim_available": true,
}

test_identity_all_pass if {
	r := identity.compliance_report with input as identity_pass
	r.compliant
	r.violation_count == 0
}

test_identity_security_defaults_must_be_a_boolean if {
	every value, type in _types {
		vs := identity.violations with input as _set(identity_pass, "/security_defaults_enabled", value)
		vs == {sprintf("CIS 1.1.1: evidence invalid — security_defaults_enabled is not a boolean (got %s)", [type])}
	}
	missing := {"CIS 1.1.1: evidence missing — security_defaults_enabled not collected"}
	missing == identity.violations with input as _del(identity_pass, "/security_defaults_enabled")
	missing == identity.violations with input as _set(identity_pass, "/security_defaults_enabled", null)
}

test_identity_security_defaults_true_keeps_plain_finding if {
	vs := identity.violations with input as _set(identity_pass, "/security_defaults_enabled", true)
	vs == {"CIS 1.1.1: Security Defaults is enabled AND active Conditional Access policies exist; disable Security Defaults to let CA take effect"}
}

test_identity_admin_strong_mfa_must_be_true if {
	plain := "CIS 1.1.3: Global Administrator \"bob\" lacks a strong MFA method"
	{plain} == identity.violations with input as _set(identity_pass, "/global_admins/1/has_strong_mfa", false)
	every value, type in _types {
		vs := identity.violations with input as _set(identity_pass, "/global_admins/1/has_strong_mfa", value)
		vs == {sprintf("%s [evidence invalid: has_strong_mfa is not a boolean (got %s)]", [plain, type])}
	}
	missing := {sprintf("%s [evidence missing: has_strong_mfa not collected]", [plain])}
	missing == identity.violations with input as _del(identity_pass, "/global_admins/1/has_strong_mfa")
	missing == identity.violations with input as _set(identity_pass, "/global_admins/1/has_strong_mfa", null)
}

# an admin entry without a display name, or one that is not an object, used to produce no finding at all
test_identity_admin_without_name_or_shape_is_still_reported if {
	nameless := identity.violations with input as _set(identity_pass, "/global_admins/0", {"has_strong_mfa": false})
	nameless == {"CIS 1.1.3: Global Administrator \"unknown\" lacks a strong MFA method"}
	shapeless := identity.violations with input as _set(identity_pass, "/global_admins/0", "alice")
	shapeless == {"CIS 1.1.3: evidence invalid — a global_admins entry is not an object (got string)"}
}

test_identity_pim_available_must_be_true if {
	plain := "CIS 1.1.5: Privileged Identity Management not detected; eligible-not-assigned roles aren't being used to limit standing privilege"
	{plain} == identity.violations with input as _set(identity_pass, "/pim_available", false)
	every value, type in _types {
		vs := identity.violations with input as _set(identity_pass, "/pim_available", value)
		vs == {sprintf("%s [evidence invalid: pim_available is not a boolean (got %s)]", [plain, type])}
	}
	missing := {sprintf("%s [evidence missing: pim_available not collected]", [plain])}
	missing == identity.violations with input as _del(identity_pass, "/pim_available")
	missing == identity.violations with input as _set(identity_pass, "/pim_available", null)
}

test_identity_report_defined_and_failing_without_evidence if {
	every doc in [{}, {"global_admins": null, "pim_available": null, "security_defaults_enabled": null, "conditional_access_policies": null}] {
		r := identity.compliance_report with input as doc
		r.compliant == false
		"CIS 1.1.1: evidence missing — security_defaults_enabled not collected" in r.violations
		"CIS 1.1.2: evidence missing — global_admins not collected" in r.violations
		"CIS 1.1.5: Privileged Identity Management not detected; eligible-not-assigned roles aren't being used to limit standing privilege [evidence missing: pim_available not collected]" in r.violations
	}
}

# ── purview ──────────────────────────────────────────────────────────

purview_pass := {
	"controls_by_id": {
		"UnifiedAuditLogEnabled": "Implemented",
		"AuditLogRetention": "Implemented",
		"AlertsForMaliciousEmails": "Implemented",
		"DLPPolicy": "Implemented",
		"CustomerKeyEncryption": "Implemented",
		"InsiderRiskPolicy": "Implemented",
	},
	"audit_log_accessible": true,
	"ediscovery_cases_count": 1,
}

test_purview_all_pass if {
	r := purview.compliance_report with input as purview_pass
	r.compliant
	r.violation_count == 0
	count(r.soft_findings) == 0
}

test_purview_audit_log_accessible_must_be_true if {
	plain := "CIS 3.1.1: audit log endpoint not reachable; verify app registration scope and unified audit log state"
	{plain} == purview.violations with input as _set(purview_pass, "/audit_log_accessible", false)
	every value, type in _types {
		vs := purview.violations with input as _set(purview_pass, "/audit_log_accessible", value)
		vs == {sprintf("%s [evidence invalid: audit_log_accessible is not a boolean (got %s)]", [plain, type])}
	}
	missing := {sprintf("%s [evidence missing: audit_log_accessible not collected]", [plain])}
	missing == purview.violations with input as _del(purview_pass, "/audit_log_accessible")
	missing == purview.violations with input as _set(purview_pass, "/audit_log_accessible", null)
}

# the eDiscovery count is a soft finding by the module's own design: it never changes the verdict, and a count
# that is absent or not a number is surfaced there instead of being read as "cases exist"
test_purview_ediscovery_count_is_soft_and_typed if {
	gone := "Purview inactive evidence: evidence missing — ediscovery_cases_count is not a number"
	every doc in [_del(purview_pass, "/ediscovery_cases_count"), _set(purview_pass, "/ediscovery_cases_count", "1"), _set(purview_pass, "/ediscovery_cases_count", null)] {
		r := purview.compliance_report with input as doc
		r.soft_findings == {gone}
		r.compliant
	}
	zero := purview.compliance_report with input as _set(purview_pass, "/ediscovery_cases_count", 0)
	zero.soft_findings == {"Purview inactive evidence: no eDiscovery cases configured; tenant may not be actively using Purview governance"}
}

# ── sharepoint ───────────────────────────────────────────────────────

sharepoint_pass := {
	"controls_by_id": {
		"SharePointLegacyAuthDisabled": "Implemented",
		"SharePointExternalSharing": "Implemented",
		"SharePointGuestSharing": "Implemented",
		"SharePointLinkReauth": "Implemented",
		"SharePointDefaultLinkType": "Implemented",
	},
	"settings_reachable": true,
	"legacy_auth_protocols_enabled": false,
	"sharing_capability": "ExistingExternalUserSharingOnly",
	"default_sharing_link_type": "Internal",
}

# the settings API did not answer: Secure Score alone decides, and the three settings are not required
sharepoint_pass_settings_unreachable := {
	"controls_by_id": sharepoint_pass.controls_by_id,
	"settings_reachable": false,
}

test_sharepoint_all_pass if {
	every doc in [sharepoint_pass, sharepoint_pass_settings_unreachable] {
		r := sharepoint.compliance_report with input as doc
		r.compliant
		r.violation_count == 0
	}
}

test_sharepoint_legacy_auth_must_be_false if {
	{"CIS 6.1.1: legacyAuthProtocolsEnabled=true at the tenant level"} == sharepoint.violations with input as _set(sharepoint_pass, "/legacy_auth_protocols_enabled", true)
	every value, type in _types {
		vs := sharepoint.violations with input as _set(sharepoint_pass, "/legacy_auth_protocols_enabled", value)
		vs == {sprintf("CIS 6.1.1: evidence invalid — legacy_auth_protocols_enabled is not a boolean (got %s)", [type])}
	}
	missing := {"CIS 6.1.1: evidence missing — legacy_auth_protocols_enabled not collected"}
	missing == sharepoint.violations with input as _del(sharepoint_pass, "/legacy_auth_protocols_enabled")
	missing == sharepoint.violations with input as _set(sharepoint_pass, "/legacy_auth_protocols_enabled", null)
}

test_sharepoint_setting_strings_are_required_when_reachable if {
	every field, id in {"sharing_capability": "CIS 6.1.2", "default_sharing_link_type": "CIS 6.4.1"} {
		path := sprintf("/%s", [field])
		missing := {sprintf("%s: evidence missing — %s not collected", [id, field])}
		missing == sharepoint.violations with input as _del(sharepoint_pass, path)
		missing == sharepoint.violations with input as _set(sharepoint_pass, path, null)
		every value in [true, 1, ["Internal"]] {
			vs := sharepoint.violations with input as _set(sharepoint_pass, path, value)
			vs == {sprintf("%s: evidence invalid — %s is not a string (got %s)", [id, field, type_name(value)])}
		}
	}
}

test_sharepoint_settings_reachable_must_be_a_boolean if {
	every value, type in _types {
		vs := sharepoint.violations with input as _set(sharepoint_pass, "/settings_reachable", value)
		vs == {sprintf("6: evidence invalid — settings_reachable is not a boolean (got %s); the tenant settings (6.1.1, 6.1.2, 6.4.1) are checked", [type])}
	}
	missing := {"6: evidence missing — settings_reachable not collected; the tenant settings (6.1.1, 6.1.2, 6.4.1) are checked where present"}
	missing == sharepoint.violations with input as _del(sharepoint_pass, "/settings_reachable")
	missing == sharepoint.violations with input as _set(sharepoint_pass, "/settings_reachable", null)
}

# a settings_reachable that is not the boolean false never switches the settings checks off
test_sharepoint_string_false_does_not_hide_the_settings if {
	doc := json.patch(sharepoint_pass, [
		{"op": "replace", "path": "/settings_reachable", "value": "false"},
		{"op": "replace", "path": "/legacy_auth_protocols_enabled", "value": true},
		{"op": "replace", "path": "/sharing_capability", "value": "ExternalUserAndGuestSharing"},
		{"op": "remove", "path": "/default_sharing_link_type"},
	])
	vs := sharepoint.violations with input as doc
	vs == {
		"6: evidence invalid — settings_reachable is not a boolean (got string); the tenant settings (6.1.1, 6.1.2, 6.4.1) are checked",
		"CIS 6.1.1: legacyAuthProtocolsEnabled=true at the tenant level",
		"CIS 6.1.2: sharingCapability=ExternalUserAndGuestSharing is the most-permissive setting; restrict to ExistingExternalUserSharingOnly or Disabled",
		"CIS 6.4.1: evidence missing — default_sharing_link_type not collected",
	}
}

# settings_reachable not collected: reported once; a present setting is still checked, an absent one is not
# reported a second time
test_sharepoint_settings_without_the_switch_are_still_checked if {
	doc := {"controls_by_id": sharepoint_pass.controls_by_id, "legacy_auth_protocols_enabled": true, "sharing_capability": 7}
	vs := sharepoint.violations with input as doc
	vs == {
		"6: evidence missing — settings_reachable not collected; the tenant settings (6.1.1, 6.1.2, 6.4.1) are checked where present",
		"CIS 6.1.1: legacyAuthProtocolsEnabled=true at the tenant level",
		"CIS 6.1.2: evidence invalid — sharing_capability is not a string (got number)",
	}
}

test_sharepoint_unreachable_settings_are_not_required_but_secure_score_still_decides if {
	doc := _set(sharepoint_pass_settings_unreachable, "/controls_by_id/SharePointLegacyAuthDisabled", "NotImplemented")
	vs := sharepoint.violations with input as doc
	vs == {"CIS 6.1.1: legacy authentication protocols enabled for SharePoint; modern-auth-only policy not enforced"}
}

# ── fabric ───────────────────────────────────────────────────────────

fabric_pass := {
	"controls_by_id": {
		"FabricGuestUserAccess": "Implemented",
		"FabricExternalSharing": "Implemented",
		"FabricServicePrincipalSignIn": "Implemented",
		"FabricPublicInternetAccess": "Implemented",
		"FabricExportDataLimits": "Implemented",
	},
	"controls_evaluable": 5,
}

test_fabric_controls_evaluable_is_required_and_a_number if {
	fabric.compliant with input as fabric_pass
	missing := {"CIS Section 5: evidence missing — controls_evaluable is not a number"}
	missing == fabric.violations with input as _del(fabric_pass, "/controls_evaluable")
	missing == fabric.violations with input as _set(fabric_pass, "/controls_evaluable", null)
	missing == fabric.violations with input as _set(fabric_pass, "/controls_evaluable", "5")
}

# ── exchange ─────────────────────────────────────────────────────────

exchange_pass := {
	"verified_domains": [
		{"id": "example.onmicrosoft.com", "is_default": false, "is_initial": true, "spf_present": true, "dkim_present": false, "dmarc_present": false},
		{"id": "example.com", "is_default": true, "is_initial": false, "spf_present": true, "dkim_present": true, "dmarc_present": true},
	],
	"mailbox_audit_summary": {"sampled": 10, "audit_enabled": 10, "audit_disabled": 0, "evaluable": true},
	"secure_score_controls": [
		{"id": "ExternalSenderTagging", "implementation_status": "Implemented"},
		{"id": "SMTPAuthDisabled", "implementation_status": "Implemented"},
	],
}

# The same tenant with the initial domain listed second: on this input the verdict depends on
# verified_domains[1].is_initial, which is the entry tests/test_exchange_validation.rego base_input holds as a
# customer domain (there the flag changes nothing, because that domain passes on its own records).
exchange_pass_initial_domain_second := {
	"verified_domains": [exchange_pass.verified_domains[1], exchange_pass.verified_domains[0]],
	"mailbox_audit_summary": exchange_pass.mailbox_audit_summary,
	"secure_score_controls": exchange_pass.secure_score_controls,
}

test_exchange_all_pass if {
	every doc in [exchange_pass, exchange_pass_initial_domain_second] {
		r := exchange.compliance_report with input as doc
		r.compliant
		r.violation_count == 0
	}
}

# only the boolean true takes a domain out of scope: without the flag the initial domain is checked like any other
test_exchange_initial_domain_without_the_flag_is_checked if {
	vs := exchange.violations with input as _del(exchange_pass, "/verified_domains/0/is_initial")
	vs == {
		"CIS 4.6.1: domain \"example.onmicrosoft.com\" has no DKIM CNAME selectors; outbound mail can't be cryptographically authenticated",
		"CIS 4.7.1: domain \"example.onmicrosoft.com\" has no DMARC record; recipients have no policy guidance on what to do with failed SPF/DKIM",
	}
}

test_exchange_mailbox_audit_summary_must_be_an_object if {
	every value in [null, "true", false, 1, []] {
		vs := exchange.violations with input as _set(exchange_pass, "/mailbox_audit_summary", value)
		vs == {"CIS 4.1.1: evidence missing — mailbox_audit_summary not collected"}
	}
	vs := exchange.violations with input as _del(exchange_pass, "/mailbox_audit_summary")
	vs == {"CIS 4.1.1: evidence missing — mailbox_audit_summary not collected"}
}

# a count that is absent is not zero
test_exchange_mailbox_audit_numbers_and_flag_are_required if {
	no_disabled := exchange.violations with input as _del(exchange_pass, "/mailbox_audit_summary/audit_disabled")
	no_disabled == {"CIS 4.1.1: evidence missing — mailbox_audit_summary.audit_disabled is not a number"}
	no_sampled := exchange.violations with input as _del(exchange_pass, "/mailbox_audit_summary/sampled")
	no_sampled == {"CIS 4.1.1: evidence missing — mailbox_audit_summary.sampled is not a number"}
	str_sampled := exchange.violations with input as _set(exchange_pass, "/mailbox_audit_summary/sampled", "10")
	str_sampled == {"CIS 4.1.1: evidence missing — mailbox_audit_summary.sampled is not a number"}
	no_flag := exchange.violations with input as _del(exchange_pass, "/mailbox_audit_summary/evaluable")
	no_flag == {
		"CIS 4.1.1: evidence missing — mailbox_audit_summary.evaluable not collected",
		"CIS 4.1.1: mailbox audit state not evaluable via Graph; verify tenant-wide setting via Exchange admin center",
	}
	empty := exchange.violations with input as _set(exchange_pass, "/mailbox_audit_summary", {})
	empty == {
		"CIS 4.1.1: evidence missing — mailbox_audit_summary.evaluable not collected",
		"CIS 4.1.1: evidence missing — mailbox_audit_summary.sampled is not a number",
	}
}
