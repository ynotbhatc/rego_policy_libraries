# CIS Microsoft 365 Foundations Benchmark — Section 1 (Microsoft Entra)
#
# Evaluates the facts emitted by aac.m365.m365_identity_facts.
#
# Input shape:
#   {
#     "security_defaults_enabled": bool,
#     "global_admins": [
#       {"id": "...", "display_name": "...", "has_strong_mfa": bool, "mfa_methods": [...]}
#     ],
#     "conditional_access_policies": [
#       {"id": "...", "display_name": "...", "state": "enabled|...|disabled",
#        "conditions": {...}, "grant_controls": {...}}
#     ],
#     "user_mfa_methods": [...],
#     "pim_role_assignments": [...],
#     "pim_available": bool
#   }

# METADATA
# title: "CIS Microsoft 365 Foundations Benchmark — Section 1 (Microsoft Entra) (deprecated: ids are not the benchmark's)"
# custom:
#   deprecated: true
#   superseded_by: cis_m365_v7.main
#   class: security
#   framework: cis_saas
#   source: cis
#   domains: [saas, m365]
#   coverage:
#     checks: 16
#     cited: 5
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package cis_m365.identity

# DEPRECATED (validation 2026-12-25, decision 3): the control ids and titles in this module are the module's own and
# do not follow the published benchmark, so they cannot be matched to it. Kept, unchanged in its ids, so that
# existing callers keep working. Replacement: benchmarks/cis/saas/m365_v7/ (CIS Microsoft 365 Foundations Benchmark v7.0.0).
# Still called from the compliance repo (examples, docs or deployment), so it stays in the OSCAL export for now.

import rego.v1

default compliant := false

# Yes/no facts: only the boolean true passes (or the boolean false where false is the good answer). Boolean
# false keeps the plain finding; a missing or non-boolean value says why it did not count (same rule as
# exchange_validation.rego).
_bool_problem(obj, field) := "" if {
	obj[field] == false
} else := sprintf(" [evidence invalid: %s is not a boolean (got %s)]", [field, type_name(obj[field])]) if {
	obj[field] != null
} else := sprintf(" [evidence missing: %s not collected]", [field])

default _pim_collected := false

_pim_collected if input.pim_available != null

_pim_problem := "" if {
	input.pim_available == false
} else := sprintf(" [evidence invalid: pim_available is not a boolean (got %s)]", [type_name(input.pim_available)]) if {
	_pim_collected
} else := " [evidence missing: pim_available not collected]"

default _security_defaults_collected := false

_security_defaults_collected if input.security_defaults_enabled != null

# ── 1.1.1 — Security Defaults disabled when Conditional Access in use ──
#
# CIS prefers Conditional Access over Security Defaults for any tenant
# with the Entra P1+ licensing required for CA. If SD is on AND no CA
# policies exist, that's actually fine; if BOTH are on, the SD layer
# can mask CA effectiveness — flag it.

has_active_ca_policies if {
	some p in input.conditional_access_policies
	p.state == "enabled"
}

violation_1_1_1 contains msg if {
	input.security_defaults_enabled == true
	has_active_ca_policies
	msg := "CIS 1.1.1: Security Defaults is enabled AND active Conditional Access policies exist; disable Security Defaults to let CA take effect"
}

# security_defaults_enabled is read as a boolean: the string "true" is not "disabled"
violation_1_1_1 contains msg if {
	not _security_defaults_collected
	msg := "CIS 1.1.1: evidence missing — security_defaults_enabled not collected"
}

violation_1_1_1 contains msg if {
	_security_defaults_collected
	not is_boolean(input.security_defaults_enabled)
	msg := sprintf("CIS 1.1.1: evidence invalid — security_defaults_enabled is not a boolean (got %s)", [type_name(input.security_defaults_enabled)])
}

# ── 1.1.2 — Two-to-four Global Administrators designated ────────────────

violation_1_1_2 contains msg if {
	not is_array(object.get(input, "global_admins", null))
	msg := "CIS 1.1.2: evidence missing — global_admins not collected"
}

violation_1_1_2 contains msg if {
	count(input.global_admins) < 2
	msg := sprintf("CIS 1.1.2: Only %d Global Administrator(s); CIS requires at least 2 for redundancy", [count(input.global_admins)])
}

violation_1_1_2 contains msg if {
	count(input.global_admins) > 4
	msg := sprintf("CIS 1.1.2: %d Global Administrators is too many; CIS requires no more than 4 to limit blast radius", [count(input.global_admins)])
}

# ── 1.1.3 — All Global Administrators have strong MFA ─────────────────

global_admins_without_strong_mfa contains admin if {
	some admin in input.global_admins
	not admin.has_strong_mfa == true
}

_admin_name(admin) := admin.display_name if {
	is_string(admin.display_name)
} else := "unknown"

violation_1_1_3 contains msg if {
	not is_array(object.get(input, "global_admins", null))
	msg := "CIS 1.1.3: evidence missing — global_admins not collected"
}

violation_1_1_3 contains msg if {
	some admin in global_admins_without_strong_mfa
	is_object(admin)
	msg := sprintf("CIS 1.1.3: Global Administrator %q lacks a strong MFA method%s", [_admin_name(admin), _bool_problem(admin, "has_strong_mfa")])
}

violation_1_1_3 contains msg if {
	some admin in global_admins_without_strong_mfa
	not is_object(admin)
	msg := sprintf("CIS 1.1.3: evidence invalid — a global_admins entry is not an object (got %s)", [type_name(admin)])
}

# ── 1.1.4 — User MFA enforced via Conditional Access ─────────────────

# A "good" enforcement is at least one ENABLED policy whose grantControls
# require MFA. The conditions vary — the test is whether MFA is actually
# being demanded somewhere.

ca_policy_requires_mfa(p) if {
	p.state == "enabled"
	some control in p.grant_controls.builtInControls
	control == "mfa"
}

violation_1_1_4 contains msg if {
	not any_ca_enforces_mfa
	msg := "CIS 1.1.4: No enabled Conditional Access policy requires MFA; user MFA is not enforced"
}

any_ca_enforces_mfa if {
	some p in input.conditional_access_policies
	ca_policy_requires_mfa(p)
}

# ── 1.1.5 — Privileged Identity Management configured ────────────────

violation_1_1_5 contains msg if {
	not input.pim_available == true
	msg := sprintf("CIS 1.1.5: Privileged Identity Management not detected; eligible-not-assigned roles aren't being used to limit standing privilege%s", [_pim_problem])
}

# ── Roll-up ─────────────────────────────────────────────────────────

violations contains v if some v in violation_1_1_1
violations contains v if some v in violation_1_1_2
violations contains v if some v in violation_1_1_3
violations contains v if some v in violation_1_1_4
violations contains v if some v in violation_1_1_5

compliant if count(violations) == 0

compliance_report := {
	"section": "1",
	"name": "Microsoft Entra (Identity)",
	"controls_evaluated": 5,
	"violations": violations,
	"violation_count": count(violations),
	"compliant": compliant,
}
