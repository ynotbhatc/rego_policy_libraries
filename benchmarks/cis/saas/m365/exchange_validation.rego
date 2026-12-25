# CIS Microsoft 365 Foundations Benchmark — Section 4 (Microsoft Exchange)
#
# Evaluates the facts emitted by aac.m365.m365_exchange_facts.
#
# Input shape (see module RETURN block for the canonical version):
#   {
#     "verified_domains": [
#       {"id": "example.com", "is_default": true,
#        "spf_present": bool, "dmarc_present": bool, "dkim_present": bool}
#     ],
#     "mailbox_audit_summary": {
#       "sampled": int, "audit_enabled": int,
#       "audit_disabled": int, "evaluable": bool
#     },
#     "secure_score_controls": [
#       {"id": "...", "implementation_status": "Implemented|NotImplemented|..."}
#     ],
#     "org_settings": {...}
#   }

# METADATA
# title: "CIS Microsoft 365 Foundations Benchmark — Section 4 (Microsoft Exchange) (deprecated: ids are not the benchmark's)"
# custom:
#   deprecated: true
#   superseded_by: cis_m365_v7.main
#   class: security
#   framework: cis_saas
#   source: cis
#   domains: [saas, m365]
#   coverage:
#     checks: 28
#     cited: 7
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cis_m365.exchange

# DEPRECATED (validation 2026-12-25, decision 3): the control ids and titles in this module are the module's own and
# do not follow the published benchmark, so they cannot be matched to it. Kept, unchanged in its ids, so that
# existing callers keep working. Replacement: benchmarks/cis/saas/m365_v7/ (CIS Microsoft 365 Foundations Benchmark v7.0.0).
# Still called from the compliance repo (examples, docs or deployment), so it stays in the OSCAL export for now.

import rego.v1

default compliant := false

# Yes/no facts: only the boolean true passes (library rule since #358 / #361). Boolean false keeps
# the plain finding; a missing or non-boolean value says why it did not count (audit 2026-11-28 H2:
# SPF, DKIM and DMARC as the string "false" read as published, since `not "false"` is false).
_bool_problem(obj, field) := "" if {
	obj[field] == false
} else := sprintf(" [evidence missing: %s not collected]", [field]) if {
	object.get(obj, field, null) == null
} else := sprintf(" [evidence invalid: %s is not a boolean (got %s)]", [field, type_name(obj[field])])

# ── 4.1.1 — Mailbox auditing enabled tenant-wide ───────────────────

# The Graph v1.0 surface lets us probe per-user mailboxAuditEnabled.
# If ANY sampled user has it disabled, the tenant-wide default is
# almost certainly off (the per-user setting inherits the tenant
# default unless explicitly overridden).
violation_4_1_1 contains msg if {
	input.mailbox_audit_summary.evaluable == true
	is_number(input.mailbox_audit_summary.audit_disabled)
	input.mailbox_audit_summary.audit_disabled > 0
	msg := sprintf("CIS 4.1.1: %d of %d sampled mailboxes have audit disabled; enable tenant-wide mailbox audit", [
		input.mailbox_audit_summary.audit_disabled,
		input.mailbox_audit_summary.sampled,
	])
}

# The summary's numbers are required once the summary is an object: a count that is absent is not zero.
violation_4_1_1 contains msg if {
	input.mailbox_audit_summary.evaluable == true
	not is_number(object.get(input, ["mailbox_audit_summary", "audit_disabled"], null))
	msg := "CIS 4.1.1: evidence missing — mailbox_audit_summary.audit_disabled is not a number"
}

# When we couldn't evaluate (no mailboxAuditEnabled in any sampled
# response), surface that explicitly rather than silently passing.
violation_4_1_1 contains msg if {
	not input.mailbox_audit_summary.evaluable == true
	is_number(input.mailbox_audit_summary.sampled)
	input.mailbox_audit_summary.sampled > 0
	msg := "CIS 4.1.1: mailbox audit state not evaluable via Graph; verify tenant-wide setting via Exchange admin center"
}

violation_4_1_1 contains msg if {
	is_object(input.mailbox_audit_summary)
	not is_number(object.get(input, ["mailbox_audit_summary", "sampled"], null))
	msg := "CIS 4.1.1: evidence missing — mailbox_audit_summary.sampled is not a number"
}

# absent, null, false or anything else that is not the summary object
violation_4_1_1 contains msg if {
	not is_object(object.get(input, "mailbox_audit_summary", null))
	msg := "CIS 4.1.1: evidence missing — mailbox_audit_summary not collected"
}

violation_4_1_1 contains msg if {
	is_object(input.mailbox_audit_summary)
	not "evaluable" in object.keys(input.mailbox_audit_summary)
	msg := "CIS 4.1.1: evidence missing — mailbox_audit_summary.evaluable not collected"
}

violation_4_1_1 contains msg if {
	is_object(input.mailbox_audit_summary)
	"evaluable" in object.keys(input.mailbox_audit_summary)
	not is_boolean(input.mailbox_audit_summary.evaluable)
	msg := sprintf("CIS 4.1.1: evidence invalid — mailbox_audit_summary.evaluable is not a boolean (got %s)", [type_name(input.mailbox_audit_summary.evaluable)])
}

# ── 4.5.1 — SPF record on every verified non-Microsoft domain ──────

# Microsoft's onmicrosoft.com domain auto-publishes SPF via Microsoft
# itself; we only check customer-owned domains.

# A domain is skipped only when is_initial is the boolean true; a missing or non-boolean value keeps
# the domain in scope (fail closed) and is reported.
customer_domains contains d if {
	some d in input.verified_domains
	not d.is_initial == true
}

violation_4_5_1 contains msg if {
	some d in input.verified_domains
	"is_initial" in object.keys(d)
	not is_boolean(d.is_initial)
	msg := sprintf("CIS 4.5.1: evidence invalid — verified_domains %q is_initial is not a boolean (got %s); the domain is checked as customer-owned", [object.get(d, "id", "unknown"), type_name(d.is_initial)])
}

# a row that is not a domain cannot be checked for any record
_domain_readable(d) if {
	is_string(d.id)
	trim_space(d.id) != ""
}

violation_4_5_1 contains msg if {
	some i, d in input.verified_domains
	not _domain_readable(d)
	msg := sprintf("CIS 4.5.1: evidence invalid — verified_domains[%d] is not a domain object with an id (got %s)", [i, type_name(d)])
}

violation_4_5_1 contains msg if {
	not is_array(object.get(input, "verified_domains", null))
	msg := "CIS 4.5.1: evidence missing — verified_domains not collected"
}

violation_4_5_1 contains msg if {
	some d in customer_domains
	not d.spf_present == true
	msg := sprintf("CIS 4.5.1: domain %q has no SPF record published; spoofed mail will not be rejected%s", [object.get(d, "id", "unknown"), _bool_problem(d, "spf_present")])
}

# ── 4.6.1 — DKIM signing for every verified non-Microsoft domain ──

violation_4_6_1 contains msg if {
	some i, d in input.verified_domains
	not _domain_readable(d)
	msg := sprintf("CIS 4.6.1: evidence invalid — verified_domains[%d] is not a domain object with an id (got %s)", [i, type_name(d)])
}

violation_4_6_1 contains msg if {
	not is_array(object.get(input, "verified_domains", null))
	msg := "CIS 4.6.1: evidence missing — verified_domains not collected"
}

violation_4_6_1 contains msg if {
	some d in customer_domains
	not d.dkim_present == true
	msg := sprintf("CIS 4.6.1: domain %q has no DKIM CNAME selectors; outbound mail can't be cryptographically authenticated%s", [object.get(d, "id", "unknown"), _bool_problem(d, "dkim_present")])
}

# ── 4.7.1 — DMARC policy for every verified non-Microsoft domain ──

violation_4_7_1 contains msg if {
	some i, d in input.verified_domains
	not _domain_readable(d)
	msg := sprintf("CIS 4.7.1: evidence invalid — verified_domains[%d] is not a domain object with an id (got %s)", [i, type_name(d)])
}

violation_4_7_1 contains msg if {
	not is_array(object.get(input, "verified_domains", null))
	msg := "CIS 4.7.1: evidence missing — verified_domains not collected"
}

violation_4_7_1 contains msg if {
	some d in customer_domains
	not d.dmarc_present == true
	msg := sprintf("CIS 4.7.1: domain %q has no DMARC record; recipients have no policy guidance on what to do with failed SPF/DKIM%s", [object.get(d, "id", "unknown"), _bool_problem(d, "dmarc_present")])
}

# ── 4.8.1 — External sender tagging enabled ─────────────────────────

# Read from Secure Score. If the relevant control row exists and is
# anything other than "Implemented", flag it. If the row is missing
# entirely, fall back to a softer "not evaluable" warning so the
# operator knows we couldn't see the setting.

external_tag_control := c if {
	some c in input.secure_score_controls
	c.id == "ExternalSenderTagging"
}

violation_4_8_1 contains msg if {
	not external_tag_control
	msg := "CIS 4.8.1: evidence missing — secure_score_controls row for this control not collected"
}

violation_4_8_1 contains msg if {
	external_tag_control
	not external_tag_control.implementation_status == "Implemented"
	msg := "CIS 4.8.1: External sender tagging is not enabled; users won't see the visual cue distinguishing external from internal mail"
}

# ── 4.11.1 — SMTP AUTH disabled tenant-wide ────────────────────────

smtp_auth_control := c if {
	some c in input.secure_score_controls
	c.id == "SMTPAuthDisabled"
}

violation_4_11_1 contains msg if {
	not smtp_auth_control
	msg := "CIS 4.11.1: evidence missing — secure_score_controls row for this control not collected"
}

violation_4_11_1 contains msg if {
	smtp_auth_control
	not smtp_auth_control.implementation_status == "Implemented"
	msg := "CIS 4.11.1: SMTP AUTH is enabled at the tenant level; legacy basic auth on SMTP submission permits credential-stuffing attacks"
}

# ── Roll-up ─────────────────────────────────────────────────────────

violations contains v if some v in violation_4_1_1
violations contains v if some v in violation_4_5_1
violations contains v if some v in violation_4_6_1
violations contains v if some v in violation_4_7_1
violations contains v if some v in violation_4_8_1
violations contains v if some v in violation_4_11_1

# fail-closed: without Exchange facts the section reports a violation, never compliance
_facts_present if input.mailbox_audit_summary
_facts_present if input.secure_score_controls
_facts_present if input.verified_domains

violations contains "4: FAIL-CLOSED - facts 'input.mailbox_audit_summary' / 'input.secure_score_controls' / 'input.verified_domains' were not supplied; Exchange controls were not evaluated" if {
	not _facts_present
}

compliant if count(violations) == 0

compliance_report := {
	"section": "4",
	"name": "Microsoft Exchange",
	"controls_evaluated": 6,
	"violations": violations,
	"violation_count": count(violations),
	"compliant": compliant,
}
