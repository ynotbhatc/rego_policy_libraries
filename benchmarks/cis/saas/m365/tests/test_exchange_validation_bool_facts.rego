package cis_m365.exchange_bool_facts_test

import rego.v1

import data.cis_m365.exchange

# Audit 2026-11-28 (H2): SPF, DKIM and DMARC sent as the string "false" passed the deprecated
# Exchange section (compliant, no violations). Only the boolean true passes.

domain := {"id": "example.com", "is_default": true, "is_initial": false, "spf_present": true, "dkim_present": true, "dmarc_present": true}

all_pass := {
	"verified_domains": [domain],
	"mailbox_audit_summary": {"sampled": 10, "audit_enabled": 10, "audit_disabled": 0, "evaluable": true},
	"secure_score_controls": [
		{"id": "ExternalSenderTagging", "implementation_status": "Implemented"},
		{"id": "SMTPAuthDisabled", "implementation_status": "Implemented"},
	],
}

with_domain(field, value) := json.patch(all_pass, [{"op": "replace", "path": sprintf("/verified_domains/0/%s", [field]), "value": value}])

without_domain_field(field) := json.patch(all_pass, [{"op": "remove", "path": sprintf("/verified_domains/0/%s", [field])}])

ids := {"spf_present": "CIS 4.5.1", "dkim_present": "CIS 4.6.1", "dmarc_present": "CIS 4.7.1"}

test_all_pass_is_compliant if {
	exchange.compliant with input as all_pass
}

test_string_false_spf_dkim_dmarc_is_not_compliant if {
	doc := json.patch(all_pass, [
		{"op": "replace", "path": "/verified_domains/0/spf_present", "value": "false"},
		{"op": "replace", "path": "/verified_domains/0/dkim_present", "value": "false"},
		{"op": "replace", "path": "/verified_domains/0/dmarc_present", "value": "false"},
	])
	r := exchange.compliance_report with input as doc
	r.compliant == false
	r.violation_count == 3
}

test_bad_type_matrix_each_record_fails if {
	every field, id in ids {
		every value in [false, "false", "true", 1, null] {
			vs := exchange.violations with input as with_domain(field, value)
			some v in vs
			startswith(v, id)
			not exchange.compliant with input as with_domain(field, value)
		}
		vs2 := exchange.violations with input as without_domain_field(field)
		some v2 in vs2
		contains(v2, "evidence missing")
	}
}

test_boolean_false_keeps_plain_finding if {
	vs := exchange.violations with input as with_domain("spf_present", false)
	"CIS 4.5.1: domain \"example.com\" has no SPF record published; spoofed mail will not be rejected" in vs
}

test_string_type_reported_as_invalid if {
	vs := exchange.violations with input as with_domain("dkim_present", "true")
	"CIS 4.6.1: domain \"example.com\" has no DKIM CNAME selectors; outbound mail can't be cryptographically authenticated [evidence invalid: dkim_present is not a boolean (got string)]" in vs
}

# is_initial "false" (a string) used to drop the domain from every check.
test_string_is_initial_keeps_domain_in_scope if {
	doc := json.patch(with_domain("is_initial", "false"), [{"op": "replace", "path": "/verified_domains/0/spf_present", "value": false}])
	vs := exchange.violations with input as doc
	some v in vs
	startswith(v, "CIS 4.5.1: domain \"example.com\" has no SPF")
	some w in vs
	startswith(w, "CIS 4.5.1: evidence invalid — verified_domains \"example.com\" is_initial")
}

test_initial_domain_true_is_skipped if {
	exchange.compliant with input as json.patch(with_domain("is_initial", true), [{"op": "replace", "path": "/verified_domains/0/spf_present", "value": false}])
}

# evaluable "false" (a string) read as evaluable; the not-evaluable finding never fired.
test_string_evaluable_is_not_evaluable if {
	doc := json.patch(all_pass, [{"op": "replace", "path": "/mailbox_audit_summary/evaluable", "value": "false"}])
	vs := exchange.violations with input as doc
	"CIS 4.1.1: mailbox audit state not evaluable via Graph; verify tenant-wide setting via Exchange admin center" in vs
	"CIS 4.1.1: evidence invalid — mailbox_audit_summary.evaluable is not a boolean (got string)" in vs
}

test_domain_row_that_cannot_be_read_is_a_finding if {
	every row in [null, "contoso.com", {}, {"id": null}] {
		r := data.cis_m365.exchange.compliance_report with input as json.patch(all_pass, [{"op": "replace", "path": "/verified_domains/0", "value": row}])
		every id in ["4.5.1", "4.6.1", "4.7.1"] {
			some v in r.violations
			startswith(v, sprintf("CIS %s: evidence invalid", [id]))
		}
	}
}
