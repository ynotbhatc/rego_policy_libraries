# Facts the 164.312 data-activity modules read only under a condition (issue #301, section scan of 2026-11-28).
#
# The shared all-pass input (test_fixtures.technical) states "no ePHI by email", "no remote ePHI access", no SMS
# factor, no generic account and both 164.312(c)(2) mechanisms, so on it the facts behind those conditions decide
# nothing and a bad value for them could not be seen to fail. The inputs here meet the conditions:
#   conditional_input        every module passes; ePHI is sent by email, remote ePHI access is on, SMS is an
#                            allowed factor, a generic account exists and is disabled for ePHI, the ePHI system
#                            is an API endpoint.
#   checksum_only_input      164.312(c)(2) shown by checksums/hashes alone.
#   system_check_only_input  164.312(c)(2) shown by integrity checking on the system alone.
# Each test mutates one fact (absent, false, "false", "true", 1, null) and asserts the finding that names it.
package hipaa.conditional_facts_test

import rego.v1

import data.hipaa.access_control as ac
import data.hipaa.audit_controls as au
import data.hipaa.authentication as an
import data.hipaa.integrity as ig
import data.hipaa.test_fixtures as fx
import data.hipaa.transmission_security as ts

conditional_input := object.union(fx.technical, {
	"users": [
		{"username": "alice", "shared_account": false, "using_default_password": false},
		{"username": "admin", "shared_account": false, "using_default_password": false, "phi_access_disabled": true},
	],
	"mfa": {"methods_allowed": ["sms", "totp", "fido2"], "stronger_method_also_available": true},
	"network": {"remote_phi_access_enabled": true},
	"email": {"phi_sent_via_email": true, "encrypted_email_required": true, "dlp_enabled": true},
})

checksum_only_input := _set(conditional_input, "/phi_systems/0/integrity_checking_enabled", false)

system_check_only_input := _set(conditional_input, "/integrity/checksum_or_hash_enabled", false)

_set(doc, path, value) := json.patch(doc, [{"op": "add", "path": path, "value": value}])

_drop(doc, path) := json.remove(doc, [path])

_has(msgs, text) if {
	some m in msgs
	contains(m, text)
}

_all_pass(inp) if {
	ac.compliant with input as inp
	au.compliant with input as inp
	an.compliant with input as inp
	ig.compliant with input as inp
	ts.compliant with input as inp
}

_no_advisories(inp) if {
	count(ac.advisories) == 0 with input as inp
	count(au.advisories) == 0 with input as inp
	count(an.advisories) == 0 with input as inp
	count(ig.advisories) == 0 with input as inp
	count(ts.advisories) == 0 with input as inp
}

test_the_inputs_pass_every_module_without_advisories if {
	every inp in [conditional_input, checksum_only_input, system_check_only_input] {
		_all_pass(inp)
		_no_advisories(inp)
	}
}

# --- 164.312(d): the account list and the default-password fact -------------------------------------------

test_d_users_not_collected_is_evidence_missing if {
	every inp in [_drop(conditional_input, "/users"), _set(conditional_input, "/users", [])] {
		v := an.violations with input as inp
		v == {"HIPAA 164.312(d): evidence missing — input.users not collected (or empty). That no account uses a default password cannot be verified without the account list."}
	}
}

test_d_users_of_another_type_is_evidence_invalid if {
	every bad in [null, "alice", 1, {"username": "alice"}] {
		v := an.violations with input as _set(conditional_input, "/users", bad)
		_has(v, sprintf("HIPAA 164.312(d): evidence invalid — input.users is not a list (got %s)", [type_name(bad)]))
		_has(v, "HIPAA 164.312(d): evidence missing — input.users not collected (or empty).")
	}
}

test_d_default_password_fact_absent_is_evidence_missing if {
	v := an.violations with input as _drop(conditional_input, "/users/1/using_default_password")
	v == {"HIPAA 164.312(d): evidence missing — input.users[1].using_default_password not collected for account 'admin'."}
}

test_d_default_password_true_is_the_finding if {
	v := an.violations with input as _set(conditional_input, "/users/0/using_default_password", true)
	v == {"HIPAA 164.312(d): User 'alice' is using a default password. Default passwords must be changed before ePHI system access."}
}

test_d_default_password_of_another_type_is_evidence_invalid if {
	every bad in ["false", "true", 1, null] {
		v := an.violations with input as _set(conditional_input, "/users/0/using_default_password", bad)
		v == {sprintf("HIPAA 164.312(d): evidence invalid — input.users[0].using_default_password is not a boolean (got %s)", [type_name(bad)])}
	}
}

# --- 164.312(d) advisory: SMS as an MFA factor -------------------------------------------------------------

_sms_advisory := "Advisory (library practice, not a 45 CFR requirement): SMS-only MFA is configured. SMS is susceptible to SIM swapping. Offer TOTP or hardware key as alternatives."

test_d_sms_without_a_stronger_method_is_an_advisory_only if {
	every inp in [
		_set(conditional_input, "/mfa/stronger_method_also_available", false),
		_drop(conditional_input, "/mfa/stronger_method_also_available"),
	] {
		an.compliant with input as inp
		a := an.advisories with input as inp
		a == {_sms_advisory}
	}
}

test_d_sms_facts_of_another_type_are_evidence_invalid if {
	every bad in ["false", "true", 1, null] {
		v := an.violations with input as _set(conditional_input, "/mfa/stronger_method_also_available", bad)
		v == {sprintf("HIPAA 164.312(d): evidence invalid — input.mfa.stronger_method_also_available is not a boolean (got %s)", [type_name(bad)])}
	}
	every bad in ["sms", 1, null, {"sms": true}] {
		v := an.violations with input as _set(conditional_input, "/mfa/methods_allowed", bad)
		v == {sprintf("HIPAA 164.312(d): evidence invalid — input.mfa.methods_allowed is not a list (got %s)", [type_name(bad)])}
	}
}

# --- 164.312(a) advisory: a generic account that keeps ePHI access --------------------------------------------

test_a_generic_account_not_disabled_is_an_advisory_only if {
	every inp in [
		_set(conditional_input, "/users/1/phi_access_disabled", false),
		_drop(conditional_input, "/users/1/phi_access_disabled"),
	] {
		ac.compliant with input as inp
		a := ac.advisories with input as inp
		count(a) == 1
		_has(a, "Generic/shared accounts with potential ePHI access detected: [\"admin\"]")
	}
}

test_a_generic_account_flag_of_another_type_is_evidence_invalid if {
	every bad in ["false", "true", 1, null] {
		v := ac.violations with input as _set(conditional_input, "/users/1/phi_access_disabled", bad)
		v == {sprintf("HIPAA 164.312(a): evidence invalid — input.users[1].phi_access_disabled is not a boolean (got %s)", [type_name(bad)])}
	}
}

# --- 164.312(e)(2)(ii): ePHI sent by email ------------------------------------------------------------------

_email_finding := "HIPAA 164.312(e)(2)(ii): ePHI is sent via email without encryption enforcement."

test_e_email_encryption_not_required_is_the_finding if {
	every inp in [
		_set(conditional_input, "/email/encrypted_email_required", false),
		_drop(conditional_input, "/email/encrypted_email_required"),
	] {
		v := ts.violations with input as inp
		v == {_email_finding}
	}
}

test_e_email_encryption_of_another_type_is_evidence_invalid if {
	every bad in ["false", "true", 1, null] {
		v := ts.violations with input as _set(conditional_input, "/email/encrypted_email_required", bad)
		v == {
			_email_finding,
			sprintf("HIPAA 164.312(e): evidence invalid — input.email.encrypted_email_required is not a boolean (got %s)", [type_name(bad)]),
		}
	}
}

test_e_email_dlp_is_an_advisory_only if {
	every inp in [_set(conditional_input, "/email/dlp_enabled", false), _drop(conditional_input, "/email/dlp_enabled")] {
		ts.compliant with input as inp
		a := ts.advisories with input as inp
		a == {"Advisory (library practice, not a 45 CFR requirement): Data Loss Prevention (DLP) is not enabled on email. DLP prevents accidental unencrypted ePHI transmission."}
	}
	every bad in ["false", "true", 1, null] {
		v := ts.violations with input as _set(conditional_input, "/email/dlp_enabled", bad)
		v == {sprintf("HIPAA 164.312(e): evidence invalid — input.email.dlp_enabled is not a boolean (got %s)", [type_name(bad)])}
	}
}

# --- 164.312(e) advisory: VPN for remote ePHI access ------------------------------------------------------------

_vpn_advisory := "Advisory (library practice, not a 45 CFR requirement): Remote ePHI access is permitted without VPN. VPN or equivalent encrypted tunnel is required."

test_e_remote_access_without_vpn_is_an_advisory_only if {
	every inp in [
		_set(conditional_input, "/vpn/required_for_remote_phi_access", false),
		_drop(conditional_input, "/vpn/required_for_remote_phi_access"),
	] {
		ts.compliant with input as inp
		a := ts.advisories with input as inp
		a == {_vpn_advisory}
	}
}

test_e_remote_access_not_collected_leaves_a_trace if {
	inp := _drop(conditional_input, "/network/remote_phi_access_enabled")
	ts.compliant with input as inp
	a := ts.advisories with input as inp
	a == {"Advisory (library practice, not a 45 CFR requirement): evidence missing — network.remote_phi_access_enabled not collected; the VPN requirement for remote ePHI access was not reviewed."}
	count(ts.advisories) == 0 with input as _set(conditional_input, "/network/remote_phi_access_enabled", false)
}

test_e_remote_access_facts_of_another_type_are_evidence_invalid if {
	every bad in ["false", "true", 1, null] {
		v := ts.violations with input as _set(conditional_input, "/network/remote_phi_access_enabled", bad)
		v == {sprintf("HIPAA 164.312(e): evidence invalid — input.network.remote_phi_access_enabled is not a boolean (got %s)", [type_name(bad)])}
		w := ts.violations with input as _set(conditional_input, "/vpn/required_for_remote_phi_access", bad)
		w == {sprintf("HIPAA 164.312(e): evidence invalid — input.vpn.required_for_remote_phi_access is not a boolean (got %s)", [type_name(bad)])}
	}
}

# --- 164.312(e) advisory: request signing on an API endpoint ----------------------------------------------------

_signing_advisory := "Advisory (library practice, not a 45 CFR requirement): API endpoint 'ehr-db' transmitting ePHI does not use request signing. Implement HMAC or digital signatures."

# api_endpoint is the boolean true or the endpoint's address (the shared fixture carries the address).
test_e_api_endpoint_without_request_signing_is_an_advisory_only if {
	every endpoint in [true, "https://ehr.internal/api"] {
		every inp in [
			_set(_set(conditional_input, "/phi_systems/0/api_endpoint", endpoint), "/phi_systems/0/request_signing_enabled", false),
			_drop(_set(conditional_input, "/phi_systems/0/api_endpoint", endpoint), "/phi_systems/0/request_signing_enabled"),
		] {
			ts.compliant with input as inp
			a := ts.advisories with input as inp
			a == {_signing_advisory}
		}
	}
}

test_e_a_system_that_is_no_api_endpoint_needs_no_request_signing if {
	unsigned := _drop(conditional_input, "/phi_systems/0/request_signing_enabled")
	every inp in [
		_set(unsigned, "/phi_systems/0/api_endpoint", false),
		_set(unsigned, "/phi_systems/0/api_endpoint", ""),
		_drop(unsigned, "/phi_systems/0/api_endpoint"),
	] {
		ts.compliant with input as inp
		count(ts.advisories) == 0 with input as inp
	}
}

test_e_api_endpoint_facts_of_another_type_are_evidence_invalid if {
	every bad in [1, null, ["https://ehr.internal/api"]] {
		v := ts.violations with input as _set(conditional_input, "/phi_systems/0/api_endpoint", bad)
		v == {sprintf("HIPAA 164.312(e): evidence invalid — input.phi_systems[0].api_endpoint is not a boolean or an address string (got %s)", [type_name(bad)])}
	}
	every bad in ["false", "true", 1, null] {
		v := ts.violations with input as _set(conditional_input, "/phi_systems/0/request_signing_enabled", bad)
		v == {sprintf("HIPAA 164.312(e): evidence invalid — input.phi_systems[0].request_signing_enabled is not a boolean (got %s)", [type_name(bad)])}
	}
}

# --- list facts are lists --------------------------------------------------------------------------------

test_list_facts_of_another_type_are_evidence_invalid if {
	every bad in ["HTTP", 1, null, {"HTTP": true}] {
		t := type_name(bad)
		v := ts.violations with input as _set(conditional_input, "/phi_systems/0/protocols_in_use", bad)
		v == {sprintf("HIPAA 164.312(e): evidence invalid — input.phi_systems[0].protocols_in_use is not a list (got %s)", [t])}
		w := ts.violations with input as _set(conditional_input, "/tls/enabled_ciphers", bad)
		w == {sprintf("HIPAA 164.312(e): evidence invalid — input.tls.enabled_ciphers is not a list (got %s)", [t])}
		x := au.violations with input as _set(conditional_input, "/phi_systems/0/audited_events", bad)
		x == {sprintf("HIPAA 164.312(b): evidence invalid — input.phi_systems[0].audited_events is not a list (got %s)", [t])}
	}
}

test_plaintext_protocol_in_the_list_is_still_the_finding if {
	v := ts.violations with input as _set(conditional_input, "/phi_systems/0/protocols_in_use", ["TLSv1.3", "HTTP"])
	v == {"HIPAA 164.312(e)(2)(ii): System 'ehr-db' uses unencrypted protocol 'HTTP' for ePHI transmission."}
}

# --- 164.312(c)(2): one of two mechanisms -------------------------------------------------------------------

_c2_finding := "HIPAA 164.312(c)(2): System 'ehr-db' has no electronic mechanism (integrity checking or checksums/hashes) to corroborate that ePHI has not been altered or destroyed."

test_c2_checksums_alone_decide_when_the_system_does_not_check if {
	every inp in [
		_set(checksum_only_input, "/integrity/checksum_or_hash_enabled", false),
		_drop(checksum_only_input, "/integrity/checksum_or_hash_enabled"),
	] {
		v := ig.violations with input as inp
		v == {_c2_finding}
	}
	every bad in ["false", "true", 1, null] {
		v := ig.violations with input as _set(checksum_only_input, "/integrity/checksum_or_hash_enabled", bad)
		v == {
			_c2_finding,
			sprintf("HIPAA 164.312(c): evidence invalid — input.integrity.checksum_or_hash_enabled is not a boolean (got %s)", [type_name(bad)]),
		}
	}
}

test_c2_system_checking_alone_decides_when_there_are_no_checksums if {
	every inp in [
		_set(system_check_only_input, "/phi_systems/0/integrity_checking_enabled", false),
		_drop(system_check_only_input, "/phi_systems/0/integrity_checking_enabled"),
	] {
		v := ig.violations with input as inp
		v == {_c2_finding}
	}
	every bad in ["false", "true", 1, null] {
		v := ig.violations with input as _set(system_check_only_input, "/phi_systems/0/integrity_checking_enabled", bad)
		v == {
			_c2_finding,
			sprintf("HIPAA 164.312(c): evidence invalid — input.phi_systems[0].integrity_checking_enabled is not a boolean (got %s)", [type_name(bad)]),
		}
	}
}

# --- the ePHI system list: a report is never undefined ------------------------------------------------------

_scope_findings := {
	"access_control": "HIPAA 164.312(a): no ePHI systems in scope (input.phi_systems is empty) — cannot certify Access Control. Declare the ePHI systems to be evaluated.",
	"audit_controls": "HIPAA 164.312(b): no ePHI systems in scope (input.phi_systems is empty) — cannot certify Audit Controls. Declare the ePHI systems to be evaluated.",
	"integrity": "HIPAA 164.312(c): no ePHI systems in scope (input.phi_systems is empty) — cannot certify Integrity. Declare the ePHI systems to be evaluated.",
	"transmission_security": "HIPAA 164.312(e): no ePHI systems in scope (input.phi_systems is empty) — cannot certify Transmission Security. Declare the ePHI systems to be evaluated.",
}

test_phi_systems_that_is_not_a_list_declares_no_scope if {
	every inp in [
		_drop(conditional_input, "/phi_systems"),
		_set(conditional_input, "/phi_systems", []),
		_set(conditional_input, "/phi_systems", null),
		_set(conditional_input, "/phi_systems", "ehr-db"),
		_set(conditional_input, "/phi_systems", {"name": "ehr-db"}),
	] {
		every m, finding in _scope_findings {
			r := data.hipaa[m].compliance_report with input as inp
			r.compliant == false
			finding in r.violations
		}
		sr := data.hipaa.security_rule.report with input as object.union(fx.full_input, {"phi_systems": object.get(inp, "phi_systems", [])})
		sr.compliant == false
		sr.ephi_scope_declared == false
		sr.technical_safeguards_compliant == false
	}
}

test_security_rule_report_is_defined_on_null_sections if {
	nulls := {k: null | some k, _ in fx.full_input}
	r := data.hipaa.security_rule.report with input as nulls
	r.compliant == false
	r.violation_count > 0
	r.ephi_scope_declared == false
}

# No `with input`: the reports are evaluated with no input document at all.
test_reports_are_defined_without_an_input_document if {
	r := data.hipaa.security_rule.report
	r.compliant == false
	r.violation_count > 0
	r.ephi_scope_declared == false
	h := data.hipaa.hitech.report
	h.compliant == false
	every m, finding in _scope_findings {
		t := data.hipaa[m].compliance_report
		t.compliant == false
		finding in t.violations
	}
	a := an.compliance_report
	a.compliant == false
}

# --- advisory facts of the Security Rule and HITECH modules: the typing findings keep their wording --------------

test_advisory_fact_typing_messages if {
	every bad in ["false", "true", 1, null] {
		t := type_name(bad)
		s := data.hipaa.security_rule.violations with input as _set(fx.full_input, "/hipaa/physical/workstation_use/screen_lock/configured", bad)
		s == {sprintf("HIPAA Security Rule Input Contract: evidence invalid — input.hipaa.physical.workstation_use.screen_lock.configured is not a boolean (got %s)", [t])}
		f := data.hipaa.security_rule.violations with input as _set(fx.full_input, "/hipaa/administrative/incident_response/forensic_capability/available", bad)
		f == {sprintf("HIPAA Security Rule Input Contract: evidence invalid — input.hipaa.administrative.incident_response.forensic_capability.available is not a boolean (got %s)", [t])}
		h := data.hipaa.hitech.violations with input as _set(fx.full_input, "/hitech/ehr/audit_log/tamper_evident", bad)
		h == {sprintf("HIPAA Breach Notification Rule Input Contract: evidence invalid — input.hitech.ehr.audit_log.tamper_evident is not a boolean (got %s)", [t])}
	}
	every bad in ["12", true, null] {
		n := data.hipaa.security_rule.violations with input as _set(fx.full_input, "/hipaa/administrative/training/frequency_months", bad)
		n == {sprintf("HIPAA Security Rule Input Contract: evidence invalid — input.hipaa.administrative.training.frequency_months is not a number (got %s)", [type_name(bad)])}
	}
}
