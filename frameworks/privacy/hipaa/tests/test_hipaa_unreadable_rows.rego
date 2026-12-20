package hipaa.unreadable_rows_test

import rego.v1

# Regrade 2026-12-20, M4 class: the finding about an ePHI system names phi_system.name, so a system without a name
# ({}) had no finding and passed; an unreadable protocol, event, method or cipher name was not searched for.
_fx := data.hipaa.test_fixtures.full_input

_with(path, value) := json.patch(_fx, [{"op": "add", "path": path, "value": value}])

test_a_system_without_a_name_is_judged if {
	doc := {"phi_systems": array.concat(_fx.phi_systems, [{}])}
	every m in [data.hipaa.access_control.violations, data.hipaa.audit_controls.violations, data.hipaa.transmission_security.violations] {
		some v in m
		contains(v, "'<unnamed>'")
	} with input as object.union(_fx, doc)
	data.hipaa.main.compliance_report.compliant == false with input as object.union(_fx, doc)
}

test_unreadable_names_in_a_list if {
	every bad in [null, "", " ", {}] {
		not data.hipaa.transmission_security.compliant with input as _with("phi_systems/0/protocols_in_use", ["TLSv1.3", bad])
		not data.hipaa.transmission_security.compliant with input as _with("tls/enabled_ciphers", [bad])
		not data.hipaa.audit_controls.compliant with input as _with("phi_systems/0/audited_events", [bad])
		not data.hipaa.authentication.compliant with input as _with("mfa/methods_allowed", [bad])
	}
	data.hipaa.transmission_security.compliant with input as _with("phi_systems/0/protocols_in_use", ["TLSv1.3"])
	data.hipaa.transmission_security.compliant with input as _with("phi_systems/0/protocols_in_use", [])
}

test_an_uncollected_protocol_list_is_stated if {
	some a in data.hipaa.transmission_security.advisories with input as object.union(_fx, {"phi_systems": [object.remove(_fx.phi_systems[0], ["protocols_in_use"])]})
	contains(a, "protocols_in_use not collected")
}

test_accounts_without_a_username_are_named if {
	some v in data.hipaa.authentication.violations with input as _with("users/0", {"using_default_password": true})
	contains(v, "<unnamed>")
}

test_uncollected_lists_are_advisories if {
	some a in data.hipaa.transmission_security.advisories with input as json.remove(_fx, ["tls/enabled_ciphers"])
	contains(a, "tls.enabled_ciphers not collected")
	some b in data.hipaa.authentication.advisories with input as json.remove(_fx, ["mfa/methods_allowed"])
	contains(b, "mfa.methods_allowed not collected")
	some c in data.hipaa.audit_controls.advisories with input as json.remove(_fx, ["phi_systems/0/audited_events"])
	contains(c, "does not audit event type")
}

test_plaintext_protocols_in_any_spelling if {
	every bad in ["ftp", "FTP", "TELNET", "http", "HTTP/1.1", "http/1.1", " Telnet "] {
		not data.hipaa.transmission_security.compliant with input as _with("phi_systems/0/protocols_in_use", ["TLSv1.3", bad])
	}
	every good in ["https", "HTTPS/1.1", "SFTP", "ftps", "tls 1.3", "SSH"] {
		data.hipaa.transmission_security.compliant with input as _with("phi_systems/0/protocols_in_use", [good])
	}
	some a in data.hipaa.transmission_security.advisories with input as _with("phi_systems/0/protocols_in_use", ["DICOM"])
	contains(a, "'DICOM'")
}
