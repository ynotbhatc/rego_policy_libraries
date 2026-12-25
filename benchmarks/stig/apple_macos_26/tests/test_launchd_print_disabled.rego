package stig.apple_macos_26_launchd_test

import rego.v1

import data.stig.apple_macos_26.core
import data.stig.apple_macos_26_test.green_fixture

# DISA (APPL-26-002008, APPL-26-002038): the service must be neither loaded nor listed '"<label>" => enabled' by
# launchctl print-disabled. An enabled label that is not loaded is still a finding; a word other than enabled or
# disabled is evidence that cannot be read.

_with_state(label, state) := json.patch(green_fixture, [{"op": "add", "path": sprintf("/macos/launchd/print_disabled/%s", [label]), "value": state}])

_finding(fs, id) := [f | some f in fs; f.stig_id == id][0]

_rules := {"APPL-26-002008": "org.apache.httpd", "APPL-26-002038": "com.apple.tftpd"}

test_an_enabled_service_that_is_not_loaded_is_open if {
	every id, label in _rules {
		not label in green_fixture.macos.launchd.system_loaded
		f := _finding(core.findings, id) with input as _with_state(label, "enabled")
		f.status == "Open"
		not contains(f.detail, "evidence invalid")
	}
}

test_a_disabled_service_that_is_not_loaded_passes if {
	every id, label in _rules {
		f := _finding(core.findings, id) with input as _with_state(label, "disabled")
		f.status == "Not_a_Finding"
	}
}

test_an_unknown_state_is_open if {
	every id, label in _rules {
		f := _finding(core.findings, id) with input as _with_state(label, "banana")
		f.status == "Open"
		contains(f.detail, "evidence invalid")
	}
}
