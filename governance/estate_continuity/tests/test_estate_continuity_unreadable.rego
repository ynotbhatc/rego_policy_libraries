package estate_continuity.unreadable_test

import rego.v1

_fx := data.estate_continuity.main_test.all_pass_input

_compliant(op, path, value) if data.estate_continuity.main.compliance_report.compliant == true with input as json.patch(_fx, [{"op": op, "path": path, "value": value}])

test_unreadable_attempt_state_and_config if {
	every bad in [null, "unreachable", [], {}, {"outcome": null}] {
		not _compliant("replace", "hosts/0/last_attempt", bad)
	}
	every bad in [null, 1, ["running"]] {
		not _compliant("replace", "hosts/0/provider_state", bad)
	}
	_compliant("replace", "hosts/0/provider_state", "stopping")
	_compliant("remove", "hosts/0/provider_state", null)
	_compliant("replace", "config", {})
	_compliant("replace", "config", null)
	every bad in [[], "defaults"] {
		not _compliant("replace", "config", bad)
	}
}
