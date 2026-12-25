package estate_continuity.unreadable_test

import rego.v1

_fx := data.estate_continuity.main_test.all_pass_input

_compliant(op, path, value) if data.estate_continuity.main.compliance_report.compliant == true with input as json.patch(_fx, [{"op": op, "path": path, "value": value}])

test_unreadable_attempt_state_and_config if {
	every bad in [null, "unreachable", [], {}, {"outcome": null}, {"outcome": "zzz"}] {
		not _compliant("replace", "hosts/0/last_attempt", bad)
	}
	every bad in [null, 1, ["running"], "", "TERMINATED"] {
		not _compliant("replace", "hosts/0/provider_state", bad)
	}
	_compliant("replace", "hosts/0/provider_state", "stopping")
	_compliant("replace", "hosts/0/provider_state", "Running")
	_compliant("replace", "hosts/0/last_attempt", {"outcome": "OK", "hours_ago": 1})
	every bad in [-1, "3", true] {
		not _compliant("replace", "hosts/0/hours_since_evaluated", bad)
	}
	_compliant("replace", "hosts/0/hours_since_evaluated", -0.01)
	every key in ["stale_after_hours", "freshness_hours"] {
		every bad in ["1", 0, -1, true] {
			not _compliant("replace", sprintf("config/%s", [key]), bad)
		}
		_compliant("replace", sprintf("config/%s", [key]), null)
	}
	_compliant("remove", "hosts/0/provider_state", null)
	_compliant("replace", "config", {})
	_compliant("replace", "config", null)
	every bad in [[], "defaults"] {
		not _compliant("replace", "config", bad)
	}
}

# passed + failed + not applicable + pending = total, also when the only finding belongs to no host
test_counts_add_up if {
	every doc in [_fx, {}, {"hosts": []}, object.union(_fx, {"config": "defaults"}), {"hosts": [{"name": "n", "in_inventory": true, "hours_since_first_seen": 1}]}, {"hosts": [null]}] {
		r := data.estate_continuity.main.compliance_report with input as doc
		((r.passed_controls + r.failed_controls) + r.not_applicable_controls) + r.pending_controls == r.total_controls
		r.compliant == (r.failed_controls == 0)
	}
	fx := data.estate_continuity.main.compliance_report with input as _fx
	fx.total_controls == count(_fx.hosts)
	fx.pending_controls > 0
}
