package tsa_pipeline_unreadable_lists_test

import rego.v1

# Regrade 2026-12-20, M4 class: nine evidence lists kept the entries that are objects and dropped the rest without a
# finding, and an absent list read as "there are none".
_fx := data.tsa_pipeline_acceptance_r3.fx

_lists := {
	"incident_reporting/incidents": "II.C.3",
	"access_control/identification_authentication/components_exempt_from_reset": "III.C.1.b",
	"access_control/shared_accounts/accounts": "III.C.4",
	"critical_cyber_systems/managed_security_service_providers": "II.A.3",
	"critical_cyber_systems/authorized_representatives": "II.A.4",
	"implementation_plan/amendments/pending_permanent_changes": "VI.C",
	"implementation_plan/amendments/denials": "VI.F",
	"network_segmentation/external_connections/connections": "III.B.1.b",
	"patch_management/unpatchable_systems": "III.E.3",
}

_report(patch) := r if r := data.tsa_pipeline.main.compliance_report with input as json.patch(_fx, [patch])

test_a_list_that_is_not_a_list if {
	every path, paragraph in _lists {
		every patch in [
			{"op": "remove", "path": path},
			{"op": "replace", "path": path, "value": null},
			{"op": "replace", "path": path, "value": "none"},
			{"op": "replace", "path": path, "value": {}},
		] {
			r := _report(patch)
			r.compliant == false
			r.violation_count == 1
			some v in r.violations
			contains(v, sprintf("%s: evidence missing", [paragraph]))
		}
		_report({"op": "replace", "path": path, "value": []}).compliant == true
	}
}

test_an_entry_that_is_not_an_object if {
	every path, _ in object.union(_lists, {"cybersecurity_coordinator/alternates": "", "critical_cyber_systems/systems": "", "network_segmentation/zones/boundaries": ""}) {
		every entry in [null, "entry"] {
			r := _report({"op": "add", "path": sprintf("%s/-", [path]), "value": entry})
			r.compliant == false
			every v in r.violations {
				contains(v, "not an object")
			}
		}
	}
}

test_coordinator_fields_are_texts if {
	every who in ["primary", "alternates/0"] {
		every field in ["name", "title", "phone", "email"] {
			every bad in [null, "", " ", true, {}] {
				_report({"op": "replace", "path": sprintf("cybersecurity_coordinator/%s/%s", [who, field]), "value": bad}).compliant == false
			}
		}
	}
	_report({"op": "replace", "path": "cybersecurity_coordinator/primary/phone", "value": 5551234567}).compliant == true
}

test_a_negative_measurement_is_not_one if {
	every path in [
		"incident_reporting/incidents/0/hours_to_report",
		"implementation_plan/amendments/denials/0/days_since_denial",
		"implementation_plan/amendments/pending_permanent_changes/0/days_since_effective",
		"incident_response_plan/exercises/months_since_last_exercise",
		"records/activity_snapshot/packet_capture_max_hours",
		"cybersecurity_coordinator/days_since_information_change",
	] {
		_report({"op": "replace", "path": path, "value": -1}).compliant == false
		_zero_ok(path, _report({"op": "replace", "path": path, "value": 0}).compliant)
	}
}

# A packet capture capacity of 0 hours cannot produce the up-to-24-hour capture TSA may direct (validation 2026-12-25).
_zero_ok("records/activity_snapshot/packet_capture_max_hours", c) if c == false

_zero_ok(path, c) if {
	path != "records/activity_snapshot/packet_capture_max_hours"
	c == true
}

test_a_change_of_zero_days if {
	_report({"op": "replace", "path": "implementation_plan/amendments/pending_permanent_changes/0/duration_days", "value": 0}).compliant == false
	_report({"op": "replace", "path": "implementation_plan/amendments/pending_permanent_changes/0/duration_days", "value": 30}).compliant == true
}
