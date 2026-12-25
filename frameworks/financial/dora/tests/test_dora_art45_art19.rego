# Validation 2026-12-25: Art.45 is permissive (only Art.45(3) notification binds a participant), and the
# initial notification has two limits under Delegated Regulation (EU) 2025/301 Art.5(1)(a).
package dora.art45_art19_test

import rego.v1

import data.dora.counts_test._level1_pass as ok
import data.dora.main

_l1_failed(inp) := n if {
	r := main.compliance_report with input as inp
	n := r.control_summary.level_1_regulation_2022_2554.failed_controls
}

test_no_sharing_arrangement_is_not_a_breach if {
	inp := json.patch(ok, [{"op": "replace", "path": "/information_sharing/arrangements", "value": {"in_place": false}}])
	_l1_failed(inp) == 0
	v := main.violations with input as inp
	every m in v {
		not startswith(m, "DORA Art.45:")
	}
}

test_participant_must_notify_authority if {
	inp := json.patch(ok, [{"op": "replace", "path": "/information_sharing/arrangements", "value": {"in_place": true}}])
	_l1_failed(inp) == 1
	v := main.violations with input as inp
	"DORA Art.45: Participation in cyber threat information-sharing arrangements not notified to the competent authority (Art.45(3))" in v
}

test_participant_that_notified_passes if {
	_l1_failed(ok) == 0
}

test_unstated_participation_fails_closed if {
	every arr in [{}, {"in_place": "false"}, {"in_place": null}] {
		inp := json.patch(ok, [{"op": "replace", "path": "/information_sharing/arrangements", "value": arr}])
		_l1_failed(inp) == 1
		v := main.violations with input as inp
		some m in v
		startswith(m, "DORA Art.45: Participation in cyber threat information-sharing arrangements not stated")
	}
}

test_initial_notification_needs_the_24_hour_limit_too if {
	inp := json.patch(ok, [{"op": "replace", "path": "/incident_reporting/initial_notification", "value": {"within_4_hours": true, "within_24_hours_of_awareness": false}}])
	_l1_failed(inp) == 1
	missing := json.patch(ok, [{"op": "replace", "path": "/incident_reporting/initial_notification", "value": {"within_4_hours": true}}])
	_l1_failed(missing) == 1
	late := json.patch(ok, [{"op": "replace", "path": "/incident_reporting/initial_notification", "value": {"within_4_hours": false, "within_24_hours_of_awareness": true}}])
	_l1_failed(late) == 1
}
