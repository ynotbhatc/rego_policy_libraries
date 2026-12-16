package digital_sovereignty.future_dates_test

import rego.v1

# Threshold review 2026-12-04, G8: a date later than the evaluation time gave a negative age, and a negative age
# is below every "within N days" limit, so future-dated evidence passed. A future date is not evidence that the
# activity was done. No limit is changed by these tests: each rule passes with a date of yesterday and fails with
# a date of tomorrow.
_at(days_from_now) := time.format([time.now_ns() + (days_from_now * 86400000000000), "UTC", "2006-01-02T15:04:05Z07:00"])

_yesterday := _at(-1)

_tomorrow := _at(1)

# network_sovereignty.rego: BGP peer list review
test_bgp_peer_review_dated_tomorrow_fails if {
	not data.digital_sovereignty.network_sovereignty.bgp_peers_reviewed with input as {"bgp_configuration": {"peer_list_reviewed_date": _tomorrow}}
}

test_bgp_peer_review_dated_yesterday_passes if {
	data.digital_sovereignty.network_sovereignty.bgp_peers_reviewed with input as {"bgp_configuration": {"peer_list_reviewed_date": _yesterday}}
}

# data_residency.rego: data flow inventory review
test_data_flow_review_dated_tomorrow_fails if {
	not data.digital_sovereignty.data_residency.data_flow_inventory_maintained with input as {"data_flow_inventory": {"maintained": true, "last_review_date": _tomorrow}}
}

test_data_flow_review_dated_yesterday_passes if {
	data.digital_sovereignty.data_residency.data_flow_inventory_maintained with input as {"data_flow_inventory": {"maintained": true, "last_review_date": _yesterday}}
}

# software_sovereignty.rego: SBOM update, dependency vulnerability scan
test_sbom_update_dated_tomorrow_fails if {
	not data.digital_sovereignty.software_sovereignty.sbom_current with input as {"sbom": {"last_updated": _tomorrow}}
}

test_sbom_update_dated_yesterday_passes if {
	data.digital_sovereignty.software_sovereignty.sbom_current with input as {"sbom": {"last_updated": _yesterday}}
}

_scan(d) := {"dependency_management": {"vulnerability_scanning": {"enabled": true, "last_scan_date": d}}}

test_dependency_scan_dated_tomorrow_fails if {
	not data.digital_sovereignty.software_sovereignty.dependency_vulnerability_scanning with input as _scan(_tomorrow)
}

test_dependency_scan_dated_yesterday_passes if {
	data.digital_sovereignty.software_sovereignty.dependency_vulnerability_scanning with input as _scan(_yesterday)
}

# breach_notification_sovereignty.rego: notification procedure test
_bn(d) := {"breach_notification": {"policy_documented": true, "procedure_tested_date": d, "procedure_test_frequency_days": 365}}

test_procedure_test_dated_tomorrow_fails if {
	not data.digital_sovereignty.breach_notification_sovereignty.notification_procedure_documented with input as _bn(_tomorrow)
}

test_procedure_test_dated_yesterday_passes if {
	data.digital_sovereignty.breach_notification_sovereignty.notification_procedure_documented with input as _bn(_yesterday)
}
