# An upper limit alone accepted 0 and negative values, which mean "no timeout" or are no threshold at all.
package ami.nist_ir7628.lower_bound_test

import rego.v1

test_session_timeout_of_zero_or_less_fails if {
	every v in [0, -1] {
		doc := {"access_control": {"sessions": {"secure_tokens": true, "timeout_minutes": v, "concurrent_sessions_limited": true}}}
		not data.ami.nist_ir7628.access_control.session_management_secure with input as doc
	}
	ok := {"access_control": {"sessions": {"secure_tokens": true, "timeout_minutes": 15, "concurrent_sessions_limited": true}}}
	data.ami.nist_ir7628.access_control.session_management_secure with input as ok
}

test_audit_storage_threshold_of_zero_or_less_fails if {
	every v in [0, -1] {
		doc := {"audit": {"storage": {"capacity_monitoring_enabled": true, "alert_threshold_percent": v, "auto_archive_enabled": true}}}
		not data.ami.nist_ir7628.audit.audit_capacity_managed with input as doc
	}
}
