package iso27001_zero_is_no_limit_test

import rego.v1

# Regrade 2026-12-20, L6: an interval, a timeout or an attempt limit of 0 is "never" or "off", and 0 is below every
# maximum. The lists of key specifications and approved algorithms were counted only.
_fx := data.iso27001_system_acquisition_maintenance_report_test.green_outsourced

_compliant(path, value) if data.iso27001.main.compliance_report.compliant == true with input as json.patch(_fx, [{"op": "replace", "path": path, "value": value}])

test_zero_and_negative if {
	every path in [
		"logon/session_timeout_minutes", "logon/max_failed_attempts", "remote_access/sessions/idle_timeout_minutes",
		"key_management/rotation/max_lifetime_days", "vulnerability_management/scanning/frequency_days",
	] {
		_compliant(path, 1)
		not _compliant(path, 0)
		not _compliant(path, -1)
	}
	every path in ["malware_protection/antivirus/signature_age_days", "clock_sync/max_drift_seconds"] {
		_compliant(path, 0)
		not _compliant(path, -1)
	}
}

test_lists_of_unreadable_entries if {
	every path in ["cryptography/policy/approved_algorithms", "key_management/key_specifications"] {
		every bad in [[null], ["AES-256", ""], [{}]] {
			not _compliant(path, bad)
		}
		_compliant(path, ["AES-256"])
	}
	_compliant("key_management/key_specifications", [{"algorithm": "RSA", "length": 3072}])
}
