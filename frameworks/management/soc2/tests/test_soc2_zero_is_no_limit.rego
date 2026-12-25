package soc2.zero_is_no_limit_test

import rego.v1

# Regrade 2026-12-20, L6: an idle limit or an interval of 0 is "never", and 0 is below every maximum.
_fx := data.soc2.common_criteria_test.fixture

_compliant(path, value) if data.soc2.main.compliance_report.compliant == true with input as json.patch(_fx, [{"op": "replace", "path": path, "value": value}])

test_zero_and_negative if {
	every path in ["remote_access/session_timeout/max_idle_minutes", "access_controls/periodic_reviews/frequency_days", "backup/recovery_testing/frequency_days", "data_processing/transactions/reconciliation/frequency_hours"] {
		_compliant(path, 1)
		not _compliant(path, 0)
		not _compliant(path, -1)
	}
}

test_zero_hours_is_a_notice_time if {
	every path in ["privacy/breach_notification/timeline_compliance/authorities", "privacy/data_subject_requests/response_timeline"] {
		_compliant(path, 0)
		not _compliant(path, -1)
	}
}

test_zones_are_named if {
	_compliant("network_security/segmentation/zones", ["dmz", "internal"])
	every bad in [[null, null], ["dmz", ""], ["dmz", {}], "dmz", {"a": 1, "b": 2}] {
		not _compliant("network_security/segmentation/zones", bad)
	}
}

test_a_retention_commitment_of_zero if {
	not _compliant("soc2/commitments/log_retention_days", 0)
	not _compliant("soc2/commitments/backup_retention_days", 0)
}
