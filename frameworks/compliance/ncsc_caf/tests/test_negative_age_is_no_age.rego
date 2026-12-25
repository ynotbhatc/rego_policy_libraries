package ncsc_caf.negative_age_test

import rego.v1

# An age or a response time below 0 is no measurement; it was under every maximum.
_fx := data.ncsc_caf.all_pass_test.caf_all_pass

_compliant(path, value) if data.ncsc_caf.main.compliance_report.assessed_outcomes_compliant == true with input as json.patch(_fx, [{"op": "replace", "path": path, "value": value}])

test_negative_values_do_not_pass if {
	every path in [
		"asset_management/last_audit_days", "stored_data/restore_test_days", "resilience/backups/backup_age_hours",
		"system_security/vulnerability_management/critical_patch_age_days", "security_monitoring/threat_intel/last_update_hours",
		"incident_response/exercises/last_exercise_days",
	] {
		_compliant(path, 0)
		not _compliant(path, -1)
	}
}
