package iso27001_zero_is_no_limit_test

import rego.v1

# Regrade 2026-12-20, L6: an interval, a timeout or an attempt limit of 0 is "never" or "off", and 0 is below every
# maximum. The lists of key specifications and approved algorithms were counted only.
_fx := data.iso27001_system_acquisition_maintenance_report_test.green_outsourced

# the clause package that reads the fact, not the main report: the test stays fast on the oldest supported OPA
_compliant(module, path, value) if {
	_verdict(module) == true with input as json.patch(_fx, [{"op": "replace", "path": path, "value": value}])
}

_verdict("access_control") := data.iso27001.access_control.compliant

_verdict("communications_security") := data.iso27001.communications_security.compliant

_verdict("cryptography") := data.iso27001.cryptography.compliance_report.compliant

_verdict("operations_security") := data.iso27001.operations_security.compliant

test_zero_and_negative if {
	every path, module in {
		"logon/session_timeout_minutes": "access_control",
		"logon/max_failed_attempts": "access_control",
		"remote_access/sessions/idle_timeout_minutes": "communications_security",
		"key_management/rotation/max_lifetime_days": "cryptography",
		"vulnerability_management/scanning/frequency_days": "operations_security",
	} {
		_compliant(module, path, 1)
		not _compliant(module, path, 0)
		not _compliant(module, path, -1)
	}
	every path in ["malware_protection/antivirus/signature_age_days", "clock_sync/max_drift_seconds"] {
		_compliant("operations_security", path, 0)
		not _compliant("operations_security", path, -1)
	}
}

test_lists_of_unreadable_entries if {
	every path in ["cryptography/policy/approved_algorithms", "key_management/key_specifications"] {
		every bad in [[null], ["AES-256", ""], [{}]] {
			not _compliant("cryptography", path, bad)
		}
		_compliant("cryptography", path, ["AES-256"])
	}
	_compliant("cryptography", "key_management/key_specifications", [{"algorithm": "RSA", "length": 3072}])
}

test_an_organization_defined_minimum_of_zero if {
	every name, module in {"password_history_count": "access_control", "event_log_retention_days": "operations_security", "network_log_retention_days": "communications_security"} {
		not _compliant(module, sprintf("iso27001/org_defined/%s", [name]), 0)
	}
}

# 2026-12-25: A.12.6.2 (A.8.19) and A.12.7.1 (A.8.34) were reported and took no part in the verdict.
test_software_restriction_and_audit_controls_decide_operations_security if {
	_compliant("operations_security", "software_restriction/code_signing_required", true)
	not _compliant("operations_security", "software_restriction/code_signing_required", false)
	not _compliant("operations_security", "audit_controls/scope_controlled", false)
	not _compliant("operations_security", "audit_controls/logging/audit_log_protected", "true")
}
