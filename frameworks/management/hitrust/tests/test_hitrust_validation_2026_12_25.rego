package hitrust.main_validation_test

import rego.v1

# Validation 2026-12-25: the report names no CSF version and states the HIPAA basis of HC-12.c and HC-17.
test_val_report_names_no_csf_version if {
	r := data.hitrust.main.compliance_report with input as {}
	r.version == null
	not contains(r.framework, "Common Security Framework")
	some v in r.violations
	startswith(v, "HITRUST-HC-12.c")
	contains(v, "not for audit logs")
	not contains(v, "(HIPAA requirement)")
}

test_val_encryption_findings_state_addressable_basis if {
	r := data.hitrust.main.compliance_report with input as {}
	some a in r.violations
	startswith(a, "HITRUST-HC-17.a")
	contains(a, "addressable")
}
