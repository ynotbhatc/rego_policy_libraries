package corporate.backup_test

import rego.v1

# Generated smoke test for frameworks/management/corporate/backup_policy.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_backup_policy_loads_on_empty_input if {
	m := data.corporate.backup with input as {}
	is_object(m)
}

test_backup_policy_fail_closed_on_empty_input if {
	data.corporate.backup.backup_compliant == false with input as {}
	data.corporate.backup.backup_schedule_compliant == false with input as {}
	data.corporate.backup.backup_security_compliant == false with input as {}
	data.corporate.backup.backup_testing_compliant == false with input as {}
	data.corporate.backup.iso27001_backup_compliant == false with input as {}
	data.corporate.backup.offsite_backup_compliant == false with input as {}
	data.corporate.backup.offsite_vendor_compliant == false with input as {}
	data.corporate.backup.pci_dss_backup_compliant == false with input as {}
	data.corporate.backup.recovery_procedures_compliant == false with input as {}
	data.corporate.backup.retention_policy_compliant == false with input as {}
	data.corporate.backup.sox_backup_compliant == false with input as {}
}

test_backup_policy_violations_on_empty_input if {
	count(data.corporate.backup.backup_violations) > 0 with input as {}
	count(data.corporate.backup.evidence_violations) > 0 with input as {}
}
