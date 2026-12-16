package corporate.backup_test

import rego.v1

# Generated smoke test for frameworks/management/corporate/backup_policy.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_backup_policy_loads_on_empty_input if {
	m := data.corporate.backup with input as {}
	is_object(m)
}

# NOT MET (found by gen_tests.py --strengthen): fail_closed_on_empty_input -- true on empty input: backup_security_compliant, backup_testing_compliant, offsite_backup_compliant, offsite_vendor_compliant, recovery_procedures_compliant, retention_policy_compliant

# NOTE (gen_tests.py --strengthen): declared without a `default` and undefined on empty input, so not asserted: backup_schedule_compliant, iso27001_backup_compliant, pci_dss_backup_compliant, sox_backup_compliant

test_backup_policy_fail_closed_on_empty_input if {
	data.corporate.backup.backup_compliant == false with input as {}
}
