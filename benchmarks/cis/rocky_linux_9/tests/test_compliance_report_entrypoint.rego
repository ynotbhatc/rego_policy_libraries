package rocky_linux_9_entrypoint_test

# Every section package of this directory answers at compliance_report with the value of report,
# and is not compliant when no evidence is supplied.

import rego.v1

_input := {"collection_timestamp": "2026-01-01T00:00:00Z", "attest": {}}

test_cis_rocky_linux_9_auditd_compliance_report_entrypoint if {
	r := data.cis_rocky_linux_9.auditd.compliance_report with input as _input
	r == data.cis_rocky_linux_9.auditd.report with input as _input
	empty := data.cis_rocky_linux_9.auditd.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rocky_linux_9_boot_security_compliance_report_entrypoint if {
	r := data.cis_rocky_linux_9.boot_security.compliance_report with input as _input
	r == data.cis_rocky_linux_9.boot_security.report with input as _input
	empty := data.cis_rocky_linux_9.boot_security.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rocky_linux_9_cron_compliance_report_entrypoint if {
	r := data.cis_rocky_linux_9.cron.compliance_report with input as _input
	r == data.cis_rocky_linux_9.cron.report with input as _input
	empty := data.cis_rocky_linux_9.cron.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rocky_linux_9_file_permissions_compliance_report_entrypoint if {
	r := data.cis_rocky_linux_9.file_permissions.compliance_report with input as _input
	r == data.cis_rocky_linux_9.file_permissions.report with input as _input
	empty := data.cis_rocky_linux_9.file_permissions.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rocky_linux_9_filesystem_compliance_report_entrypoint if {
	r := data.cis_rocky_linux_9.filesystem.compliance_report with input as _input
	r == data.cis_rocky_linux_9.filesystem.report with input as _input
	empty := data.cis_rocky_linux_9.filesystem.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rocky_linux_9_initial_setup_compliance_report_entrypoint if {
	r := data.cis_rocky_linux_9.initial_setup.compliance_report with input as _input
	r == data.cis_rocky_linux_9.initial_setup.report with input as _input
	empty := data.cis_rocky_linux_9.initial_setup.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rocky_linux_9_logging_compliance_report_entrypoint if {
	r := data.cis_rocky_linux_9.logging.compliance_report with input as _input
	r == data.cis_rocky_linux_9.logging.report with input as _input
	empty := data.cis_rocky_linux_9.logging.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rocky_linux_9_network_compliance_report_entrypoint if {
	r := data.cis_rocky_linux_9.network.compliance_report with input as _input
	r == data.cis_rocky_linux_9.network.report with input as _input
	empty := data.cis_rocky_linux_9.network.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rocky_linux_9_pam_compliance_report_entrypoint if {
	r := data.cis_rocky_linux_9.pam.compliance_report with input as _input
	r == data.cis_rocky_linux_9.pam.report with input as _input
	empty := data.cis_rocky_linux_9.pam.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rocky_linux_9_selinux_compliance_report_entrypoint if {
	r := data.cis_rocky_linux_9.selinux.compliance_report with input as _input
	r == data.cis_rocky_linux_9.selinux.report with input as _input
	empty := data.cis_rocky_linux_9.selinux.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rocky_linux_9_services_compliance_report_entrypoint if {
	r := data.cis_rocky_linux_9.services.compliance_report with input as _input
	r == data.cis_rocky_linux_9.services.report with input as _input
	empty := data.cis_rocky_linux_9.services.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rocky_linux_9_ssh_compliance_report_entrypoint if {
	r := data.cis_rocky_linux_9.ssh.compliance_report with input as _input
	r == data.cis_rocky_linux_9.ssh.report with input as _input
	empty := data.cis_rocky_linux_9.ssh.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rocky_linux_9_sudo_compliance_report_entrypoint if {
	r := data.cis_rocky_linux_9.sudo.compliance_report with input as _input
	r == data.cis_rocky_linux_9.sudo.report with input as _input
	empty := data.cis_rocky_linux_9.sudo.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rocky_linux_9_user_group_compliance_report_entrypoint if {
	r := data.cis_rocky_linux_9.user_group.compliance_report with input as _input
	r == data.cis_rocky_linux_9.user_group.report with input as _input
	empty := data.cis_rocky_linux_9.user_group.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}
