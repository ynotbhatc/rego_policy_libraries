package rhel_8_entrypoint_test

# Every section package of this directory answers at compliance_report with the value of report,
# and is not compliant when no evidence is supplied.

import rego.v1

_input := {"collection_timestamp": "2026-01-01T00:00:00Z", "attest": {}}

test_cis_rhel8_auditd_compliance_report_entrypoint if {
	r := data.cis_rhel8.auditd.compliance_report with input as _input
	r == data.cis_rhel8.auditd.report with input as _input
	empty := data.cis_rhel8.auditd.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rhel8_boot_security_compliance_report_entrypoint if {
	r := data.cis_rhel8.boot_security.compliance_report with input as _input
	r == data.cis_rhel8.boot_security.report with input as _input
	empty := data.cis_rhel8.boot_security.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rhel8_cron_compliance_report_entrypoint if {
	r := data.cis_rhel8.cron.compliance_report with input as _input
	r == data.cis_rhel8.cron.report with input as _input
	empty := data.cis_rhel8.cron.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rhel8_file_permissions_compliance_report_entrypoint if {
	r := data.cis_rhel8.file_permissions.compliance_report with input as _input
	r == data.cis_rhel8.file_permissions.report with input as _input
	empty := data.cis_rhel8.file_permissions.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rhel8_filesystem_compliance_report_entrypoint if {
	r := data.cis_rhel8.filesystem.compliance_report with input as _input
	r == data.cis_rhel8.filesystem.report with input as _input
	empty := data.cis_rhel8.filesystem.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rhel8_initial_setup_compliance_report_entrypoint if {
	r := data.cis_rhel8.initial_setup.compliance_report with input as _input
	r == data.cis_rhel8.initial_setup.report with input as _input
	empty := data.cis_rhel8.initial_setup.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rhel8_logging_compliance_report_entrypoint if {
	r := data.cis_rhel8.logging.compliance_report with input as _input
	r == data.cis_rhel8.logging.report with input as _input
	empty := data.cis_rhel8.logging.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rhel8_network_compliance_report_entrypoint if {
	r := data.cis_rhel8.network.compliance_report with input as _input
	r == data.cis_rhel8.network.report with input as _input
	empty := data.cis_rhel8.network.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rhel8_pam_compliance_report_entrypoint if {
	r := data.cis_rhel8.pam.compliance_report with input as _input
	r == data.cis_rhel8.pam.report with input as _input
	empty := data.cis_rhel8.pam.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rhel8_selinux_compliance_report_entrypoint if {
	r := data.cis_rhel8.selinux.compliance_report with input as _input
	r == data.cis_rhel8.selinux.report with input as _input
	empty := data.cis_rhel8.selinux.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rhel8_services_compliance_report_entrypoint if {
	r := data.cis_rhel8.services.compliance_report with input as _input
	r == data.cis_rhel8.services.report with input as _input
	empty := data.cis_rhel8.services.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rhel8_ssh_compliance_report_entrypoint if {
	r := data.cis_rhel8.ssh.compliance_report with input as _input
	r == data.cis_rhel8.ssh.report with input as _input
	empty := data.cis_rhel8.ssh.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rhel8_sudo_compliance_report_entrypoint if {
	r := data.cis_rhel8.sudo.compliance_report with input as _input
	r == data.cis_rhel8.sudo.report with input as _input
	empty := data.cis_rhel8.sudo.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_rhel8_user_group_compliance_report_entrypoint if {
	r := data.cis_rhel8.user_group.compliance_report with input as _input
	r == data.cis_rhel8.user_group.report with input as _input
	empty := data.cis_rhel8.user_group.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}
