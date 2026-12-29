package amazon_linux_2023_entrypoint_test

# Every section package of this directory answers at compliance_report with the value of report,
# and is not compliant when no evidence is supplied.

import rego.v1

_input := {"collection_timestamp": "2026-01-01T00:00:00Z", "attest": {}}

test_cis_amazon_linux_2023_auditd_compliance_report_entrypoint if {
	r := data.cis_amazon_linux_2023.auditd.compliance_report with input as _input
	r == data.cis_amazon_linux_2023.auditd.report with input as _input
	empty := data.cis_amazon_linux_2023.auditd.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_amazon_linux_2023_boot_security_compliance_report_entrypoint if {
	r := data.cis_amazon_linux_2023.boot_security.compliance_report with input as _input
	r == data.cis_amazon_linux_2023.boot_security.report with input as _input
	empty := data.cis_amazon_linux_2023.boot_security.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_amazon_linux_2023_cron_compliance_report_entrypoint if {
	r := data.cis_amazon_linux_2023.cron.compliance_report with input as _input
	r == data.cis_amazon_linux_2023.cron.report with input as _input
	empty := data.cis_amazon_linux_2023.cron.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_amazon_linux_2023_file_permissions_compliance_report_entrypoint if {
	r := data.cis_amazon_linux_2023.file_permissions.compliance_report with input as _input
	r == data.cis_amazon_linux_2023.file_permissions.report with input as _input
	empty := data.cis_amazon_linux_2023.file_permissions.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_amazon_linux_2023_filesystem_compliance_report_entrypoint if {
	r := data.cis_amazon_linux_2023.filesystem.compliance_report with input as _input
	r == data.cis_amazon_linux_2023.filesystem.report with input as _input
	empty := data.cis_amazon_linux_2023.filesystem.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_amazon_linux_2023_initial_setup_compliance_report_entrypoint if {
	r := data.cis_amazon_linux_2023.initial_setup.compliance_report with input as _input
	r == data.cis_amazon_linux_2023.initial_setup.report with input as _input
	empty := data.cis_amazon_linux_2023.initial_setup.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_amazon_linux_2023_logging_compliance_report_entrypoint if {
	r := data.cis_amazon_linux_2023.logging.compliance_report with input as _input
	r == data.cis_amazon_linux_2023.logging.report with input as _input
	empty := data.cis_amazon_linux_2023.logging.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_amazon_linux_2023_network_compliance_report_entrypoint if {
	r := data.cis_amazon_linux_2023.network.compliance_report with input as _input
	r == data.cis_amazon_linux_2023.network.report with input as _input
	empty := data.cis_amazon_linux_2023.network.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_amazon_linux_2023_pam_compliance_report_entrypoint if {
	r := data.cis_amazon_linux_2023.pam.compliance_report with input as _input
	r == data.cis_amazon_linux_2023.pam.report with input as _input
	empty := data.cis_amazon_linux_2023.pam.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_amazon_linux_2023_selinux_compliance_report_entrypoint if {
	r := data.cis_amazon_linux_2023.selinux.compliance_report with input as _input
	r == data.cis_amazon_linux_2023.selinux.report with input as _input
	empty := data.cis_amazon_linux_2023.selinux.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_amazon_linux_2023_services_compliance_report_entrypoint if {
	r := data.cis_amazon_linux_2023.services.compliance_report with input as _input
	r == data.cis_amazon_linux_2023.services.report with input as _input
	empty := data.cis_amazon_linux_2023.services.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_amazon_linux_2023_ssh_compliance_report_entrypoint if {
	r := data.cis_amazon_linux_2023.ssh.compliance_report with input as _input
	r == data.cis_amazon_linux_2023.ssh.report with input as _input
	empty := data.cis_amazon_linux_2023.ssh.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_amazon_linux_2023_sudo_compliance_report_entrypoint if {
	r := data.cis_amazon_linux_2023.sudo.compliance_report with input as _input
	r == data.cis_amazon_linux_2023.sudo.report with input as _input
	empty := data.cis_amazon_linux_2023.sudo.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_amazon_linux_2023_user_group_compliance_report_entrypoint if {
	r := data.cis_amazon_linux_2023.user_group.compliance_report with input as _input
	r == data.cis_amazon_linux_2023.user_group.report with input as _input
	empty := data.cis_amazon_linux_2023.user_group.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}
