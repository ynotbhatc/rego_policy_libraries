package ubuntu_20_04_entrypoint_test

# Every section package of this directory answers at compliance_report with the value of report,
# and is not compliant when no evidence is supplied.

import rego.v1

_input := {"collection_timestamp": "2026-01-01T00:00:00Z", "attest": {}}

test_cis_ubuntu_20_04_apparmor_compliance_report_entrypoint if {
	r := data.cis_ubuntu_20_04.apparmor.compliance_report with input as _input
	r == data.cis_ubuntu_20_04.apparmor.report with input as _input
	empty := data.cis_ubuntu_20_04.apparmor.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_ubuntu_20_04_auditd_compliance_report_entrypoint if {
	r := data.cis_ubuntu_20_04.auditd.compliance_report with input as _input
	r == data.cis_ubuntu_20_04.auditd.report with input as _input
	empty := data.cis_ubuntu_20_04.auditd.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_ubuntu_20_04_boot_security_compliance_report_entrypoint if {
	r := data.cis_ubuntu_20_04.boot_security.compliance_report with input as _input
	r == data.cis_ubuntu_20_04.boot_security.report with input as _input
	empty := data.cis_ubuntu_20_04.boot_security.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_ubuntu_20_04_cron_compliance_report_entrypoint if {
	r := data.cis_ubuntu_20_04.cron.compliance_report with input as _input
	r == data.cis_ubuntu_20_04.cron.report with input as _input
	empty := data.cis_ubuntu_20_04.cron.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_ubuntu_20_04_file_permissions_compliance_report_entrypoint if {
	r := data.cis_ubuntu_20_04.file_permissions.compliance_report with input as _input
	r == data.cis_ubuntu_20_04.file_permissions.report with input as _input
	empty := data.cis_ubuntu_20_04.file_permissions.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_ubuntu_20_04_initial_setup_compliance_report_entrypoint if {
	r := data.cis_ubuntu_20_04.initial_setup.compliance_report with input as _input
	r == data.cis_ubuntu_20_04.initial_setup.report with input as _input
	empty := data.cis_ubuntu_20_04.initial_setup.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_ubuntu_20_04_logging_compliance_report_entrypoint if {
	r := data.cis_ubuntu_20_04.logging.compliance_report with input as _input
	r == data.cis_ubuntu_20_04.logging.report with input as _input
	empty := data.cis_ubuntu_20_04.logging.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_ubuntu_20_04_network_compliance_report_entrypoint if {
	r := data.cis_ubuntu_20_04.network.compliance_report with input as _input
	r == data.cis_ubuntu_20_04.network.report with input as _input
	empty := data.cis_ubuntu_20_04.network.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_ubuntu_20_04_pam_compliance_report_entrypoint if {
	r := data.cis_ubuntu_20_04.pam.compliance_report with input as _input
	r == data.cis_ubuntu_20_04.pam.report with input as _input
	empty := data.cis_ubuntu_20_04.pam.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_ubuntu_20_04_services_compliance_report_entrypoint if {
	r := data.cis_ubuntu_20_04.services.compliance_report with input as _input
	r == data.cis_ubuntu_20_04.services.report with input as _input
	empty := data.cis_ubuntu_20_04.services.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_ubuntu_20_04_ssh_compliance_report_entrypoint if {
	r := data.cis_ubuntu_20_04.ssh.compliance_report with input as _input
	r == data.cis_ubuntu_20_04.ssh.report with input as _input
	empty := data.cis_ubuntu_20_04.ssh.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_ubuntu_20_04_sudo_compliance_report_entrypoint if {
	r := data.cis_ubuntu_20_04.sudo.compliance_report with input as _input
	r == data.cis_ubuntu_20_04.sudo.report with input as _input
	empty := data.cis_ubuntu_20_04.sudo.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_ubuntu_20_04_user_group_compliance_report_entrypoint if {
	r := data.cis_ubuntu_20_04.user_group.compliance_report with input as _input
	r == data.cis_ubuntu_20_04.user_group.report with input as _input
	empty := data.cis_ubuntu_20_04.user_group.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}
