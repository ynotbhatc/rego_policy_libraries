package debian_11_entrypoint_test

# Every section package of this directory answers at compliance_report with the value of report,
# and is not compliant when no evidence is supplied.

import rego.v1

_input := {"collection_timestamp": "2026-01-01T00:00:00Z", "attest": {}}

test_cis_debian_11_apparmor_compliance_report_entrypoint if {
	r := data.cis_debian_11.apparmor.compliance_report with input as _input
	r == data.cis_debian_11.apparmor.report with input as _input
	empty := data.cis_debian_11.apparmor.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_debian_11_auditd_compliance_report_entrypoint if {
	r := data.cis_debian_11.auditd.compliance_report with input as _input
	r == data.cis_debian_11.auditd.report with input as _input
	empty := data.cis_debian_11.auditd.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_debian_11_boot_security_compliance_report_entrypoint if {
	r := data.cis_debian_11.boot_security.compliance_report with input as _input
	r == data.cis_debian_11.boot_security.report with input as _input
	empty := data.cis_debian_11.boot_security.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_debian_11_cron_compliance_report_entrypoint if {
	r := data.cis_debian_11.cron.compliance_report with input as _input
	r == data.cis_debian_11.cron.report with input as _input
	empty := data.cis_debian_11.cron.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_debian_11_file_permissions_compliance_report_entrypoint if {
	r := data.cis_debian_11.file_permissions.compliance_report with input as _input
	r == data.cis_debian_11.file_permissions.report with input as _input
	empty := data.cis_debian_11.file_permissions.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_debian_11_initial_setup_compliance_report_entrypoint if {
	r := data.cis_debian_11.initial_setup.compliance_report with input as _input
	r == data.cis_debian_11.initial_setup.report with input as _input
	empty := data.cis_debian_11.initial_setup.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_debian_11_logging_compliance_report_entrypoint if {
	r := data.cis_debian_11.logging.compliance_report with input as _input
	r == data.cis_debian_11.logging.report with input as _input
	empty := data.cis_debian_11.logging.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_debian_11_network_compliance_report_entrypoint if {
	r := data.cis_debian_11.network.compliance_report with input as _input
	r == data.cis_debian_11.network.report with input as _input
	empty := data.cis_debian_11.network.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_debian_11_pam_compliance_report_entrypoint if {
	r := data.cis_debian_11.pam.compliance_report with input as _input
	r == data.cis_debian_11.pam.report with input as _input
	empty := data.cis_debian_11.pam.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_debian_11_services_compliance_report_entrypoint if {
	r := data.cis_debian_11.services.compliance_report with input as _input
	r == data.cis_debian_11.services.report with input as _input
	empty := data.cis_debian_11.services.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_debian_11_ssh_compliance_report_entrypoint if {
	r := data.cis_debian_11.ssh.compliance_report with input as _input
	r == data.cis_debian_11.ssh.report with input as _input
	empty := data.cis_debian_11.ssh.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_debian_11_sudo_compliance_report_entrypoint if {
	r := data.cis_debian_11.sudo.compliance_report with input as _input
	r == data.cis_debian_11.sudo.report with input as _input
	empty := data.cis_debian_11.sudo.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}

test_cis_debian_11_user_group_compliance_report_entrypoint if {
	r := data.cis_debian_11.user_group.compliance_report with input as _input
	r == data.cis_debian_11.user_group.report with input as _input
	empty := data.cis_debian_11.user_group.compliance_report with input as {}
	empty.compliant == false
	count(empty.violations) > 0
}
