package stig.vmware_vsphere_8_test

import data.stig.vmware_vsphere_8
import rego.v1

test_report_wellformed_on_empty_input if {
	report := vmware_vsphere_8.stig_assessment with input as {}
	is_object(report)
	report.summary.total_findings > 0
}

green_fixture := {
	"esxi": {
		"lockdown_mode_enabled": true,
		"ssh_fips_140_2_enabled": true,
		"advanced_settings": {
			"Security.PasswordQualityControl": "similar=deny retry=3 min=disabled,disabled,disabled,disabled,15",
			"UserVars.ESXiShellInteractiveTimeOut": 900,
		},
		"audit_storage_one_week_allocated": true,
		"ntp_authoritative_source_configured": true,
		"vib_acceptance_partner_or_stricter": true,
		"vmotion_vlan_isolated": true,
		"vswitch_mac_changes_rejected": true,
		"patches_current": true,
	},
}

test_fully_compliant_on_green_fixture if {
	report := vmware_vsphere_8.stig_assessment with input as green_fixture
	report.summary.fully_compliant == true
}

test_main_alias_fail_closed_on_empty if {
	rep := data.stig.vmware_vsphere_8.main.compliance_report with input as {}
	rep.compliant == false
	rep.facts_supplied == false
}
