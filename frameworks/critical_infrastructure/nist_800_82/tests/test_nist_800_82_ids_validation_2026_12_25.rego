package nist_800_82.ids_validation_test

import rego.v1

# Validation 2026-12-25: SP 800-53 Rev. 5 ids — wireless AC-18, monitoring SI-4, counterfeit hardware SR-11.

test_corrected_ids_on_empty_input if {
	r := data.nist_800_82.main.compliance_report with input as {}
	some w in r.violations
	startswith(w, "NIST 800-82 AC-18(OT): Wireless access")
	some m in r.violations
	startswith(m, "NIST 800-82 SI-4(OT): Continuous monitoring")
	some c in r.violations
	startswith(c, "NIST 800-82 SR-11(OT): Process not established to detect counterfeit")
	every v in r.violations {
		not contains(v, "SC-8(OT)")
		not contains(v, "AU-2(OT)")
		not contains(v, "SR-4(OT)")
	}
}

test_family_summary_files_wireless_under_network_and_monitoring_under_si_4 if {
	r := data.nist_800_82.main.compliance_report with input as {}
	some w in r.control_family_summary.network_architecture
	contains(w, "AC-18(OT)")
	every a in r.control_family_summary.access_control {
		not contains(a, "AC-18")
	}
	count([m | some m in r.control_family_summary.monitoring; contains(m, "SI-4(OT)")]) == 2
}
