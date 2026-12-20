package security.crypto_miner_detection_unassessed_test

import rego.v1

clean := {"running_processes": [], "installed_packages": [], "network_connections": [], "systemd_services": [], "cron_jobs": [], "suspicious_files": []}

test_clean_host_passes_every_control if {
	r := data.crypto_miner_detection.main.compliance_report with input as clean
	r.total_controls == 7
	r.passed_controls == 7
	r.failed_controls == 0
}

test_empty_and_null_lists_pass_nothing if {
	every inp in [{}, {"running_processes": null, "cron_jobs": null}, {"running_processes": [null], "installed_packages": [{"name": null}]}] {
		r := data.crypto_miner_detection.main.compliance_report with input as inp
		r.passed_controls == 0
		r.failed_controls == r.total_controls
	}
}

# one list missing: only the controls that read it are failed
test_missing_cron_list_fails_only_the_cron_control if {
	r := data.crypto_miner_detection.main.compliance_report with input as object.remove(clean, ["cron_jobs"])
	r.failed_controls == 1
	r.passed_controls == 6
}

test_missing_network_list_fails_both_network_controls if {
	r := data.crypto_miner_detection.main.compliance_report with input as object.remove(clean, ["network_connections"])
	r.failed_controls == 2
}
