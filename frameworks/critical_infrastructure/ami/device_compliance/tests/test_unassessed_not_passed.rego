package ami.device.unassessed_test

import rego.v1

# A check nobody could assess is not a passed check (scripts/check_bad_input_fails.py, unassessed-pass).
test_no_device_list_passes_nothing if {
	every inp in [{}, {"devices": null}, {"devices": []}, {"devices": [null]}] {
		r := data.ami_device.main.compliance_report with input as inp
		r.passed_controls == 0
		r.failed_controls == r.total_controls
		r.compliant == false
	}
}

test_device_of_nulls_passes_nothing if {
	d := {"device_id": null, "firmware": {"version": null}, "certificate": {"expiry_date": null, "algorithm": null}, "key_management": {"last_rotation_date": null, "secure_storage": null}, "communications": {"encrypted": null, "encryption_algorithms": [null], "encryption_mode": null, "mutual_authentication": null}, "security": {"secure_boot": null, "tamper_status": null, "tamper_detection_enabled": null, "tamper_detection_status": null}}
	r := data.ami_device.main.compliance_report with input as {"devices": [d], "device_standards": {"minimum_firmware_version": null}}
	r.passed_controls == 0
	r.failed_controls == 16
}
