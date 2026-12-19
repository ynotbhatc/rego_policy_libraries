# All-pass fixture for ami_device.main: a one-meter fleet on which every device check passes.
#
# `all_pass_fleet` holds every field ami.device.compliance reads (device_standards, and per device the
# firmware, certificate, key_management, communications and security facts). Dates are computed from the
# evaluation time, so the fixture never expires: the key rotation is yesterday, the certificate expires in a year.
package ami_device.all_pass_test

import data.ami_device.main
import rego.v1

_day_ns := 86400000000000

_at(days_from_now) := time.format([time.now_ns() + (days_from_now * _day_ns), "UTC", "2006-01-02T15:04:05Z07:00"])

all_pass_fleet := {
	"device_standards": {"minimum_firmware_version": "2.0.0"},
	"devices": [{
		"device_id": "meter-0001",
		"firmware": {
			"version": "2.1.0",
			"signature_valid": true,
			"signature_algorithm": "ECDSA-P256",
			"ota_update_signing_required": true,
			"unsigned_updates_blocked": true,
			"rollback_protection": true,
		},
		"certificate": {"expiry_date": _at(365), "algorithm": "ECDSA-P256"},
		"key_management": {"last_rotation_date": _at(-1), "secure_storage": "TPM"},
		"communications": {
			"encrypted": true,
			"encryption_mode": "AES-256-GCM",
			"mutual_authentication": true,
			"encryption_algorithms": ["AES-256"],
		},
		"security": {
			"tamper_status": "ok",
			"tamper_detection_enabled": true,
			"tamper_detection_status": "operational",
			"secure_boot": true,
		},
	}],
}

_patched(path, value) := json.patch(all_pass_fleet, [{"op": "replace", "path": path, "value": value}])

test_all_pass_fleet_is_compliant if {
	r := main.compliance_report with input as all_pass_fleet
	r.compliant == true
	r.violations == []
	r.violation_count == 0
	r.total_controls > 0
}

test_all_pass_fleet_old_firmware_names_the_control if {
	r := main.compliance_report with input as _patched("/devices/0/firmware/version", "1.9.0")
	r.compliant == false
	some v in r.violations
	contains(v, "Firmware 1.9.0 is below minimum")
}

test_all_pass_fleet_weak_cipher_names_the_control if {
	r := main.compliance_report with input as _patched("/devices/0/communications/encryption_algorithms", ["AES-256", "RC4"])
	r.compliant == false
	some v in r.violations
	contains(v, "Prohibited encryption algorithms")
}

test_all_pass_fleet_stale_key_rotation_names_the_control if {
	r := main.compliance_report with input as _patched("/devices/0/key_management/last_rotation_date", _at(-120))
	r.compliant == false
	some v in r.violations
	contains(v, "Key rotation overdue")
}

test_all_pass_fleet_secure_boot_as_string_names_the_control if {
	r := main.compliance_report with input as _patched("/devices/0/security/secure_boot", "true")
	r.compliant == false
	some v in r.violations
	contains(v, "Secure boot not enabled")
}

test_all_pass_fleet_without_device_standards_is_not_compliant if {
	r := main.compliance_report with input as object.remove(all_pass_fleet, ["device_standards"])
	r.compliant == false
	some v in r.violations
	contains(v, "device_standards.minimum_firmware_version is not supplied")
}

test_all_pass_fleet_null_device_standards_is_not_compliant if {
	r := main.compliance_report with input as object.union(all_pass_fleet, {"device_standards": null})
	r.compliant == false
}

test_all_pass_fleet_firmware_without_version_is_not_compliant if {
	r := main.compliance_report with input as json.patch(all_pass_fleet, [{"op": "remove", "path": "/devices/0/firmware/version"}])
	r.compliant == false
}
