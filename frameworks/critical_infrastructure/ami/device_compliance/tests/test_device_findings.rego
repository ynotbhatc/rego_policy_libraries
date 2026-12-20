# Every check that is not met has a finding, and no list of devices leaves the report undefined.
package ami.device.findings_test

import rego.v1

_doc(devices) := {"device_standards": {"minimum_firmware_version": "2.0.0"}, "devices": devices}

test_devices_without_an_id_or_with_the_same_id_still_report if {
	every devices in [
		[{"firmware": {"version": "1.0.0"}}, {"firmware": {"version": "3.0.0"}}],
		[{"device_id": null}, {}],
		[{"device_id": "a", "firmware": {"version": "1.0.0"}}, {"device_id": "a", "firmware": {"version": "3.0.0"}}],
	] {
		r := data.ami_device.main.compliance_report with input as _doc(devices)
		r.compliant == false
		count(r.violations) > 0
	}
}

test_each_unmet_check_is_named if {
	every section in ["firmware", "certificate", "key_management", "communications", "security"] {
		every bad in [null, "x", {}] {
			r := data.ami_device.main.compliance_report with input as _doc([{"device_id": "m", section: bad}])
			r.passed_controls == 0
			count(r.violations) >= 14
		}
	}
}
