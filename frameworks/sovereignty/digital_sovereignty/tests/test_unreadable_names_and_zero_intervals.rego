package digital_sovereignty.unreadable_names_test

import rego.v1

_fx := data.digital_sovereignty.all_pass_test.digital_sovereignty_all_pass

_compliant(path, value) if data.digital_sovereignty.main.compliance_report.compliant == true with input as json.patch(_fx, [{"op": "replace", "path": path, "value": value}])

test_names if {
	every path in ["encryption_standards/prohibited_algorithms", "geopolitical_risk/regulatory_change_monitoring/jurisdictions_monitored"] {
		_compliant(path, ["DE"])
		every bad in [null, [null], ["DE", " "], [{}], "DE"] {
			not _compliant(path, bad)
		}
	}
}

test_zero_is_no_interval if {
	every path in ["key_management_policies/rotation_frequency_days", "privileged_access_management/review_frequency_days"] {
		_compliant(path, 90)
		not _compliant(path, 0)
		not _compliant(path, -1)
	}
}
