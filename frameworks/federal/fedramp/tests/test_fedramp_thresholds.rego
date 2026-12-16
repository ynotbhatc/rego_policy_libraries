package fedramp.thresholds_test

# Threshold review of 2026-12-04.
#   CA-6: "renew 90 days before expiry" was attributed to FedRAMP CA-6, whose parameter names no lead time. The
#         lead time is input.authorization.renewal_lead_days (library default 90).
#   RA-5: FedRAMP's parameter is "monthly"; "more than 30 days" failed scans run on the same date of two
#         consecutive months (31 days apart).

import data.fedramp.levels_test.all_pass_moderate as fx
import data.fedramp.main
import rego.v1

_set(path, value) := json.patch(fx, [{"op": "add", "path": path, "value": value}])

_passes(inp) if {
	r := main.compliance_report with input as inp
	r.compliant == true
}

_violations(inp) := r.violations if r := main.compliance_report with input as inp

_has(inp, prefix) if {
	some v in _violations(inp)
	startswith(v, prefix)
}

test_fixture_passes if _passes(fx)

test_ca6_default_lead_time_is_90_and_named_as_the_librarys if {
	inp := _set("/authorization/ato_expiry_days", 60)
	not _passes(inp)
	some v in _violations(inp)
	startswith(v, "FedRAMP CA-6: ATO/P-ATO expires in 60 days, inside the 90-day renewal lead time")
	contains(v, "library default, not a FedRAMP parameter")
	not contains(v, "Initiate renewal at least 90 days before expiration")
	_passes(_set("/authorization/ato_expiry_days", 90))
}

test_ca6_lead_time_follows_the_organization_value if {
	short := json.patch(fx, [{"op": "add", "path": "/authorization/ato_expiry_days", "value": 60}, {"op": "add", "path": "/authorization/renewal_lead_days", "value": 45}])
	_passes(short)
	long := json.patch(fx, [{"op": "add", "path": "/authorization/ato_expiry_days", "value": 150}, {"op": "add", "path": "/authorization/renewal_lead_days", "value": 180}])
	not _passes(long)
	some v in _violations(long)
	contains(v, "inside the 180-day renewal lead time (organization-defined, input.authorization.renewal_lead_days)")
}

test_ca6_bad_lead_time_fails_closed if {
	every bad in [0, -1, "90", true] {
		inp := _set("/authorization/renewal_lead_days", bad)
		not _passes(inp)
		_has(inp, "FedRAMP CA-6: evidence invalid — input.authorization.renewal_lead_days must be a number above zero")
	}
}

test_ra5_scan_31_days_ago_is_monthly if {
	_passes(_set("/continuous_monitoring/last_vulnerability_scan_days", 31))
	_passes(_set("/continuous_monitoring/last_vulnerability_scan_days", 0))
}

test_ra5_scan_32_days_ago_is_not_monthly if {
	inp := _set("/continuous_monitoring/last_vulnerability_scan_days", 32)
	not _passes(inp)
	_has(inp, "FedRAMP RA-5: Last vulnerability scan was 32 days ago")
}

test_ra5_negative_or_untyped_scan_age_fails if {
	not _passes(_set("/continuous_monitoring/last_vulnerability_scan_days", -1))
	_has(_set("/continuous_monitoring/last_vulnerability_scan_days", -1), "FedRAMP RA-5: evidence invalid")
	every bad in ["5", null] {
		not _passes(_set("/continuous_monitoring/last_vulnerability_scan_days", bad))
	}
}
