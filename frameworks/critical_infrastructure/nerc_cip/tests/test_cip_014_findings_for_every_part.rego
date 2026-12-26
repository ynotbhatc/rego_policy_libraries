package nerc_cip.cip_014_findings_test

import rego.v1

import data.nerc_cip.cip_014 as c
import data.nerc_cip_main_parts_test as parts

# Found 2026-12-26 while building control_results: R1 methodology, R1 station identification (a listed station
# without its attributes) and R2.2 (the timely flag, or a verification older than the assessment cycle) failed their
# part with no finding, so the report was not compliant with violation_count 0. Each now has its own finding.

_patched(ops) := json.patch(parts.all_pass, ops)

_labels(doc) := {v.requirement | some v in c.violations with input as doc}

_compliant(doc) if c.compliant with input as doc

test_fixture_is_compliant if {
	_compliant(parts.all_pass)
}

test_methodology_gap_has_an_r1_finding if {
	doc := _patched([{"op": "replace", "path": "/transmission_risk_assessment/methodology/power_flow_analysis", "value": false}])
	not _compliant(doc)
	_labels(doc) == {"R1"}
}

test_station_without_name_has_an_r1_finding if {
	doc := _patched([{"op": "replace", "path": "/applicable_transmission_stations/0/station_name", "value": ""}])
	not _compliant(doc)
	_labels(doc) == {"R1"}
}

test_untimely_verification_has_an_r2_2_finding if {
	doc := _patched([{"op": "replace", "path": "/transmission_risk_assessment/third_party_verification/timely", "value": false}])
	not _compliant(doc)
	_labels(doc) == {"R2.2"}
}

test_stale_verification_date_has_an_r2_2_finding if {
	doc := _patched([{"op": "replace", "path": "/transmission_risk_assessment/third_party_verification/last_verification_date", "value": "2015-01-01T00:00:00Z"}])
	not _compliant(doc)
	"R2.2" in _labels(doc)
}
