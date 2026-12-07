# NIST CSF 2.0 with the shipped crosswalk: real STIG rule ids, the DISA map and NIST's nist_csf_2_0 map (OLIR 186).
# Needs the whole library loaded (the module, crosswalk/ and its data), as CI runs it.
package tests.crosswalk_csf_test

import rego.v1

import data.nist.csf.main
import data.nist.csf.main_test._green

_with(rule, status) := object.union(_green, {"findings": [{"stig_id": rule, "status": status}]})

# RHEL-09-411075 (account lockout) -> AC-7 (DISA) -> PR.AA-03 (one of ten informative references; fact checks).
# RHEL-09-211010 -> CM-6 (DISA) -> PR.PS-01 and DE.CM-09 (attestation basis).
test_the_shipped_maps_join_as_the_fixtures_assume if {
	"AC-7" in data.crosswalk.framework_maps.maps.nist_csf_2_0.map["PR.AA-03"]
	"CM-6" in data.crosswalk.framework_maps.maps.nist_csf_2_0.map["PR.PS-01"]
	data.crosswalk.stig_800_53.map["RHEL-09-211010"] == ["CM-6"]
	main.subcategories["PR.AA-03"].basis == "facts"
	main.subcategories["PR.PS-01"].basis == "attestation"
}

test_open_lockout_rule_fails_pr_aa_03 if {
	r := main.compliance_report with input as _with("RHEL-09-411075", "Open")
	not r.compliant
	r.benchmark_evidence.spine_loaded
	r.benchmark_evidence.gap == ["PR.AA-03"]
	r.subcategories["PR.AA-03"].satisfied == false
	r.subcategories["PR.AA-03"].benchmark.open_rules == ["RHEL-09-411075"]
}

test_open_cm_6_rule_overrides_the_pr_ps_01_attestation if {
	r := main.compliance_report with input as _with("RHEL-09-211010", "Open")
	r.subcategories["PR.PS-01"].satisfied == false
	r.benchmark_evidence.gap == ["DE.CM-09", "PR.PS-01"]
	not r.compliant
}

test_passing_lockout_rule_is_recorded_and_the_report_stays_green if {
	r := main.compliance_report with input as _with("RHEL-09-411075", "Not_a_Finding")
	r.compliant
	r.benchmark_evidence.gap == []
	r.benchmark_evidence.not_covered == ["PR.AA-03"]
	r.subcategories["PR.AA-03"].benchmark.controls == {"AC-7": "satisfied"}
}

test_a_whole_stig_report_is_read_from_rule_results if {
	rep := {"facts_supplied": true, "rule_results": [{"rule": "RHEL-09-411075", "status": "Open"}]}
	r := main.compliance_report with input as object.union(_green, {"reports": [rep]})
	"PR.AA-03" in r.benchmark_evidence.gap
}
