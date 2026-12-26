# ISO/IEC 27001:2022 with the shipped crosswalk: real STIG rule ids, the DISA map and NIST's iso_27001_2022 map
# (OLIR 155, inverted). Needs the whole library loaded (the module, crosswalk/ and its data), as CI runs it.
package tests.crosswalk_iso27001_test

import rego.v1

import data.iso27001
import data.iso27001_annex_a_test._green

_with(rule, status) := object.union(_green, {"findings": [{"stig_id": rule, "status": status}]})

# RHEL-09-411075 (account lockout) -> AC-7 (DISA) -> A.8.5 (one of four controls NIST maps to it; fact checks).
# RHEL-09-211010 -> CM-6 (DISA) -> A.8.9 (attestation basis) and the ISMS clauses NIST maps CM-6 to.
test_the_shipped_maps_join_as_the_fixtures_assume if {
	"AC-7" in data.crosswalk.framework_maps.maps.iso_27001_2022.map["A.8.5"]
	"CM-6" in data.crosswalk.framework_maps.maps.iso_27001_2022.map["A.8.9"]
	"AC-7" in data.crosswalk.stig_800_53.map["RHEL-09-411075"]
	data.crosswalk.stig_800_53.map["RHEL-09-211010"] == ["CM-6"]
	iso27001.fact_checks["A.8.5"]
	not "A.8.9" in object.keys(iso27001.fact_checks)
}

test_open_lockout_rule_fails_a_8_5 if {
	r := iso27001.compliance_report with input as _with("RHEL-09-411075", "Open")
	not r.annex_a_compliant
	r.benchmark_evidence.spine_loaded
	r.benchmark_evidence.gap == ["A.8.5"]
	r.annex_a["A.8.5"].satisfied == false
	r.annex_a["A.8.5"].benchmark.open_rules == ["RHEL-09-411075"]
	contains(r.benchmark_evidence.mapping_caution, "relationship, not an equivalence")
}

test_open_cm_6_rule_overrides_the_a_8_9_attestation if {
	r := iso27001.compliance_report with input as _with("RHEL-09-211010", "Open")
	r.annex_a["A.8.9"].attested
	r.annex_a["A.8.9"].satisfied == false
	"A.8.9" in r.benchmark_evidence.gap
	not r.annex_a_compliant
}

test_passing_lockout_rule_is_recorded_and_the_report_stays_green if {
	r := iso27001.compliance_report with input as _with("RHEL-09-411075", "Not_a_Finding")
	r.annex_a_compliant
	r.benchmark_evidence.gap == []
	r.benchmark_evidence.satisfied == []
	r.benchmark_evidence.not_covered == ["A.8.5"]
	r.annex_a["A.8.5"].benchmark.controls == {"AC-7": "satisfied"}
}

test_a_whole_stig_report_is_read_from_rule_results if {
	rep := {"facts_supplied": true, "rule_results": [{"rule": "RHEL-09-411075", "status": "Open"}]}
	r := iso27001.compliance_report with input as object.union(_green, {"reports": [rep]})
	"A.8.5" in r.benchmark_evidence.gap
}

test_the_map_joins_on_annex_a_ids_and_its_clause_keys_are_not_controls_here if {
	keys := {id | some id, _ in data.crosswalk.framework_maps.maps.iso_27001_2022.map}
	annex := {id | some id in keys; startswith(id, "A.")}
	every id in annex {
		iso27001.annex_a[id]
	}
	count(annex) == 91
	count(keys - annex) == 30
	every id in keys - annex {
		not iso27001.annex_a[id]
	}
	{id | some id, _ in iso27001.annex_a} - annex == {"A.7.6", "A.8.34"}
}
