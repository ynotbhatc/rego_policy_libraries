# NIST SP 800-171 Rev 3 with the shipped crosswalk: real STIG rule ids, the DISA map and NIST's nist_800_171_r3 map.
# Needs the whole library loaded (the module, crosswalk/ and its data), as CI runs it.
package tests.crosswalk_800_171_test

import rego.v1

import data.nist_800_171.main
import data.nist_800_171.main_test._green

# RHEL-09-411075 (account lockout) -> AC-7 (DISA) -> 03.01.08 (NIST: AC-7 is its only source control).
_with(status) := object.union(_green, {"findings": [{"stig_id": "RHEL-09-411075", "status": status}]})

test_the_shipped_map_gives_03_01_08_ac_7 if {
	data.crosswalk.framework_maps.maps.nist_800_171_r3.map["03.01.08"] == ["AC-7"]
	"AC-7" in data.crosswalk.stig_800_53.map["RHEL-09-411075"]
}

test_open_lockout_rule_fails_03_01_08 if {
	r := main.compliance_report with input as _with("Open")
	not r.compliant
	r.benchmark_evidence.spine_loaded
	"03.01.08" in r.benchmark_evidence.gap
	r.requirements["03.01.08"].satisfied == false
	r.requirements["03.01.08"].benchmark.open_rules == ["RHEL-09-411075"]
}

test_passing_lockout_rule_is_recorded_and_the_report_stays_green if {
	r := main.compliance_report with input as _with("Not_a_Finding")
	r.compliant
	r.benchmark_evidence.satisfied == ["03.01.08"]
	r.benchmark_evidence.gap == []
}

test_a_whole_stig_report_is_read_from_rule_results if {
	rep := {"facts_supplied": true, "rule_results": [{"rule": "RHEL-09-411075", "status": "Open"}]}
	r := main.compliance_report with input as object.union(_green, {"reports": [rep]})
	"03.01.08" in r.benchmark_evidence.gap
}

test_every_requirement_the_map_names_is_a_requirement_of_the_module if {
	every id, _ in data.crosswalk.framework_maps.maps.nist_800_171_r3.map {
		main.requirements[id]
	}
}
