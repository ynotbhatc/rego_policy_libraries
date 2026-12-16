# IRS Publication 1075 (Rev. 11-2021) with the shipped crosswalk: real STIG rule ids, the DISA map and the
# irs_1075_2021 map (the controls Section 4.0 of the publication prints). Needs the module, crosswalk/ and its data.
package tests.crosswalk_irs_1075_test

import rego.v1

import data.irs_1075.main
import data.irs_1075.main_test.all_true

_entry := data.crosswalk.framework_maps.maps.irs_1075_2021

_catalog := data.crosswalk.framework_maps.catalog_800_53

# RHEL-09-411075 (account lockout) -> AC-7 (DISA) -> Section 4.0 "AC-7: Unsuccessful Logon Attempts".
_with(status) := object.union(all_true, {"findings": [{"stig_id": "RHEL-09-411075", "status": status}]})

test_the_shipped_map_is_the_identity_on_active_catalog_ids if {
	count(_entry.map) == 376
	every id, ctrls in _entry.map {
		ctrls == [id]
		id in _catalog.active
	}
	"AC-7" in data.crosswalk.stig_800_53.map["RHEL-09-411075"]
}

test_the_counts_are_those_of_section_4 if {
	base := {id | some id, _ in _entry.map; not contains(id, "(")}
	count(base) == 186
	count(_entry.map) - count(base) == 190
	count({substring(id, 0, 2) | some id in base}) == 20
	_entry.meta.counts.controls == 376
	_entry.meta.counts.base_controls == 186
	_entry.meta.counts.enhancements == 190
	_entry.meta.counts.per_family.PT == 2
}

test_the_entry_cites_the_publication if {
	_entry.status == "authoritative"
	_entry.generated_by == "scripts/gen_irs_1075_framework_map.py"
	_entry.meta.source_url == "https://www.irs.gov/pub/irs-pdf/p1075.pdf"
	_entry.meta.retrieved == "2026-12-16"
	count(_entry.meta.source_sha256) == 64
	contains(_entry.meta.source_title, "Rev. 11-2021")
	contains(_entry.meta.source_section, "Section 4.0")
	contains(_entry.meta.publisher_statement, "NIST control enhancements are identified with a CE designation")
	contains(_entry.meta.not_in_the_map, "Sections 1.0 to 3.0")
}

# Controls the Moderate baseline has and Section 4.0 does not print are not in the map: nothing is filled in.
test_a_control_section_4_does_not_print_has_no_entry if {
	every id in ["AC-10", "AU-10", "CP-6", "PE-13", "SC-11", "SI-6"] {
		not _entry.map[id]
	}
}

test_open_lockout_rule_fails_section_4_ac_7 if {
	r := main.compliance_report with input as _with("Open")
	not r.compliant
	r.benchmark_evidence.spine_loaded
	r.benchmark_evidence.gap == ["AC-7"]
	r.violations == ["IRS 1075 Section 4.0 AC-7: benchmark results show a gap: 1 mapped STIG rule(s) Open (RHEL-09-411075); the control fails regardless of what is attested"]
	r.requirements_met == r.total_requirements
}

test_passing_lockout_rule_is_recorded_and_the_report_stays_green if {
	r := main.compliance_report with input as _with("Not_a_Finding")
	r.compliant
	r.benchmark_evidence.satisfied == ["AC-7"]
	r.benchmark_evidence.gap == []
	r.control_result_counts == {"fail": 0, "not_evaluated": 376}
}

test_a_whole_stig_report_is_read_from_rule_results if {
	rep := {"facts_supplied": true, "rule_results": [{"rule": "RHEL-09-411075", "status": "Open"}]}
	r := main.compliance_report with input as object.union(all_true, {"reports": [rep]})
	r.benchmark_evidence.gap == ["AC-7"]
}

test_a_row_with_no_status_is_a_gap if {
	rep := {"facts_supplied": true, "rule_results": [{"rule": "RHEL-09-411075"}]}
	r := main.compliance_report with input as object.union(all_true, {"reports": [rep]})
	not r.compliant
	r.benchmark_evidence.gap == ["AC-7"]
}

test_an_unreadable_report_beside_a_readable_one_fails_closed if {
	ok := {"facts_supplied": true, "rule_results": [{"rule": "RHEL-09-411075", "status": "Not_a_Finding"}]}
	wrapped := {"compliance_report": {"rule_results": [{"rule": "RHEL-09-411075", "status": "Open"}]}}
	r := main.compliance_report with input as object.union(all_true, {"reports": [ok, wrapped]})
	not r.compliant
	some v in r.violations
	startswith(v, "IRS 1075: FAIL-CLOSED - 1 of the 2 benchmark report(s) supplied gave no readable rule row")
}

test_rule_ids_the_crosswalk_does_not_know_fail_closed if {
	r := main.compliance_report with input as object.union(all_true, {"findings": [{"stig_id": "NOT-A-RULE", "status": "Not_a_Finding"}]})
	not r.compliant
	r.benchmark_evidence.unmapped_rules == ["NOT-A-RULE"]
	some v in r.violations
	contains(v, "FAIL-CLOSED - none of the 1 benchmark rule id(s) supplied is in the crosswalk")
}

test_empty_results_fail_closed if {
	r := main.compliance_report with input as object.union(all_true, {"reports": []})
	not r.compliant
	some v in r.violations
	contains(v, "FAIL-CLOSED - benchmark results were supplied (input.reports / input.findings) but no rule row could be read")
}

# A gap on a spine control Section 4.0 does not print (SC-11, Trusted Path) is listed and is not a finding.
test_a_gap_outside_section_4_is_listed_not_failed if {
	some rule, ctrls in data.crosswalk.stig_800_53.map
	ctrls == ["SC-11"]
	r := main.compliance_report with input as object.union(all_true, {"findings": [{"stig_id": rule, "status": "Open"}]})
	r.compliant
	r.benchmark_evidence.gap_not_in_section_4 == ["SC-11"]
}

# Measured reach (docs/SPINE.md): the spine's STIG rules reach 76 base controls; Section 4.0 prints 186 base
# controls, and 62 of them are on the spine. Reach is not compliance.
test_measured_reach if {
	spine := {c | some _, cs in data.crosswalk.stig_800_53.map; some c in cs}
	count(spine) == 76
	reached := {id | some id, _ in _entry.map; id in spine}
	count(reached) == 62
	spine - reached == {"AC-9", "AC-10", "AC-16", "AC-24", "AU-10", "AU-14", "SC-3", "SC-5", "SC-11", "SC-24", "SC-47", "SI-6", "SI-13", "SI-17"}
}
