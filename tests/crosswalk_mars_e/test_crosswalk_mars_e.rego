# CMS MARS-E 2.0 with the shipped crosswalk: real STIG rule ids, the DISA map and the map
# cms_mars_e_2_0_via_r4_r5 (each MARS-E row is a NIST SP 800-53 Rev 4 control; the Rev 5 controls are those NIST's
# Rev 4 to Rev 5 comparison and Appendix J mapping give). Needs the module, crosswalk/ and its data.
package tests.crosswalk_mars_e_test

import rego.v1

import data.cms_mars_e.main

_entry := data.crosswalk.framework_maps.maps.cms_mars_e_2_0_via_r4_r5

_catalog := data.crosswalk.framework_maps.catalog_800_53

_green := {"cms_mars_e": {"controls": {r.id: true | some r in main.control_rows}}}

_with(rule, status) := object.union(_green, {"findings": [{"stig_id": rule, "status": status}]})

_rows := {r.id | some r in main.control_rows}

# ---- the map, audited against the module and the catalog

test_map_and_not_joined_partition_the_352_rows if {
	count(_rows) == 352
	joined := {k | some k, _ in _entry.map}
	nj := {k | some k, _ in _entry.not_joined}
	joined | nj == _rows
	count(joined & nj) == 0
	{k | some k, _ in _entry.chain} == joined
	count(joined) == 337
	nj == {
		"MP-CMS-1", "SC-ACA-1", "SC-ACA-2", "SC-19", "AR-7",
		"DI-1 (1)", "DI-1 (2)", "DI-2 (1)", "DM-1 (1)", "DM-2 (1)", "DM-3 (1)", "IP-1 (1)", "IP-4 (1)", "TR-1 (1)", "TR-2 (1)",
	}
}

test_every_mapped_id_is_an_active_rev_5_id_and_equals_its_chain if {
	every id, ctrls in _entry.map {
		count(ctrls) > 0
		ctrls == _entry.chain[id].r5
		_entry.chain[id].r4 == replace(id, " (", "(")
		every c in ctrls {
			c in _catalog.active
		}
	}
}

# A row NIST carried under the same id maps to that id and to nothing else; every other joined row quotes the
# words of NIST that name its Rev 5 controls.
test_every_entry_is_one_of_the_three_statements_nist_makes if {
	every id, link in _entry.chain {
		_kind(id, link)
	}
}

_kind(_, link) if {
	startswith(link.relationship, "carried into Rev 5 under the same id")
	link.r5 == [link.r4]
}

_kind(_, link) if {
	startswith(link.relationship, "Withdrawn in Rev 5: ")
	every c in link.r5 {
		contains(link.relationship, c)
	}
}

_kind(id, link) if {
	startswith(link.relationship, "Rev 4 Appendix J privacy control")
	main.family_parts[main.control_by_id[id].family] == "privacy"
	every c in link.r5 {
		contains(link.relationship, c)
	}
}

test_the_withdrawn_rows_follow_nists_change_details if {
	_entry.map["IA-5 (11)"] == ["IA-2(1)", "IA-2(2)"]
	_entry.chain["IA-5 (11)"].relationship == "Withdrawn in Rev 5: Incorporated into IA-2(1) and IA-2(2)"
	_entry.map["MA-4 (2)"] == ["MA-1", "MA-4"]
	_entry.map["AU-8 (1)"] == ["SC-45(1)"]
	_entry.chain["AU-8 (1)"].relationship == "Withdrawn in Rev 5: Moved to SC-45(1)"
	_entry.map["SI-2 (1)"] == ["PL-9"]
	_entry.map["UL-2"] == ["AC-21", "AT-3(5)", "AU-2", "PT-2", "PT-3"]
	_entry.meta.counts.relationships == {
		"carried under the same id": 293,
		"withdrawn in Rev 5, successor named": 19,
		"withdrawn in Rev 5, no successor": 1,
		"Appendix J, pointed to Rev 5 controls": 25,
		"Appendix J, no Rev 5 control named": 1,
		"Appendix J enhancement, not joined": 10,
		"CMS-defined, not joined": 3,
	}
}

test_not_joined_rows_say_why_and_name_no_rev_5_control if {
	every _, nj in _entry.not_joined {
		nj.r5 == []
		contains(nj.reason, "benchmark results never reach this row")
	}
	contains(_entry.not_joined["SC-19"].relationship, "Technology-specific")
	contains(_entry.not_joined["AR-7"].relationship, "No specific control reflects AR-7")
}

test_the_entry_cites_both_nist_files_and_says_what_cms_does_not_state if {
	_entry.status == "authoritative"
	_entry.generated_by == "scripts/gen_mars_e_framework_map.py"
	endswith(_entry.meta.source_url, "sp800-53r4-to-r5-comparison-workbook.xlsx")
	endswith(_entry.meta.second_source.source_url, "sp800-53r4-appj-to-r5-comparison.xlsx")
	count(_entry.meta.source_sha256) == 64
	count(_entry.meta.second_source.source_sha256) == 64
	_entry.meta.retrieved == "2026-12-16"
	contains(_entry.meta.composition, "CMS does not state a Rev 5 control")
	contains(_entry.meta.framework, "ARC-AMPE")
	some note in _entry.meta.appendix_j_caution
	contains(note, "only intended to provide pointers")
}

# ---- the module on the shipped data

# RHEL-09-411075 (account lockout) -> AC-7 (DISA) -> MARS-E AC-7 (Rev 4 AC-7, carried into Rev 5 as AC-7).
test_open_lockout_rule_fails_ac_7 if {
	"AC-7" in data.crosswalk.stig_800_53.map["RHEL-09-411075"]
	_entry.map["AC-7"] == ["AC-7"]
	r := main.compliance_report with input as _with("RHEL-09-411075", "Open")
	not r.compliant
	r.benchmark_evidence.spine_loaded
	r.benchmark_evidence.gap == ["AC-7"]
	r.control_results["AC-7"].satisfied == false
	r.control_results["AC-7"].benchmark.open_rules == ["RHEL-09-411075"]
	some v in r.violations
	contains(v, "CMS MARS-E AC-7 (Unsuccessful Logon Attempts): benchmark results show a gap on SP 800-53 Rev 5 AC-7")
	contains(v, "carried into Rev 5 under the same id")
}

test_passing_lockout_rule_is_recorded_and_the_report_stays_green if {
	r := main.compliance_report with input as _with("RHEL-09-411075", "Not_a_Finding")
	r.compliant
	r.benchmark_evidence.satisfied == ["AC-7"]
	r.benchmark_evidence.gap == []
}

# RHEL-09-255050 -> MA-4 (DISA). One Open rule on a Rev 5 control fails every row NIST's comparison sends there:
# MA-4, carried under its id, and MA-4 (2), which NIST says was incorporated into MA-1 and MA-4.
test_fan_in_through_a_control_a_withdrawn_enhancement_was_incorporated_into if {
	data.crosswalk.stig_800_53.map["RHEL-09-255050"] == ["MA-4"]
	r := main.compliance_report with input as _with("RHEL-09-255050", "Open")
	r.benchmark_evidence.gap == ["MA-4", "MA-4 (2)"]
	r.control_results["MA-4 (2)"].benchmark.controls_not_evaluated == ["MA-1"]
	some v in r.violations
	contains(v, "CMS MARS-E MA-4 (2)")
	contains(v, "Withdrawn in Rev 5: Incorporated into MA-1 and MA-4")
}

test_a_whole_stig_report_is_read_from_rule_results if {
	rep := {"facts_supplied": true, "rule_results": [{"rule": "RHEL-09-411075", "status": "Open"}]}
	r := main.compliance_report with input as object.union(_green, {"reports": [rep]})
	r.benchmark_evidence.gap == ["AC-7"]
}

test_a_not_joined_row_never_gets_a_verdict if {
	r := main.compliance_report with input as _with("RHEL-09-411075", "Open")
	every id, _ in _entry.not_joined {
		r.control_results[id].benchmark.status == "not_joined"
		r.control_results[id].satisfied
	}
}

test_rule_ids_the_crosswalk_does_not_know_fail_closed if {
	r := main.compliance_report with input as _with("NOT-A-RULE", "Not_a_Finding")
	not r.compliant
	some v in r.violations
	contains(v, "CMS MARS-E 2.0: FAIL-CLOSED - none of the 1 benchmark rule id(s) supplied is in the crosswalk")
}

test_empty_results_fail_closed if {
	r := main.compliance_report with input as object.union(_green, {"reports": []})
	not r.compliant
	some v in r.violations
	contains(v, "FAIL-CLOSED - benchmark results were supplied (input.reports / input.findings) but no rule row could be read")
}

# Measured reach (docs/SPINE.md): of the 337 joined rows, 66 are reached by at least one STIG rule and 65 can read
# satisfied (every mapped id is a control on the spine). Reach is not compliance.
test_measured_reach if {
	spine := {c | some _, cs in data.crosswalk.stig_800_53.map; some c in cs}
	reached := {p | some p, cs in _entry.map; some c in cs; c in spine}
	can_satisfy := {p | some p, cs in _entry.map; every c in cs { c in spine }}
	count(reached) == 66
	count(can_satisfy) == 65
	count({c | some _, cs in _entry.map; some c in cs; c in spine}) == 62
}
