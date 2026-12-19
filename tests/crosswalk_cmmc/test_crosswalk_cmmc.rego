# CMMC Level 2 with the shipped crosswalk: real STIG rule ids, the DISA map and the composed map
# cmmc_l2_via_800_171_r3 (NIST's SP 800-171 Rev 2 -> Rev 3 change analysis, then NIST's Rev 3 source controls).
# Needs the whole library loaded (the module, crosswalk/ and its data), as CI runs it.
package tests.crosswalk_cmmc_test

import rego.v1

import data.cmmc
import data.cmmc_level_2_pass_test.level_2_facts

_entry := data.crosswalk.framework_maps.maps.cmmc_l2_via_800_171_r3

_r3 := data.crosswalk.framework_maps.maps.nist_800_171_r3.map

_with(facts, rule, status) := object.union(facts, {"findings": [{"stig_id": rule, "status": status}]})

_at(level) := json.patch(level_2_facts, [{"op": "replace", "path": "/cmmc_level", "value": level}])

# RHEL-09-411075 (account lockout) -> AC-7 (DISA) -> 03.01.08 (NIST: AC-7 its only source control) -> 3.1.8.
test_the_shipped_chain_for_3_1_8 if {
	"AC-7" in data.crosswalk.stig_800_53.map["RHEL-09-411075"]
	_r3["03.01.08"] == ["AC-7"]
	_entry.map["AC.L2-3.1.8"] == ["AC-7"]
	_entry.chain["AC.L2-3.1.8"].r2 == "3.1.8"
	_entry.chain["AC.L2-3.1.8"].r3 == ["03.01.08"]
	startswith(_entry.chain["AC.L2-3.1.8"].relationship, "Significant Change")
}

test_open_lockout_rule_fails_ac_l2_3_1_8 if {
	r := cmmc.cmmc_compliance_report with input as _with(level_2_facts, "RHEL-09-411075", "Open")
	not r.compliant
	r.benchmark_evidence.spine_loaded
	r.benchmark_evidence.gap == ["AC.L2-3.1.8"]
	r.failed_practices == ["AC.L2-3.1.8"]
	r.practices["AC.L2-3.1.8"].benchmark["AC.L2-3.1.8"].open_rules == ["RHEL-09-411075"]
	some v in r.violations
	contains(v, "CMMC AC.L2-3.1.8: benchmark results show a gap on SP 800-53 AC-7")
	contains(v, "NIST SP 800-171 Rev 2 3.1.8 -> Rev 3 03.01.08")
}

test_passing_lockout_rule_is_recorded_and_the_report_stays_green if {
	r := cmmc.cmmc_compliance_report with input as _with(level_2_facts, "RHEL-09-411075", "Not_a_Finding")
	r.compliant
	r.benchmark_evidence.satisfied == ["AC.L2-3.1.8"]
	r.benchmark_evidence.gap == []
}

test_the_lockout_gap_is_not_a_level_1_finding if {
	r := cmmc.cmmc_compliance_report with input as _with(_at(1), "RHEL-09-411075", "Open")
	r.compliant
	r.benchmark_evidence.gap == ["AC.L2-3.1.8"]
}

# RHEL-09-255030 -> AC-17 -> 03.01.12, which NIST says incorporates Rev 2 3.1.13, 3.1.14 and 3.1.15: one Open
# rule fails all four practices, each naming its own chain.
test_fan_in_through_03_01_12 if {
	data.crosswalk.stig_800_53.map["RHEL-09-255030"] == ["AC-17"]
	r := cmmc.cmmc_compliance_report with input as _with(level_2_facts, "RHEL-09-255030", "Open")
	every p in ["AC.L2-3.1.12", "AC.L2-3.1.13", "AC.L2-3.1.14", "AC.L2-3.1.15"] {
		p in r.failed_practices
		"03.01.12" in _entry.chain[p].r3
	}
	contains(_entry.chain["AC.L2-3.1.14"].relationship, "Incorporated into 03.01.12.")
	some v in r.violations
	contains(v, "CMMC AC.L2-3.1.14: benchmark results show a gap on SP 800-53 AC-17")
}

test_a_whole_stig_report_is_read_from_rule_results if {
	rep := {"facts_supplied": true, "rule_results": [{"rule": "RHEL-09-411075", "status": "Open"}]}
	r := cmmc.cmmc_compliance_report with input as object.union(level_2_facts, {"reports": [rep]})
	"AC.L2-3.1.8" in r.benchmark_evidence.gap
}

# ---- the composed map, audited against its two hops

# Built here from the module's registries (a function of the module is not visible when this file is checked alone).
_l2_ids := {sprintf("%s.L2-%s", [cmmc.families[fam], r]) |
	some r in cmmc.level_2_requirements
	fam := concat(".", array.slice(split(r, "."), 0, 2))
}

test_map_and_not_joined_partition_the_110_level_2_practices if {
	count(_l2_ids) == 110
	joined := {k | some k, _ in _entry.map}
	nj := {k | some k, _ in _entry.not_joined}
	joined | nj == _l2_ids
	count(joined & nj) == 0
	{k | some k, _ in _entry.chain} == joined
	nj == {"IA.L2-3.5.6", "IA.L2-3.5.8", "IA.L2-3.5.9", "MA.L2-3.7.1", "SC.L2-3.13.2", "SC.L2-3.13.14"}
}

test_every_entry_is_the_union_of_its_rev_3_requirements_source_controls if {
	every pid, _ in _entry.map {
		_entry.chain[pid].r2 == substring(pid, 6, -1)
	}
	every pid, ctrls in {p: cs | some p, cs in _entry.map; not p in _from_rev2} {
		count(_entry.chain[pid].r3) > 0
		{c | some c in ctrls} == {c | some r3 in _entry.chain[pid].r3; some c in _r3[r3]}
	}
}

# The eight practices whose Rev 3 requirement in the same slot states a different duty read NIST's controls for the
# Rev 2 requirement (SP 800-171 Rev 2 Appendix D). Written out here, not derived: this is the table as printed, with
# AU-2(3) and AU-8(1) carried as NIST's Rev 4 to Rev 5 comparison states.
_from_rev2 := {p | some p, c in _entry.chain; c.r2_table}

_rev2_expected := {
	"AC.L2-3.1.1": {"AC-2", "AC-3", "AC-17"},
	"AU.L2-3.3.1": {"AU-2", "AU-3", "AU-3(1)", "AU-6", "AU-11", "AU-12"},
	"AU.L2-3.3.2": {"AU-2", "AU-3", "AU-3(1)", "AU-6", "AU-11", "AU-12"},
	"AU.L2-3.3.3": {"AU-2"},
	"AU.L2-3.3.7": {"AU-8", "SC-45(1)"},
	"CM.L2-3.4.8": {"CM-7(4)", "CM-7(5)"},
	"IA.L2-3.5.1": {"IA-2", "IA-3", "IA-5"},
	"IA.L2-3.5.2": {"IA-2", "IA-3", "IA-5"},
}

test_eight_practices_read_rev_2_appendix_d if {
	_from_rev2 == {p | some p, _ in _rev2_expected}
	every p, want in _rev2_expected {
		{c | some c in _entry.map[p]} == want
		_entry.chain[p].r3 == []
		count(_entry.chain[p].r3_not_followed) == 1
	}
	{p | some p in _entry.meta.read_from_rev2.practices} == _from_rev2
}

# Audit record generation (AU-12) is Rev 2 3.3.1 and 3.3.2, not 3.3.3 (review and update logged events), although
# Rev 3 03.03.03 is generation. Before, an Open AU-12 rule failed 3.3.3 and left 3.3.1 and 3.3.2 alone.
test_an_open_au_12_rule_fails_3_3_1_and_3_3_2_and_not_3_3_3 if {
	some rule, ["AU-12"] in data.crosswalk.stig_800_53.map
	r := cmmc.cmmc_compliance_report with input as _with(level_2_facts, rule, "Open")
	r.benchmark_evidence.gap == ["AU.L2-3.3.1", "AU.L2-3.3.2"]
	r.failed_practices == ["AU.L2-3.3.1", "AU.L2-3.3.2"]
	some v in r.violations
	contains(v, "CMMC AU.L2-3.3.1: benchmark results show a gap on SP 800-53 AU-12")
	contains(v, "NIST SP 800-171 Rev 2 3.3.1 -> its controls in SP 800-171 Rev 2 Table D-3, page 66")
	not contains(v, "source controls")
}

test_not_joined_practices_name_nists_reason_and_no_rev_3_requirement if {
	every _, nj in _entry.not_joined {
		nj.r3 == []
		startswith(nj.relationship, "Withdrawn in Rev 3")
		contains(nj.reason, "names no Rev 3 requirement that carries it")
	}
}

test_the_meta_says_the_map_is_composed if {
	contains(_entry.meta.composition, "two hops")
	_entry.meta.second_hop.map == "nist_800_171_r3"
	_entry.meta.second_hop.map_sha256 == data.crosswalk.framework_maps.maps.nist_800_171_r3.meta.map_sha256
	_entry.meta.counts.relationships == {"Rev 2 Appendix D, not read through Rev 3": 8, "carried": 69, "carried, renumbered": 1, "incorporated into": 21, "addressed by": 5, "withdrawn, no successor": 6}
}

# Measured reach (docs/SPINE.md): of the 104 joined practices, 58 are reached by at least one STIG rule and 27
# can read satisfied (every mapped id is a control on the spine). Reach is not compliance.
test_measured_reach if {
	spine := {c | some _, cs in data.crosswalk.stig_800_53.map; some c in cs}
	reached := {p | some p, cs in _entry.map; some c in cs; c in spine}
	can_satisfy := {p | some p, cs in _entry.map; every c in cs { c in spine }}
	count(_entry.map) == 104
	count(reached) == 58
	count(can_satisfy) == 27
}
