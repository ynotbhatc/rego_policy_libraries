package crosswalk.correlation_shared_rule_ids_test

import rego.v1

import data.crosswalk.correlation

# DISA reuses rule ids across the STIGs of one product family. CISC-ND-000210 is a rule of the Cisco IOS XE
# Router NDM STIG (CCIs mapping to AC-6, AU-10, AU-12) and of the Cisco NX-OS Switch NDM STIG (AU-10 only).
# The map holds the first; overrides[<benchmark>] holds the second.

_map := {
	"CISC-ND-000210": ["AC-6", "AU-10", "AU-12"],
	"CISC-ND-000010": ["AC-10"],
}

_overrides := {"stig_cisco_nx_os_switch_ndm": {"CISC-ND-000210": ["AU-10"]}}

_status(inp) := st if {
	st := correlation.control_status with input as inp
		with data.crosswalk.stig_800_53.map as _map
		with data.crosswalk.stig_800_53.overrides as _overrides
}

_open := [{"rule": "CISC-ND-000210", "status": "Open"}]

test_report_naming_its_benchmark_reads_the_benchmarks_controls if {
	st := _status({"reports": [{"benchmark": "stig_cisco_nx_os_switch_ndm", "rule_results": _open}]})
	st == {"AU-10": "gap"}
}

test_report_without_a_benchmark_reads_the_map if {
	st := _status({"reports": [{"rule_results": _open}]})
	st == {"AC-6": "gap", "AU-10": "gap", "AU-12": "gap"}
}

test_benchmark_with_no_override_for_the_rule_reads_the_map if {
	st := _status({"reports": [{
		"benchmark": "stig_cisco_nx_os_switch_ndm",
		"rule_results": [{"rule": "CISC-ND-000010", "status": "Not_a_Finding"}],
	}]})
	st == {"AC-10": "satisfied"}
}

test_unknown_benchmark_reads_the_map if {
	st := _status({"reports": [{"benchmark": "stig_something_else", "rule_results": _open}]})
	st == {"AC-6": "gap", "AU-10": "gap", "AU-12": "gap"}
}

test_benchmark_that_is_not_a_string_reads_the_map if {
	st := _status({"reports": [{"benchmark": 7, "rule_results": _open}]})
	st == {"AC-6": "gap", "AU-10": "gap", "AU-12": "gap"}
}

# Both platforms in one assessment: the same rule id, one Open and one passing. Each lands on its own controls.
test_two_stigs_sharing_a_rule_id_keep_their_own_controls if {
	st := _status({"reports": [
		{"benchmark": "stig_cisco_nx_os_switch_ndm", "rule_results": _open},
		{"benchmark": "stig_cisco_ios_xe_router", "rule_results": [{"rule": "CISC-ND-000210", "status": "Not_a_Finding"}]},
	]})
	st == {"AC-6": "satisfied", "AU-10": "gap", "AU-12": "satisfied"}
}

test_findings_shape_takes_the_benchmark_too if {
	st := _status({"findings": [{"stig_id": "CISC-ND-000210", "status": "Open", "benchmark": "stig_cisco_nx_os_switch_ndm"}]})
	st == {"AU-10": "gap"}
}

test_data_without_an_overrides_table_still_evaluates if {
	st := correlation.control_status with input as {"reports": [{"benchmark": "stig_cisco_nx_os_switch_ndm", "rule_results": _open}]}
		with data.crosswalk.stig_800_53 as {"map": _map}
	st == {"AC-6": "gap", "AU-10": "gap", "AU-12": "gap"}
}

# The shipped data: the four NX-OS NDM rules whose controls differ from the IOS XE rule of the same id.
test_shipped_overrides_for_nx_os_ndm if {
	ov := data.crosswalk.stig_800_53.overrides.stig_cisco_nx_os_switch_ndm
	ov["CISC-ND-000210"] == ["AU-10"]
	count(ov) == 4
	every rule, ctls in ov {
		data.crosswalk.stig_800_53.map[rule] != ctls
	}
}

# A STIG that has overrides must name itself in its report, or its shared rule ids fall back to the map and land
# on another STIG's controls. tools/stig_generators/gen_crosswalk.py --add writes the overrides; this is the check
# that the STIG's generator emits the field.
test_every_benchmark_with_overrides_names_itself_in_its_report if {
	every fw, _ in data.crosswalk.stig_800_53.overrides {
		pkg := trim_prefix(fw, "stig_")
		rep := data.stig[pkg].main.compliance_report with input as {}
		rep.benchmark == fw
	}
}
