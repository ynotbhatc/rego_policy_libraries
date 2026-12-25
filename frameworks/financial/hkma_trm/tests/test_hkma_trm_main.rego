# Tests for hkma_trm.main — HKMA TM-G-1 + TM-C-1.
package hkma_trm.main_test

import rego.v1

import data.hkma_trm.main

_all := {id: true | some id, _ in main.controls}

_ungated := {id: true | some id, c in main.controls; c.gate == ""}

_flags_off := {"uses_wireless_lan": false, "outsources_technology_services": false, "relies_on_overseas_offices_for_it": false}

test_table_counts if {
	count(main.controls) == 65
	count({id | some id, c in main.controls; c.s == "C"}) == 3
	{id | some id, _ in main.advisory} == {"C.4.3", "C.5.1"}
	{id | some id, c in main.controls; c.gate != ""} == {"2.6.1", "6.3.1", "6.3.2", "7.1.1"}
}

test_every_gate_is_a_declared_flag if {
	count({id | some id, c in main.controls; c.gate != ""; not main._flags[c.gate]}) == 0
}

test_empty_input_fails_closed if {
	r := main.compliance_report with input as {}
	r.compliant == false
	r.flags.uses_wireless_lan == "undeclared"

	# 3 flags + 61 ungated controls
	r.violation_count == 64
}

test_ai_with_flags_off_needs_61 if {
	inp := {"hkma_trm": object.union(_flags_off, {"controls": _ungated})}
	main.compliant with input as inp
	r := main.compliance_report with input as inp
	r.controls_evaluated == 61
}

test_outsourcing_flag_opens_7_1_1 if {
	inp := {"hkma_trm": object.union(_flags_off, {"outsources_technology_services": true, "controls": _ungated})}
	r := main.compliance_report with input as inp
	r.violation_count == 1
	r.sections["7"].gaps == ["7.1.1"]
}

test_wlan_flag_opens_two if {
	inp := {"hkma_trm": object.union(_flags_off, {"uses_wireless_lan": true, "controls": _ungated})}
	r := main.compliance_report with input as inp
	r.sections["6"].gaps == ["6.3.1", "6.3.2"]
}

test_full_attestation_with_all_flags_is_compliant if {
	inp := {"hkma_trm": {"uses_wireless_lan": true, "outsources_technology_services": true, "relies_on_overseas_offices_for_it": true, "controls": _all}}
	main.compliant with input as inp
}

test_string_true_rejected if {
	inp := {"hkma_trm": object.union(_flags_off, {"controls": object.union(_ungated, {"C.2.4": "true"})})}
	v := main.violations with input as inp
	count(v) == 1
	some msg in v
	contains(msg, "C.2.4")
}

test_unknown_id_flagged if {
	inp := {"hkma_trm": object.union(_flags_off, {"controls": object.union(_ungated, {"8.1.1": true})})}
	v := main.violations with input as inp
	count(v) == 1
	some msg in v
	contains(msg, "unknown paragraph 8.1.1")
}

# TM-C-1 4.3 (STDB) and 5.1 (CISP) are HKMA initiatives: not attesting them does not fail the report, and an
# attestation for them is read, not rejected as an unknown paragraph (validation 2026-12-25).
test_stdb_and_cisp_are_advisory if {
	inp := {"hkma_trm": object.union(_flags_off, {"controls": _ungated})}
	r := main.compliance_report with input as inp
	r.compliant == true
	r.advisory["C.4.3"].attested == "not stated"
	with_att := {"hkma_trm": object.union(_flags_off, {"controls": object.union(_ungated, {"C.4.3": true, "C.5.1": false})})}
	r2 := main.compliance_report with input as with_att
	r2.compliant == true
	r2.advisory["C.4.3"].attested == true
	r2.advisory["C.5.1"].attested == false
}

test_tm_c_1_duties_still_fail_when_unattested if {
	inp := {"hkma_trm": object.union(_flags_off, {"controls": object.remove(_ungated, ["C.3.5.2"])})}
	r := main.compliance_report with input as inp
	r.compliant == false
	r.sections.C.gaps == ["C.3.5.2"]
}
