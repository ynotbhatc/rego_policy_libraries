package cmmc.unreadable_rows_test

import rego.v1

# Regrade 2026-12-20, H7: systems [null] was compliant, 110 of 110: the findings name system.name, undefined for a
# null, and went with it. An unreadable entry fails the four practices that read the list and no other.
_fx := data.cmmc_level_2_pass_test.level_2_facts

_per_system := {"CM.L2-3.4.1", "CM.L2-3.4.2", "CM.L2-3.4.6", "CM.L2-3.4.7"}

test_unreadable_system_entry if {
	every entry in [null, "web-01", {}] {
		v := data.cmmc.configuration_management.violations with input as object.union(_fx, {"systems": array.concat(_fx.systems, [entry])})
		{id | some m in v; some id in regex.find_n(`CM\.L2-3\.4\.[0-9]`, m, 1)} == _per_system
	}
	not data.cmmc.configuration_management.compliant with input as object.union(_fx, {"systems": [null]})
	data.cmmc.configuration_management.compliant with input as _fx
}

test_log_analysis_tool_is_a_name if {
	every v in [null, "", " ", true, []] {
		doc := {"audit": {"report_generation_capability": true, "log_analysis_tool": v}}
		not data.cmmc.audit_accountability.compliant_3_3_6 with input as doc
		count(data.cmmc.audit_accountability.violation_3_3_6) == 1 with input as doc
	}
	data.cmmc.audit_accountability.compliant_3_3_6 with input as {"audit": {"report_generation_capability": true, "log_analysis_tool": "Splunk"}}
}
