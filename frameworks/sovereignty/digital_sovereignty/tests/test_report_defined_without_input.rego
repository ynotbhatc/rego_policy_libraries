package digital_sovereignty.report_defined_without_input_test

# A report is never undefined (issue #301, section scan of 2026-11-28). With no input document `input` is
# undefined, and object.get(input, ...) or count(input.x) inside the report object left the whole report
# undefined for geopolitical, infrastructure and software sovereignty (and for infrastructure when every
# section was null). The first test of each pair carries no `with input as`: the runner sends no input document.

import rego.v1

test_geopolitical_no_input_document if {
	r := data.digital_sovereignty.geopolitical_sovereignty.report
	r.compliant == false
	empty := data.digital_sovereignty.geopolitical_sovereignty.report with input as {}
	r.violations == empty.violations
}

test_geopolitical_null_lists if {
	r := data.digital_sovereignty.geopolitical_sovereignty.report with input as {"geopolitical_risk": {"geopolitical_event_triggers": null, "country_exit_procedures": null}}
	r.compliant == false
	r.violation_count > 0
}

test_infrastructure_no_input_document if {
	r := data.digital_sovereignty.infrastructure_sovereignty.report
	r.compliant == false
	empty := data.digital_sovereignty.infrastructure_sovereignty.report with input as {}
	r.violations == empty.violations
}

test_infrastructure_null_sections if {
	r := data.digital_sovereignty.infrastructure_sovereignty.report with input as {"cloud_providers": null, "approved_jurisdictions": null, "hardware_components": null, "infrastructure_components": null}
	r.compliant == false
	r.violation_count > 0
}

test_software_no_input_document if {
	r := data.digital_sovereignty.software_sovereignty.report
	r.compliant == false
	empty := data.digital_sovereignty.software_sovereignty.report with input as {}
	r.violations == empty.violations
}

test_software_null_sbom_keeps_the_coverage_finding if {
	r := data.digital_sovereignty.software_sovereignty.report with input as {"sbom": null}
	empty := data.digital_sovereignty.software_sovereignty.report with input as {}
	r.violation_count == empty.violation_count
}
