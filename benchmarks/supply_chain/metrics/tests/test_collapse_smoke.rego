package supply_chain.metrics_test

import rego.v1

# Generated smoke test for benchmarks/supply_chain/metrics/collapse.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_collapse_loads_on_empty_input if {
	m := data.supply_chain.metrics with input as {}
	is_object(m)
}

# A measurement over the library itself, not of a host: it reads no input, so the same figures come back with or
# without one.
test_collapse_report_figures if {
	r := data.supply_chain.metrics.collapse_report with input as {}
	r.frameworks == 5
	r.substrate_themes_total == 7
	r.distinct_themes_referenced == 7
	r.framework_theme_references == 20
	r == data.supply_chain.metrics.collapse_report with input as {"sbom": {"present": false}}
}
