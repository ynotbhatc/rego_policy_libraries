package cra.slsa_not_loaded_test

import rego.v1

# data.supply_chain.slsa_governance not loaded: the bridge used to produce no findings, so cra.main read "supply chain
# compliant". It now reports that the evidence was not evaluated.

test_missing_upstream_is_a_finding if {
	vs := data.cra.supply_chain_evidence.violation with data.supply_chain.slsa_governance as {}
	some v in vs
	contains(v, "supply-chain evidence not evaluated")
}

test_missing_upstream_fails_cra_main_section if {
	r := data.cra.main.compliance_report with data.supply_chain.slsa_governance as {}
	r.module_summary.supply_chain_evidence.compliant == false
}

test_loaded_upstream_adds_no_such_finding if {
	vs := data.cra.supply_chain_evidence.violation with input as {}
	every v in vs {
		not contains(v, "supply-chain evidence not evaluated")
	}
}
