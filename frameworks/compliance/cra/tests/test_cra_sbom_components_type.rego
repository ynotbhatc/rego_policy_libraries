package cra.sbom_components_type_test

import rego.v1

# sbom.components null or a text had no finding: SLSA counts the entries of a list.
test_components_that_are_not_a_list if {
	every bad in [null, "none", {"a": 1}] {
		some v in data.cra.supply_chain_evidence.violation with input as {"sbom": {"present": true, "format": "SPDX-2.3", "components": bad}}
		contains(v, "sbom.components is not a list")
	}
	every v in data.cra.supply_chain_evidence.violation {
		not contains(v, "is not a list")
	} with input as {"sbom": {"present": true, "components": [{"name": "a"}]}}
}
