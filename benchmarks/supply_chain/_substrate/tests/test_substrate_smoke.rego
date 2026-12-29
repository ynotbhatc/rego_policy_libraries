package supply_chain.substrate_test

import rego.v1

# Generated smoke test for benchmarks/supply_chain/_substrate/substrate.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_substrate_loads_on_empty_input if {
	m := data.supply_chain.substrate with input as {}
	is_object(m)
}

# #300 type traps: a non-number must not pass source_control_ok.
test_source_control_ok_number_type_traps if {
	data.supply_chain.substrate.source_control_ok with input as {"source": {"branch_protection": true, "code_owner_review": true, "required_reviews": 1}}
	not data.supply_chain.substrate.source_control_ok with input as {"source": {"branch_protection": true, "code_owner_review": true, "required_reviews": "1"}}
	not data.supply_chain.substrate.source_control_ok with input as {"source": {"branch_protection": true, "code_owner_review": true, "required_reviews": null}}
	not data.supply_chain.substrate.source_control_ok with input as {"source": {"branch_protection": true, "code_owner_review": true, "required_reviews": "not-a-number"}}
}

# an SBOM whose components cannot be read holds no inventory
test_unreadable_components_are_no_sbom if {
	every components in [null, "x", {}, {"0": {"name": "openssl"}}, [], [null], [""], ["pkg:rpm/openssl"], [{}], [{"name": null}]] {
		not data.supply_chain.substrate.sbom_ok with input as {"sbom": {"present": true, "components": components}}
	}
	every components in [[{"name": "openssl", "version": "3.2"}], [{"purl": "pkg:rpm/openssl"}]] {
		data.supply_chain.substrate.sbom_ok with input as {"sbom": {"present": true, "components": components}}
	}
}

# A library with no verdict of its own: the frameworks read satisfied / unsatisfied.
test_every_theme_is_unsatisfied_on_empty_input if {
	count(data.supply_chain.substrate.satisfied) == 0 with input as {}
	data.supply_chain.substrate.unsatisfied == object.keys(data.supply_chain.substrate.themes) with input as {}
}

test_a_failing_fact_leaves_only_its_theme_unsatisfied if {
	good := {
		"sbom": {"present": true, "components": [{"name": "openssl"}]},
		"provenance": {"present": true, "signed": true},
		"signing": {"artifacts_signed": true},
		"source": {"branch_protection": true, "required_reviews": 1, "code_owner_review": true},
		"dependencies": {"pinned": true, "vetted": true, "unresolved_purls": 0},
		"vulnerabilities": {"kev_hits": 0, "unaddressed": 0},
		"build": {"hardened": true, "isolated": true},
	}
	count(data.supply_chain.substrate.unsatisfied) == 0 with input as good
	bad := object.union(good, {"vulnerabilities": {"kev_hits": 1}})
	data.supply_chain.substrate.unsatisfied == {"vulns"} with input as bad
}
