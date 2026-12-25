package cra.supply_chain_evidence_test

import rego.v1

# Generated smoke test for frameworks/compliance/cra/supply_chain_evidence/cra_supply_chain_evidence.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_cra_supply_chain_evidence_loads_on_empty_input if {
	m := data.cra.supply_chain_evidence with input as {}
	is_object(m)
}

test_cra_supply_chain_evidence_report_wellformed_on_empty_input if {
	report := data.cra.supply_chain_evidence.compliance_report with input as {}
	is_object(report)
	count(report) > 0
}

test_cra_supply_chain_evidence_fail_closed_on_empty_input if {
	report := data.cra.supply_chain_evidence.compliance_report with input as {}
	not object.get(report, "compliant", false) == true
}

# Semantic review 2026-11-13: bridge must match the strings SLSA really emits.
test_cra_bridge_purl_and_critical_cve_fire if {
	inp := {
		"sbom": {"present": true, "components": [{"name": "a"}]},
		"dependencies": {"packages": [{"name": "lib", "version": "1.0.0", "vulnerabilities": [{"cve_id": "CVE-2024-1", "severity": "critical", "cvss_score": 9.8}]}]},
	}
	v := data.cra.supply_chain_evidence.violation with input as inp
	gp := data.cra.supply_chain_evidence.good_practice with input as inp

	# PURL identifiers are good practice since 2026-12-16 (the regulation asks for an SBOM covering the top-level
	# dependencies and names no identifier scheme); the finding was a violation citing Annex I Part II (1).
	some m in gp
	m == "Good practice (not a requirement of the regulation): SBOM components missing PURL (Package URL) identifiers (SLSA finding)"
	every x in v {
		not contains(x, "PURL")
	}
	some m2 in v
	contains(m2, "Critical CVE in third-party component with no documented exemption")
}

test_cra_bridge_report_counts_good_practice_apart if {
	r := data.cra.supply_chain_evidence.compliance_report with input as {}
	r.controls_evaluated == 10
	r.good_practice_evaluated == 4
	is_number(r.good_practice_count)
	every g in r.good_practice {
		startswith(g, "Good practice (not a requirement of the regulation): ")
		not contains(g, "Annex")
		not contains(g, "Art.")
	}
}

# Review 2026-12-16: the SLSA gate reports a CVE without a numeric CVSS score as "has no numeric CVSS score ...
# treat as high until scored". The bridge matched none of those words, so an unscored CVE never reached the
# Art.13(6) finding.
_unscored(vuln) := {"dependencies": {"packages": [{"name": "lib", "version": "1.0.0", "vulnerabilities": [vuln]}]}}

test_cra_bridge_unscored_cve_reaches_art_13_6 if {
	every vuln in [{"cve_id": "CVE-2026-0001"}, {"cve_id": "CVE-2026-0001", "cvss_score": null}, {"cve_id": "CVE-2026-0001", "cvss_score": "9.8"}] {
		upstream := data.supply_chain.slsa_governance.violations with input as _unscored(vuln)
		some u in upstream
		contains(u, "has no numeric CVSS score")
		v := data.cra.supply_chain_evidence.violation with input as _unscored(vuln)
		some m in v
		startswith(m, "CRA Art.13(6) (via SLSA): Third-party component has a CVE with no numeric CVSS score")
	}
}

test_cra_bridge_scored_low_cve_raises_no_art_13_6_finding if {
	v := data.cra.supply_chain_evidence.violation with input as _unscored({"cve_id": "CVE-2026-0002", "cvss_score": 3.1, "severity": "low"})
	every m in v {
		not contains(m, "Art.13(6)")
	}
	exempted := data.cra.supply_chain_evidence.violation with input as _unscored({"cve_id": "CVE-2026-0003", "exempted": true})
	every m in exempted {
		not contains(m, "Art.13(6)")
	}
}

# Review 2026-12-16 (defect 12): on an empty document none of the four good-practice findings can be raised (there
# is no SBOM, no verified signature and no dependency list to read), and `good_practice_met` said true.
test_cra_bridge_good_practice_is_not_met_when_nothing_was_assessed if {
	every doc in [{}, null, {"sbom": {"present": true, "components": []}}] {
		r := data.cra.supply_chain_evidence.compliance_report with input as doc
		r.good_practice_count == 0
		r.good_practice_met == false
	}
	facts := {
		"sbom": {"present": true, "components": [{"name": "a", "purl": "pkg:generic/a@1", "license_declared": "MIT"}]},
		"signing": {"artifacts_signed": true, "signature_verified": true, "identity": {"issuer": "https://token.actions.githubusercontent.com"}},
		"dependencies": {"packages": [{"name": "a", "version": "1.0.0", "vulnerabilities": []}]},
	}
	met := data.cra.supply_chain_evidence.compliance_report with input as facts
	met.good_practice_count == 0
	met.good_practice_met == true
	floating := data.cra.supply_chain_evidence.compliance_report with input as json.patch(facts, [{"op": "replace", "path": "/dependencies/packages/0/version", "value": "latest"}])
	floating.good_practice_count == 1
	floating.good_practice_met == false
}

# Review 2026-12-25: a present provenance whose source URI or expected prefix cannot be compared was traceable
# to the bridge, which matched only "does not match".
_prov(extra) := object.union({"provenance": {"present": true, "build_definition": {"external_parameters": {"source_uri": "https://github.com/org/repo"}}}, "policy": {"expected_source_uri_prefix": "https://github.com/org/"}}, extra)

_unverifiable_hits(inp) := count([m |
	some m in data.cra.supply_chain_evidence.violation with input as inp
	contains(m, "source URI (provenance.build_definition.external_parameters.source_uri) could not be compared")
])

test_cra_bridge_source_uri_comparable_passes if {
	_unverifiable_hits(_prov({})) == 0
}

test_cra_bridge_source_uri_unverifiable_is_a_finding if {
	every inp in [
		object.union(_prov({}), {"policy": null}),
		object.union(_prov({}), {"policy": {"expected_source_uri_prefix": "https://"}}),
		object.union(_prov({}), {"provenance": {"present": true, "build_definition": "x"}}),
		object.union(_prov({}), {"provenance": {"present": true, "build_definition": {"external_parameters": {"source_uri": "https://github.com/org/../x"}}}}),
	] {
		_unverifiable_hits(inp) == 1
	}
}
