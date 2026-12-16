package supply_chain.slsa_bool_facts_test

import rego.v1

import data.supply_chain.slsa as overlay
import data.supply_chain.slsa_governance as slsa

# Audit 2026-11-28 (C1): a document whose yes/no facts were the STRING "false" reported
# compliant: true and current_slsa_level 3. Only the boolean true passes (library rule, #358 / #361);
# a present value that is not a boolean is an "evidence invalid" finding.

# All-pass document in the governance contract (enforcement/supply_chain/slsa_governance.rego).
all_pass := {
	"policy": {"required_slsa_level": 3, "expected_source_uri_prefix": "https://git.example.com/org/"},
	"provenance": {
		"exists": true,
		"predicate_type": "https://slsa.dev/provenance/v1",
		"build_definition": {"external_parameters": {"source_uri": "https://git.example.com/org/app", "ref_type": "tag"}},
		"run_details": {"builder": {"id": "https://github.com/actions/runner"}},
	},
	"build": {
		"scripted": true,
		"service_generated_provenance": true,
		"build_service_used": true,
		"hardened_platform": true,
		"non_falsifiable_provenance": true,
		"isolated_environment": true,
	},
	"source": {"version_controlled": true, "verified_history": true},
	"artifact": {"signed": true, "signature_verified": true, "signing_identity": {"issuer": "https://token.actions.githubusercontent.com"}},
	"sbom": {
		"present": true,
		"format": "SPDX-2.3",
		"document_namespace": "https://sbom.example.com/app/1",
		"creation_timestamp": "2026-11-01T00:00:00Z",
		"components": [{"name": "a", "purl": "pkg:npm/a@1.0.0", "license_declared": "MIT"}],
	},
}

bool_facts := [
	["provenance", "exists"],
	["build", "scripted"],
	["build", "service_generated_provenance"],
	["build", "build_service_used"],
	["build", "hardened_platform"],
	["build", "non_falsifiable_provenance"],
	["build", "isolated_environment"],
	["source", "version_controlled"],
	["source", "verified_history"],
	["artifact", "signed"],
	["artifact", "signature_verified"],
	["sbom", "present"],
]

with_leaf(doc, path, value) := json.patch(doc, [{"op": "replace", "path": concat("/", array.concat([""], path)), "value": value}])

# every boolean leaf of the all-pass document replaced by value
all_leaves(value) := {k: {f: _swap(v, value) | some f, v in section} |
	some k, section in all_pass
}

_swap(v, value) := value if v == true

else := v

test_all_pass_reaches_level_3 if {
	slsa.compliant with input as all_pass
	slsa.current_slsa_level == 3 with input as all_pass
}

test_string_false_document_is_not_compliant_and_reaches_no_level if {
	doc := all_leaves("false")
	not slsa.compliant with input as doc
	slsa.current_slsa_level == 0 with input as doc
	r := slsa.compliance_report with input as doc
	r.compliant == false
	r.assessment.slsa_level_achieved == 0
	r.assessment.artifact_signed == false
	r.assessment.sbom_present == false
	"SLSA: evidence invalid - input.provenance.exists is not a boolean (got string)" in slsa.violations with input as doc
}

# Bad-type matrix: each yes/no fact at "true", "false", 1 and null, everything else passing.
test_bad_type_matrix_never_passes if {
	every path in bool_facts {
		every value in ["true", "false", 1, null] {
			doc := with_leaf(all_pass, path, value)
			not slsa.compliant with input as doc
			_level_not_reached(path, doc)
			msg := sprintf("SLSA: evidence invalid - input.%s is not a boolean (got %s)", [concat(".", path), type_name(value)])
			msg in slsa.violations with input as doc
		}
	}
}

# a fact that gates a level must keep the level from being reached; signing and SBOM facts do not gate one
_level_not_reached(path, doc) if {
	not path in level_facts
} else if {
	slsa.current_slsa_level < 3 with input as doc
}

level_facts := {p | some p in array.slice(bool_facts, 0, 9)}

test_boolean_false_keeps_plain_finding_without_type_finding if {
	doc := with_leaf(all_pass, ["build", "hardened_platform"], false)
	vs := slsa.violations with input as doc
	"SLSA Level 3: Build platform is not hardened (shared/mutable environment)" in vs
	every v in vs {
		not startswith(v, "SLSA: evidence invalid")
	}
	slsa.current_slsa_level == 2 with input as doc
}

test_string_false_license_exemption_does_not_suppress_copyleft if {
	inp := {"policy": {"enforce_license_compliance": true}, "sbom": {"components": [{"name": "left-pad", "license_concluded": "GPL-3.0-only", "license_exemption_approved": "false"}]}}
	vs := slsa.violations with input as inp
	"License: left-pad uses GPL-3.0-only (strong copyleft — legal review required for commercial distribution)" in vs
	"License: evidence invalid - input.sbom.components[0].license_exemption_approved is not a boolean (got string)" in vs
}

test_string_required_level_false_is_reported if {
	vs := slsa.violations with input as {"policy": {"required_slsa_level": false}}
	"SLSA Level: evidence missing - input.policy.required_slsa_level is not a number" in vs
}

# ---------------------------------------------------------------------------
# Two packages, one answer: the overlay (benchmarks/supply_chain/slsa/slsa.rego, substrate contract)
# and the governance module (governance contract) must report the same build level for a document
# that carries both contracts' facts.
# ---------------------------------------------------------------------------

substrate_facts(b) := {
	"provenance": {"present": b, "signed": b},
	"signing": {"artifacts_signed": b},
	"build": {"hardened": b, "isolated": b},
}

both(gov, sub) := object.union(gov, {k: object.union(object.get(gov, k, {}), v) | some k, v in sub})

test_levels_agree_all_true if {
	doc := both(all_pass, substrate_facts(true))
	slsa.current_slsa_level == 3 with input as doc
	overlay.report.build_level == 3 with input as doc
}

test_levels_agree_all_string_false if {
	doc := both(all_leaves("false"), substrate_facts("false"))
	slsa.current_slsa_level == 0 with input as doc
	overlay.report.build_level == 0 with input as doc
}

test_levels_agree_all_boolean_false if {
	doc := both(all_leaves(false), substrate_facts(false))
	slsa.current_slsa_level == 0 with input as doc
	overlay.report.build_level == 0 with input as doc
}

test_levels_agree_on_bad_type_matrix if {
	every value in ["true", "false", 1, null] {
		doc := both(all_leaves(value), substrate_facts(value))
		slsa.current_slsa_level == 0 with input as doc
		overlay.report.build_level == 0 with input as doc
	}
}

# Mixed: provenance and signing hold, the build platform is not hardened → level 2 in both.
test_levels_agree_mixed if {
	gov := with_leaf(all_pass, ["build", "hardened_platform"], false)
	sub := json.patch(substrate_facts(true), [{"op": "replace", "path": "/build/hardened", "value": false}])
	doc := both(gov, sub)
	slsa.current_slsa_level == 2 with input as doc
	overlay.report.build_level == 2 with input as doc
}
