package supply_chain.slsa_evidence_rule_test

import rego.v1

# Evidence rule (audit 2026-11-24): only the boolean true passes a yes/no fact. Missing, null and wrongly typed
# values ("true", "false", "no", 0, 1) fail the control and the finding names the problem; a collected false keeps
# the plain finding text. Data-driven: one all-pass fixture, every boolean fact mutated.

fx := {
	"policy": {"required_slsa_level": 3, "enforce_license_compliance": true, "expected_source_uri_prefix": "https://github.com/org/"},
	"provenance": {
		"exists": true,
		"predicate_type": "https://slsa.dev/provenance/v1",
		"build_definition": {"external_parameters": {"source_uri": "https://github.com/org/repo", "ref_type": "tag"}},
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
	"artifact": {
		"signed": true,
		"signature_verified": true,
		"signing_identity": {"issuer": "https://token.actions.githubusercontent.com"},
		"is_release": true,
	},
	"sbom": {
		"present": true,
		"format": "SPDX-2.3",
		"document_namespace": "https://example.org/spdx/a",
		"creation_timestamp": "2026-01-01T00:00:00Z",
		"components": [{"name": "a", "purl": "pkg:generic/a@1", "license_declared": "MIT", "license_concluded": "MIT"}],
	},
	"dependencies": [{"name": "a", "version": "1.0.0", "vulnerabilities": []}],
}

# every yes/no fact the module reads, as a JSON pointer
facts := [
	"/policy/enforce_license_compliance",
	"/provenance/exists",
	"/build/scripted",
	"/build/service_generated_provenance",
	"/build/build_service_used",
	"/build/hardened_platform",
	"/build/non_falsifiable_provenance",
	"/build/isolated_environment",
	"/source/version_controlled",
	"/source/verified_history",
	"/artifact/signed",
	"/artifact/signature_verified",
	"/artifact/is_release",
	"/sbom/present",
]

report(inp) := r if {
	r := data.supply_chain.slsa.compliance_report with input as inp
}

with_value(ptr, v) := json.patch(fx, [{"op": "replace", "path": ptr, "value": v}])

without(ptr) := json.patch(fx, [{"op": "remove", "path": ptr}])

test_all_pass_fixture_is_compliant if {
	report(fx).compliant == true
	vs := data.supply_chain.slsa.violations with input as fx
	count(vs) == 0
}

test_empty_input_fails if {
	report({}).compliant == false
}

test_every_fact_string_false_does_not_pass if {
	every ptr in facts {
		report(with_value(ptr, "false")).compliant == false
	}
}

test_every_fact_string_true_does_not_pass if {
	every ptr in facts {
		report(with_value(ptr, "true")).compliant == false
	}
}

test_every_fact_string_no_does_not_pass if {
	every ptr in facts {
		report(with_value(ptr, "no")).compliant == false
	}
}

test_every_fact_null_does_not_pass if {
	every ptr in facts {
		report(with_value(ptr, null)).compliant == false
	}
}

test_every_fact_numbers_do_not_pass if {
	every ptr in facts {
		report(with_value(ptr, 0)).compliant == false
		report(with_value(ptr, 1)).compliant == false
	}
}

test_every_fact_removed_does_not_pass if {
	every ptr in facts {
		report(without(ptr)).compliant == false
	}
}

# a string never clears a finding: the findings of the same fact as boolean false are all still there
test_string_keeps_every_finding_boolean_false_produces if {
	every ptr in facts {
		base := data.supply_chain.slsa.violations with input as with_value(ptr, false)
		every v in ["false", "true", "no", 0, 1, null] {
			vs := data.supply_chain.slsa.violations with input as with_value(ptr, v)
			every b in base {
				some x in vs
				startswith(x, b)
			}
		}
	}
}

test_strings_are_named_in_the_finding if {
	vs := data.supply_chain.slsa.violations with input as with_value("/sbom/present", "false")
	"SBOM: No SBOM attached to artifact (SPDX or CycloneDX required) — evidence invalid: sbom.present is not a boolean (got string)" in vs
}

test_null_and_missing_are_named_in_the_finding if {
	vs := data.supply_chain.slsa.violations with input as with_value("/sbom/present", null)
	"SBOM: No SBOM attached to artifact (SPDX or CycloneDX required) — evidence missing: sbom.present not collected" in vs
	vs2 := data.supply_chain.slsa.violations with input as without("/sbom/present")
	"SBOM: No SBOM attached to artifact (SPDX or CycloneDX required) — evidence missing: sbom.present not collected" in vs2
}

test_boolean_false_keeps_the_plain_text if {
	vs := data.supply_chain.slsa.violations with input as with_value("/sbom/present", false)
	"SBOM: No SBOM attached to artifact (SPDX or CycloneDX required)" in vs
	vs2 := data.supply_chain.slsa.violations with input as with_value("/artifact/signed", false)
	"Signing: Artifact is not signed (Cosign/Sigstore signature missing)" in vs2
}

# the string "false" for sbom.present used to read as present (truthy) and clear the finding
test_string_sbom_present_does_not_read_as_present if {
	vs := data.supply_chain.slsa.violations with input as with_value("/sbom/present", "false")
	some v in vs
	startswith(v, "SBOM: No SBOM attached")
}

# text facts and the numeric level
test_text_facts_must_be_non_empty_strings if {
	every ptr in ["/sbom/document_namespace", "/sbom/creation_timestamp", "/policy/expected_source_uri_prefix", "/provenance/build_definition/external_parameters/source_uri"] {
		every v in [true, false, 0, null, "", "  "] {
			report(with_value(ptr, v)).compliant == false
		}
	}
}

test_component_text_facts_must_be_strings if {
	every v in [true, 1, null, ""] {
		bad := json.patch(fx, [{"op": "replace", "path": "/sbom/components/0/purl", "value": v}])
		report(bad).compliant == false
	}
}

test_required_level_must_be_a_number if {
	every v in ["3", true, null] {
		report(with_value("/policy/required_slsa_level", v)).compliant == false
	}
}

test_license_exemption_only_as_boolean_true if {
	comp := {"name": "g", "purl": "pkg:generic/g@1", "license_declared": "GPL-3.0-only", "license_concluded": "GPL-3.0-only"}
	bad := json.patch(fx, [{"op": "add", "path": "/sbom/components/-", "value": object.union(comp, {"license_exemption_approved": "true"})}])
	report(bad).compliant == false
	ok := json.patch(fx, [{"op": "add", "path": "/sbom/components/-", "value": object.union(comp, {"license_exemption_approved": true})}])
	report(ok).compliant == true
}

# CRA bridge: the same input, every CRA finding of the SBOM keeps firing for a string
test_cra_bridge_keeps_the_sbom_finding_for_a_string if {
	vs := data.cra.supply_chain_evidence.violation with input as with_value("/sbom/present", "false")
	some v in vs
	startswith(v, "CRA Annex I Part II (1) (via SLSA): No SBOM attached")
}
