package supply_chain.slsa_bool_facts_test

import rego.v1

import data.supply_chain.slsa as overlay
import data.supply_chain.slsa_governance as slsa

# Audit 2026-11-28 (C1): a document whose yes/no facts were the STRING "false" reported
# compliant: true and current_slsa_level 3. Only the boolean true passes (library rule, #358 / #361);
# a present value that is not a boolean is an "evidence invalid" finding.

# All-pass document. One fact-name contract since 2026-12-16: the same document feeds the governance gate
# (enforcement/supply_chain/slsa_governance.rego) and the substrate overlay (benchmarks/supply_chain/slsa/slsa.rego).
all_pass := {
	"policy": {"required_slsa_level": 3, "expected_source_uri_prefix": "https://github.com/org/"},
	"provenance": {
		"present": true,
		"signed": true,
		"unforgeable": true,
		"predicate_type": "https://slsa.dev/provenance/v1",
		"build_definition": {"external_parameters": {"source_uri": "https://github.com/org/app", "ref_type": "tag"}},
		"run_details": {"builder": {"id": "https://github.com/org/app/.github/workflows/release.yml@refs/tags/v1.0.0"}},
	},
	"build": {
		"scripted": true,
		"service_generated_provenance": true,
		"hosted": true,
		"hardened": true,
		"isolated": true,
	},
	"source": {"version_controlled": true, "verified_history": true},
	"signing": {"artifacts_signed": true, "signature_verified": true, "identity": {"issuer": "https://token.actions.githubusercontent.com"}},
	"sbom": {
		"present": true,
		"format": "SPDX-2.3",
		"document_namespace": "https://sbom.example.com/app/1",
		"creation_timestamp": "2026-11-01T00:00:00Z",
		"components": [{"name": "a", "purl": "pkg:npm/a@1.0.0", "license_declared": "MIT"}],
	},
}

bool_facts := [
	["provenance", "present"],
	["provenance", "unforgeable"],
	["build", "scripted"],
	["build", "service_generated_provenance"],
	["build", "hosted"],
	["build", "hardened"],
	["build", "isolated"],
	["source", "version_controlled"],
	["source", "verified_history"],
	["signing", "artifacts_signed"],
	["signing", "signature_verified"],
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
	"SLSA: evidence invalid - input.provenance.present is not a boolean (got string)" in slsa.violations with input as doc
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
	doc := with_leaf(all_pass, ["build", "hardened"], false)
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
# Two packages, one document, one answer: the overlay (benchmarks/supply_chain/slsa/slsa.rego) and the governance
# gate read the same fact names, so the all-pass document above feeds both and they report the same build level.
# ---------------------------------------------------------------------------

test_levels_agree_all_true if {
	slsa.current_slsa_level == 3 with input as all_pass
	overlay.report.build_level == 3 with input as all_pass
}

test_levels_agree_all_string_false if {
	doc := all_leaves("false")
	slsa.current_slsa_level == 0 with input as doc
	overlay.report.build_level == 0 with input as doc
}

test_levels_agree_all_boolean_false if {
	doc := all_leaves(false)
	slsa.current_slsa_level == 0 with input as doc
	overlay.report.build_level == 0 with input as doc
}

test_levels_agree_on_bad_type_matrix if {
	every value in ["true", "false", 1, null] {
		doc := all_leaves(value)
		slsa.current_slsa_level == 0 with input as doc
		overlay.report.build_level == 0 with input as doc
	}
}

# Mixed: provenance and signing hold, the build platform is not hardened: level 2 in both.
test_levels_agree_mixed if {
	doc := with_leaf(all_pass, ["build", "hardened"], false)
	slsa.current_slsa_level == 2 with input as doc
	overlay.report.build_level == 2 with input as doc
}

# One document satisfies both modules, and the whole substrate baseline with them. Before 2026-12-16 this was
# not possible: input.dependencies was an object for the substrate and an array for the gate.
one_document := object.union(all_pass, {
	"source": {"version_controlled": true, "verified_history": true, "branch_protection": true, "required_reviews": 1, "code_owner_review": true},
	"dependencies": {"pinned": true, "vetted": true, "unresolved_purls": 0, "packages": [{"name": "a", "version": "1.0.0", "vulnerabilities": []}]},
	"vulnerabilities": {"kev_hits": 0, "unaddressed": 0},
})

test_one_document_satisfies_both_modules if {
	slsa.compliant with input as one_document
	count(slsa.violations) == 0 with input as one_document
	overlay.compliance_report.compliant == true with input as one_document
	data.supply_chain.baseline.compliance_report.compliant == true with input as one_document
	r := slsa.compliance_report with input as one_document
	r.controls_checked == {"provenance": true, "signing": true, "sbom": true, "dependencies": true, "licenses": false}
}

# ---------------------------------------------------------------------------
# Retired names: reported, and the old value never satisfies a gate.
# ---------------------------------------------------------------------------

retired := [
	{"old": ["provenance", "exists"], "new": ["provenance", "present"]},
	{"old": ["build", "hardened_platform"], "new": ["build", "hardened"]},
	{"old": ["build", "isolated_environment"], "new": ["build", "isolated"]},
	{"old": ["build", "build_service_used"], "new": ["build", "hosted"]},
	{"old": ["build", "non_falsifiable_provenance"], "new": ["provenance", "unforgeable"]},
	{"old": ["artifact", "signed"], "new": ["signing", "artifacts_signed"]},
	{"old": ["artifact", "signature_verified"], "new": ["signing", "signature_verified"]},
	{"old": ["artifact", "signing_identity"], "new": ["signing", "identity"]},
]

# the all-pass document with the new name taken away and the old name sent in its place
_sent_under_old_name(r) := doc if {
	value := object.get(all_pass, r.new, null)
	without := json.remove(all_pass, [concat("/", r.new)])
	doc := object.union(without, {r.old[0]: object.union(object.get(without, r.old[0], {}), {r.old[1]: value})})
}

test_retired_name_is_reported_and_does_not_pass if {
	every r in retired {
		doc := _sent_under_old_name(r)
		not slsa.compliant with input as doc
		msg := sprintf("SLSA: evidence invalid - input.%s was renamed input.%s", [concat(".", r.old), concat(".", r.new)])
		msg in slsa.violations with input as doc
	}
}

# the level facts among them keep the level from being reached when only the old name is sent
test_retired_level_fact_does_not_reach_level_3 if {
	every r in array.slice(retired, 0, 5) {
		doc := _sent_under_old_name(r)
		slsa.current_slsa_level < 3 with input as doc
	}
}

test_retired_provenance_exists_alone_is_no_provenance if {
	vs := slsa.violations with input as {"provenance": {"exists": true}}
	"SLSA: Build provenance attestation is missing" in vs
	"SLSA: evidence invalid - input.provenance.exists was renamed input.provenance.present" in vs
	slsa.current_slsa_level == 0 with input as {"provenance": {"exists": true}, "build": {"scripted": true}}
}

test_retired_artifact_signed_alone_is_unsigned if {
	vs := slsa.violations with input as {"artifact": {"signed": true, "signature_verified": true}}
	"Signing: Artifact is not signed (Cosign/Sigstore signature missing)" in vs
	"SLSA: evidence invalid - input.artifact.signed was renamed input.signing.artifacts_signed" in vs
}

# a retired name next to the new one is still reported: the sender is told, and the new value decides
test_retired_name_beside_new_name_is_still_reported if {
	doc := object.union(all_pass, {"artifact": {"signed": true}})
	"SLSA: evidence invalid - input.artifact.signed was renamed input.signing.artifacts_signed" in slsa.violations with input as doc
	not slsa.compliant with input as doc
	slsa.current_slsa_level == 3 with input as doc
}

test_artifact_is_release_is_not_retired if {
	doc := object.union(all_pass, {"artifact": {"is_release": true}})
	slsa.compliant with input as doc
}

test_top_level_dependency_array_is_reported_and_not_read if {
	dep := {"name": "lib", "version": "latest", "vulnerabilities": [{"cve_id": "CVE-1", "cvss_score": 9.8, "severity": "critical"}]}
	vs := slsa.violations with input as object.union(all_pass, {"dependencies": [dep]})
	"SLSA: evidence invalid - input.dependencies[] was renamed input.dependencies.packages[]" in vs
	r := slsa.compliance_report with input as object.union(all_pass, {"dependencies": [dep]})
	r.compliant == false
	r.controls_checked.dependencies == false
}

test_dependency_packages_of_another_type_is_reported if {
	every bad in ["lib", {"name": "lib"}, 3, null, true] {
		vs := slsa.violations with input as object.union(all_pass, {"dependencies": {"packages": bad}})
		msg := sprintf("Dependencies: evidence invalid - input.dependencies.packages is not an array (got %s)", [type_name(bad)])
		msg in vs
	}
}
