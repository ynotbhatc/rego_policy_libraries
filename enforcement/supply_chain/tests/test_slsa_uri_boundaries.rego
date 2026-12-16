package supply_chain.slsa_uri_boundaries_test

import rego.v1

import data.supply_chain.slsa_governance as slsa

# Verification of 2026-12-16 (items 6 to 9): the expected source namespace must name an owner, source and builder
# are compared against it with a boundary, a URI a parser would resolve elsewhere matches nothing, and a list that
# is not an array trusts nothing. `full` passes every gate; each case changes one thing.

_builder_finding := "Provenance: Builder identity not in approved builder registry"

_source_finding := "Provenance: Build source URI does not match expected repository"

full := {
	"provenance": {
		"present": true, "signed": true, "unforgeable": true,
		"predicate_type": "https://slsa.dev/provenance/v1",
		"build_definition": {"external_parameters": {"source_uri": "https://github.com/acme/app", "ref_type": "tag"}},
		"run_details": {"builder": {"id": "https://github.com/acme/app/.github/workflows/b.yml@refs/heads/main"}},
	},
	"build": {"scripted": true, "service_generated_provenance": true, "hosted": true, "hardened": true, "isolated": true},
	"source": {"version_controlled": true, "verified_history": true},
	"signing": {"artifacts_signed": true, "signature_verified": true, "identity": {"issuer": "https://token.actions.githubusercontent.com"}},
	"sbom": {"present": true, "format": "SPDX-2.3", "components": [{"purl": "p", "license_declared": "MIT"}], "document_namespace": "n", "creation_timestamp": "t"},
	"dependencies": {"packages": [{"name": "a", "version": "1.0.0", "vulnerabilities": []}]},
	"policy": {"expected_source_uri_prefix": "https://github.com/acme"},
}

_with(prefix, source, builder) := json.patch(full, [
	{"op": "replace", "path": "/policy/expected_source_uri_prefix", "value": prefix},
	{"op": "replace", "path": "/provenance/build_definition/external_parameters/source_uri", "value": source},
	{"op": "replace", "path": "/provenance/run_details/builder/id", "value": builder},
])

_violations(doc) := vs if {
	vs := slsa.violations with input as doc
}

test_full_document_passes if {
	count(_violations(full)) == 0
	slsa.compliant with input as full
}

# item 6: a host, or a scheme, is every repository on it; nothing is trusted by default and no source matches
test_expected_prefix_without_an_owner_is_refused if {
	every prefix in ["https://", "https://github.com", "https://github.com/", "https:///acme", "http://github.com/acme", "github.com/acme"] {
		vs := _violations(_with(prefix, "https://github.com/evil/x", "https://github.com/evil/x/.github/workflows/b.yml@refs/heads/main"))
		_builder_finding in vs
		_source_finding in vs
		some v in vs
		startswith(v, "Provenance: evidence invalid - input.policy.expected_source_uri_prefix is ")
	}
}

test_expected_prefix_of_another_type_is_refused if {
	every prefix in [true, 1, ["https://github.com/acme"], {"a": "https://github.com/acme"}] {
		vs := _violations(_with(prefix, "https://github.com/acme/app", "https://github.com/acme/app/.github/workflows/b.yml@x"))
		_builder_finding in vs
		_source_finding in vs
	}
}

# item 7: the source URI is the expected value or continues it after "/" or "@"
test_source_lookalike_does_not_match if {
	every source in ["https://github.com/acme-evil/app", "https://github.com/acmeapp", "https://github.com/acme.evil/app"] {
		_source_finding in _violations(_with("https://github.com/acme", source, "https://cloudbuild.googleapis.com/GoogleHostedWorker"))
	}
}

test_source_inside_the_namespace_matches if {
	every c in [
		["https://github.com/acme", "https://github.com/acme/app"],
		["https://github.com/acme/", "https://github.com/acme/app"],
		["https://github.com/acme/app", "https://github.com/acme/app"],
		["https://github.com/acme/app", "https://github.com/acme/app@refs/tags/v1"],
		["git+https://github.com/acme/app", "git+https://github.com/acme/app@refs/tags/v1"],
	] {
		count(_violations(_with(c[0], c[1], "https://cloudbuild.googleapis.com/GoogleHostedWorker"))) == 0
	}
}

# a git+https expected value still gives the https namespace the GitHub workflow ref is held to
test_git_https_prefix_trusts_the_workflow_in_that_repository if {
	count(_violations(_with("git+https://github.com/acme/app", "git+https://github.com/acme/app@refs/tags/v1", "https://github.com/acme/app/.github/workflows/b.yml@x"))) == 0
	_builder_finding in _violations(_with("git+https://github.com/acme/app", "git+https://github.com/acme/app@refs/tags/v1", "https://github.com/acme/other/.github/workflows/b.yml@x"))
}

# item 8: a builder id with a segment a URL parser resolves, or with %, ? or #, is never trusted
test_builder_id_with_dot_segments_is_not_trusted if {
	every c in [
		["https://github.com/acme", "https://github.com/acme/../.github/workflows/b.yml@x"],
		["https://github.com/acme", "https://github.com/acme/./app/.github/workflows/b.yml@x"],
		["https://github.com/acme", "https://github.com/acme//app/.github/workflows/b.yml@x"],
		["https://github.com/acme", "https://github.com/acme/%2e%2e/.github/workflows/b.yml@x"],
		["https://github.com/acme", "https://github.com/acme/app/.github/workflows/b.yml@x?y"],
		["https://github.com/acme", "https://github.com/acme/app/.github/workflows/b.yml@x#y"],
		["https://gitlab.com/acme", "https://gitlab.com/acme/../evil/proj/-/runners/12"],
	] {
		vs := _violations(_with(c[0], concat("", [c[0], "/app"]), c[1]))
		_builder_finding in vs
		some v in vs
		startswith(v, "Provenance: evidence invalid - provenance.run_details.builder.id is ")
	}
}

test_builder_id_with_dot_segments_is_not_trusted_through_a_list if {
	id := "https://github.com/acme/../evil/r/.github/workflows/b.yml@x"
	every policy in [{"trusted_builder_prefixes": ["https://github.com/acme/"]}, {"trusted_builder_ids": [id]}] {
		doc := object.union(full, {"policy": object.union(full.policy, policy), "provenance": {"run_details": {"builder": {"id": id}}}})
		_builder_finding in _violations(doc)
	}
}

test_source_uri_with_dot_segments_does_not_match if {
	every source in ["https://github.com/acme/../evil/app", "https://github.com/acme/app?x", "https://github.com/acme/app#x", "https://github.com/acme/%2e%2e/evil"] {
		vs := _violations(_with("https://github.com/acme", source, "https://cloudbuild.googleapis.com/GoogleHostedWorker"))
		_source_finding in vs
		some v in vs
		startswith(v, "Provenance: evidence invalid - provenance.build_definition.external_parameters.source_uri is ")
	}
}

test_trusted_prefix_with_dot_segments_is_ignored if {
	doc := object.union(full, {"policy": {"trusted_builder_prefixes": ["https://github.com/acme/../"]}, "provenance": {"run_details": {"builder": {"id": "https://github.com/acme/../x"}}}})
	_builder_finding in _violations(doc)
}

# item 9: a list that is not an array trusts nothing
test_trusted_lists_of_another_type_trust_nothing if {
	every c in [
		["trusted_builder_prefixes", {"k": "https://evil.example/"}, "https://evil.example/x"],
		["trusted_builder_ids", {"k": "https://evil.example/x"}, "https://evil.example/x"],
		["trusted_builder_ids", "https://evil.example/x", "https://evil.example/x"],
	] {
		doc := object.union(full, {"policy": {c[0]: c[1]}, "provenance": {"run_details": {"builder": {"id": c[2]}}}})
		vs := _violations(doc)
		_builder_finding in vs
		sprintf("Provenance: evidence invalid - input.policy.%s is not an array of strings; no builder is trusted through it", [c[0]]) in vs
	}
}

# the runner-kind id of early GitHub attestations: not trusted by default, named, and trusted when listed
test_github_runner_kind_id_is_named_and_can_be_listed if {
	every id in ["https://github.com/actions/runner/github-hosted", "https://github.com/actions/runner/self-hosted"] {
		vs := _violations(_with("https://github.com/acme", "https://github.com/acme/app", id))
		_builder_finding in vs
		some v in vs
		startswith(v, sprintf("Provenance: builder id %s is the runner-kind id", [id]))
		listed := object.union(_with("https://github.com/acme", "https://github.com/acme/app", id), {"policy": {"trusted_builder_ids": [id]}})
		count(_violations(listed)) == 0
	}
}

test_report_names_its_own_package if {
	r := slsa.compliance_report with input as {}
	r.standard == "supply_chain.slsa_governance"
}

# The dependency list is required evidence (found by the bad-input harness, 2026-12-16): without it the pinning
# and known-vulnerability checks judged nothing and the document passed.
_dependency_finding := "Dependencies: evidence missing - input.dependencies.packages not collected (send an empty list when there is none); version pinning and known vulnerabilities could not be judged"

test_missing_dependency_list_is_a_finding if {
	every doc in [json.remove(full, ["/dependencies"]), json.remove(full, ["/dependencies/packages"]), object.union(full, {"dependencies": null})] {
		_dependency_finding in _violations(doc)
	}
}

test_empty_dependency_list_passes if {
	count(_violations(json.patch(full, [{"op": "replace", "path": "/dependencies/packages", "value": []}]))) == 0
}
