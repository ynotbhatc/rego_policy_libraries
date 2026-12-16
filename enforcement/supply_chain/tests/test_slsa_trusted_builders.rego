package supply_chain.slsa_trusted_builders_test

import rego.v1

import data.supply_chain.slsa_governance as slsa

# Trusted builders (2026-12-16). The registry held three ids no provider emits for SLSA v1 provenance. The default
# set now follows what each provider documents as builder.id, and the organization can send its own lists.

_finding := "Provenance: Builder identity not in approved builder registry"

_v02_finding := "Provenance: predicate v0.2 is not supported (https://slsa.dev/provenance/v0.2, as slsa-github-generator emits it); send SLSA provenance v1 (https://slsa.dev/provenance/v1)"

_doc(id, policy) := {
	"policy": policy,
	"provenance": {"present": true, "predicate_type": "https://slsa.dev/provenance/v1", "run_details": {"builder": {"id": id}}},
}

_flagged(id, policy) if _finding in slsa.violations with input as _doc(id, policy)

_own := {"expected_source_uri_prefix": "https://github.com/octocat/"}

_own_gitlab := {"expected_source_uri_prefix": "https://gitlab.com/my-group/my-project"}

# Ids in the shape each provider documents.
_github_id := "https://github.com/octocat/builders/.github/workflows/builder_go_slsa3.yml@refs/tags/v1.0.0"

_gcb_id := "https://cloudbuild.googleapis.com/GoogleHostedWorker"

_gitlab_id := "https://gitlab.com/my-group/my-project/test-runner-generated-slsa-statement/-/runners/12270857"

test_default_accepts_google_cloud_build_hosted_worker if {
	not _flagged(_gcb_id, {})
	not _flagged(_gcb_id, _own)
}

test_default_accepts_github_workflow_ref_in_own_namespace if {
	not _flagged(_github_id, _own)
	not _flagged("https://github.com/octocat/hello-world/.github/workflows/release.yaml@refs/heads/main", _own)
}

test_default_accepts_gitlab_runner_url_in_own_namespace if {
	not _flagged(_gitlab_id, _own_gitlab)
}

# a workflow or runner outside the organization's namespace, or with no namespace configured, is not trusted
test_default_rejects_github_and_gitlab_ids_outside_own_namespace if {
	_flagged(_github_id, {})
	_flagged(_github_id, {"expected_source_uri_prefix": "https://github.com/other-org/"})
	_flagged(_gitlab_id, {})
	_flagged(_gitlab_id, {"expected_source_uri_prefix": "https://gitlab.com/other-group/"})
	_flagged("https://github.com/octocat-lookalike/builders/.github/workflows/b.yml@refs/tags/v1", {"expected_source_uri_prefix": "https://github.com/octocat"})
}

# the entries the registry held until 2026-12-16 no longer match anything
test_old_registry_entries_no_longer_match if {
	every id in [
		"https://github.com/actions/runner",
		"https://github.com/actions/runner/github-hosted",
		"https://gitlab.com/gitlab-org/gitlab-runner",
		"https://gitlab.com/gitlab-org/gitlab-runner/-/blob/v19.0.0/PROVENANCE.md",
		"https://github.com/slsa-framework/slsa-github-generator",
		"https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v1.9.0",
	] {
		_flagged(id, {})
		_flagged(id, _own)
	}
}

test_ids_of_the_wrong_shape_are_rejected if {
	every id in [
		"",
		"https://github.com/octocat/builders",
		"https://github.com/octocat/builders/.github/workflows/b.yml",
		"https://github.com.evil.example/octocat/builders/.github/workflows/b.yml@refs/tags/v1",
		"https://cloudbuild.googleapis.com/GoogleHostedWorker/extra",
		"https://cloudbuild.googleapis.com/GoogleHostedWorker@evil",
		"https://github.com/octocat/x/-/runners/1",
	] {
		_flagged(id, _own)
	}
}

test_builder_id_of_another_type_is_rejected if {
	every id in [null, 1, true, ["https://cloudbuild.googleapis.com/GoogleHostedWorker"], {"id": "x"}] {
		_flagged(id, _own)
	}
	_finding in slsa.violations with input as {"provenance": {"present": true}}
}

# ── the organization's own lists ──
test_org_trusted_id_is_accepted_exactly if {
	policy := {"trusted_builder_ids": ["https://gitlab.example.com/groups/user/-/runners/33"]}
	not _flagged("https://gitlab.example.com/groups/user/-/runners/33", policy)
	_flagged("https://gitlab.example.com/groups/user/-/runners/334", policy)
}

test_org_trusted_prefix_is_accepted if {
	policy := {"trusted_builder_prefixes": ["https://github.com/shared-org/builders/.github/workflows/"]}
	not _flagged("https://github.com/shared-org/builders/.github/workflows/go.yml@refs/tags/v2", policy)
	_flagged("https://github.com/shared-org/builders-evil/.github/workflows/go.yml@refs/tags/v2", policy)
}

# when the organization sends a list, only its lists count: the defaults no longer apply
test_org_lists_replace_the_defaults if {
	policy := object.union(_own, {"trusted_builder_ids": ["https://ci.example.com/builder"]})
	_flagged(_gcb_id, policy)
	_flagged(_github_id, policy)
	not _flagged("https://ci.example.com/builder", policy)
	_flagged(_gcb_id, object.union(_own, {"trusted_builder_ids": []}))
}

# the slsa-github-generator can be trusted by listing it, but its v0.2 predicate is still named
test_org_can_list_an_id_the_default_does_not_trust if {
	id := "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v1.9.0"
	policy := {"trusted_builder_prefixes": ["https://github.com/slsa-framework/slsa-github-generator/"]}
	not _flagged(id, policy)
}

test_malformed_org_lists_trust_nothing_and_are_reported if {
	every bad in ["https://cloudbuild.googleapis.com/GoogleHostedWorker", null, {"a": "b"}, [1], [null], true] {
		every key in ["trusted_builder_ids", "trusted_builder_prefixes"] {
			policy := object.union(_own, {key: bad})
			_flagged(_gcb_id, policy)
			_flagged(_github_id, policy)
			msg := sprintf("Provenance: evidence invalid - input.policy.%s is not an array of strings; no builder is trusted through it", [key])
			msg in slsa.violations with input as _doc(_gcb_id, policy)
		}
	}
}

test_prefix_that_is_not_a_url_ending_in_slash_is_ignored_and_reported if {
	every bad in ["https://github.com/octocat", "", "https://", "http://github.com/octocat/", "github.com/octocat/"] {
		policy := {"trusted_builder_prefixes": [bad]}
		_flagged(_github_id, policy)
		msg := sprintf("Provenance: evidence invalid - input.policy.trusted_builder_prefixes entry %v is not an https:// URL ending in '/'; it is ignored", [bad])
		msg in slsa.violations with input as _doc(_github_id, policy)
	}
}

test_empty_string_in_trusted_ids_does_not_trust_a_missing_builder_id if {
	_finding in slsa.violations with input as {"policy": {"trusted_builder_ids": [""]}, "provenance": {"present": true}}
}

# ── predicate v0.2 ──
test_predicate_v02_is_named_not_supported if {
	doc := {"provenance": {
		"present": true,
		"predicate_type": "https://slsa.dev/provenance/v0.2",
		"run_details": {"builder": {"id": "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v1.2.2"}},
	}}
	vs := slsa.violations with input as doc
	_v02_finding in vs
	not "Provenance: Provenance predicate type not SLSA v1.0" in vs
	not slsa.compliant with input as doc
}

test_predicate_v02_fails_even_when_its_builder_is_listed if {
	doc := {
		"policy": {"trusted_builder_prefixes": ["https://github.com/slsa-framework/slsa-github-generator/"]},
		"provenance": {
			"present": true,
			"predicate_type": "https://slsa.dev/provenance/v0.2",
			"run_details": {"builder": {"id": "https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/v1.2.2"}},
		},
	}
	vs := slsa.violations with input as doc
	_v02_finding in vs
	not _finding in vs
}

test_predicate_v1_and_unknown_types_keep_their_findings if {
	v1 := slsa.violations with input as {"provenance": {"present": true, "predicate_type": "https://slsa.dev/provenance/v1"}}
	not _v02_finding in v1
	not "Provenance: Provenance predicate type not SLSA v1.0" in v1
	every other in ["https://slsa.dev/provenance/v0.1", "", null, 2] {
		vs := slsa.violations with input as {"provenance": {"present": true, "predicate_type": other}}
		"Provenance: Provenance predicate type not SLSA v1.0" in vs
		not _v02_finding in vs
	}
}
