# Package-level METADATA for supply_chain.slsa is declared in benchmarks/supply_chain/slsa/slsa.rego (OPA allows one per package).
package supply_chain.slsa

# Software Supply Chain Security — SLSA Framework Governance
#
# Implements SLSA (Supply chain Levels for Software Artifacts) v1.2 verification
# and broader supply chain integrity controls. The SLSA v1.2 Build track is the
# v1.0 Build track unchanged; v1.2 adds a separate Source track (L1-L4).
#
# SLSA Levels (as gated below):
#   Level 1 — Provenance exists, scripted build
#   Level 2 — Version-controlled, service-generated provenance
#   Level 3 — Hardened build platform, non-falsifiable provenance
#
# These gates keep the SLSA v0.1 shape, which mixed source and build items in
# one level. Under v1.2, "scripted build" stands in for the producer's "follow a
# consistent build process" (Build L1), service-generated provenance on a build
# service is Build L2 (authentic, hosted), and hardened/isolated platform with
# non-falsifiable provenance is Build L3; "version-controlled source" is Source
# L1 and "verified history" is Source L2 (history and source provenance), which
# v1.0+ no longer counts toward a Build level. Splitting these into separate
# Build and Source levels would change the gate results, so it is left as a
# decision.
#
# Also covers: SBOM completeness, dependency hygiene, license compliance,
# artifact signing (Sigstore/Cosign), and CVE policy enforcement.
#
# OPA endpoint: POST http://localhost:8181/v1/data/supply_chain/slsa
# Input: artifact metadata, provenance attestation, SBOM, build environment facts

import rego.v1

default compliant := false

compliant if count(violations) == 0

# =============================================================================
# EVIDENCE RULE (audit 2026-11-24)
# =============================================================================
# Only the boolean true passes a yes/no fact. _unmet is defined when the fact is not the boolean true; its value
# is appended to the finding: "" for a collected false (the finding text is unchanged), " - evidence missing: <path>
# not collected" for missing or null, " - evidence invalid: <path> is not a boolean (got <type>)" for any other type
# (the strings "true", "false", "no", 0, 1). Text facts must be non-empty strings, numbers JSON numbers. The helper
# is a local copy of the template in scripts/boolean_rule_templates/ (the product loads one file at a time).
# The input document itself may be absent or not an object: every fact then reads as not collected.
default _root := {}

_root := input if is_object(input)

_fact(root, path) := value if {
	is_object(root)
	value := object.get(root, path, null)
} else := null

_problem(root, path) := sprintf("evidence missing: %s not collected", [concat(".", path)]) if _fact(root, path) == null

_problem(root, path) := sprintf("evidence invalid: %s is not a boolean (got %s)", [concat(".", path), type_name(_fact(root, path))]) if {
	_fact(root, path) != null
	not is_boolean(_fact(root, path))
}

_unmet(root, path) := "" if _fact(root, path) == false

_unmet(root, path) := concat("", [" — ", _problem(root, path)]) if not is_boolean(_fact(root, path))

# the finding text, then the evidence note: defined for every fact that is not the boolean true
_note(text, path) := concat("", [text, _unmet(_root, path)])

# the fact is the boolean true
_true(path) if _fact(_root, path) == true

# the same as a value, for the report
_is_true(path) := true if _true(path) else := false

# a non-empty string fact
_text(path) if {
	v := _fact(_root, path)
	is_string(v)
	trim_space(v) != ""
}

# a field of a list element: a non-empty string
_item_text(item, key) if {
	is_object(item)
	is_string(item[key])
	trim_space(item[key]) != ""
}

_item_true(item, key) if {
	is_object(item)
	item[key] == true
}

_list(path) := value if {
	value := _fact(_root, path)
	is_array(value)
} else := []

# =============================================================================
# SLSA LEVEL ASSESSMENT
# =============================================================================

# Minimum SLSA level required (configurable per environment)
required_slsa_level := level if {
	level := object.get(_root, ["policy", "required_slsa_level"], null)
	is_number(level)
} else := 2

# A configured level that is not a number ("3" or null) cannot be compared; the default of 2 then applies and
# the configuration itself is reported.
violations contains "SLSA Level: evidence missing - input.policy.required_slsa_level is not a number" if {
	level := object.get(_root, ["policy", "required_slsa_level"], "absent")
	level != "absent"
	level != false
	not is_number(level)
}

slsa_level_1_met if {
	_true(["provenance", "exists"])
	_true(["build", "scripted"])
}

slsa_level_2_met if {
	slsa_level_1_met
	_true(["build", "service_generated_provenance"])
	_true(["source", "version_controlled"])
	_true(["build", "build_service_used"])
}

slsa_level_3_met if {
	slsa_level_2_met
	_true(["build", "hardened_platform"])
	_true(["build", "non_falsifiable_provenance"])
	_true(["source", "verified_history"])
	_true(["build", "isolated_environment"])
}

current_slsa_level := 3 if slsa_level_3_met

current_slsa_level := 2 if {
	slsa_level_2_met
	not slsa_level_3_met
}

current_slsa_level := 1 if {
	slsa_level_1_met
	not slsa_level_2_met
}

current_slsa_level := 0 if not slsa_level_1_met

violations contains msg if {
	msg := _note("SLSA: Build provenance attestation is missing", ["provenance", "exists"])
}

violations contains msg if {
	_true(["provenance", "exists"])
	msg := _note("SLSA Level 1: Build process is not scripted (manual build steps detected)", ["build", "scripted"])
}

violations contains sprintf("SLSA Level %d: Required minimum SLSA level not met (current: %d)", [required_slsa_level, current_slsa_level]) if {
	current_slsa_level < required_slsa_level
}

violations contains msg if {
	is_number(required_slsa_level)
	required_slsa_level >= 2
	msg := _note("SLSA Level 2: Provenance not generated by the build service itself", ["build", "service_generated_provenance"])
}

violations contains msg if {
	is_number(required_slsa_level)
	required_slsa_level >= 2
	msg := _note("SLSA Level 2: Source code not in a version control system", ["source", "version_controlled"])
}

violations contains msg if {
	is_number(required_slsa_level)
	required_slsa_level >= 3
	msg := _note("SLSA Level 3: Build platform is not hardened (shared/mutable environment)", ["build", "hardened_platform"])
}

violations contains msg if {
	is_number(required_slsa_level)
	required_slsa_level >= 3
	msg := _note("SLSA Level 3: Build environment is not isolated (hermetic builds required)", ["build", "isolated_environment"])
}

# =============================================================================
# ARTIFACT SIGNING (Sigstore / Cosign)
# =============================================================================

violations contains msg if {
	msg := _note("Signing: Artifact is not signed (Cosign/Sigstore signature missing)", ["artifact", "signed"])
}

violations contains msg if {
	_true(["artifact", "signed"])
	msg := _note("Signing: Artifact signature verification failed", ["artifact", "signature_verified"])
}

violations contains "Signing: Signing identity not from an approved OIDC provider" if {
	_true(["artifact", "signed"])
	_true(["artifact", "signature_verified"])
	not approved_signing_identity(object.get(_root, ["artifact", "signing_identity"], ""))
}

approved_oidc_providers := {
	"https://token.actions.githubusercontent.com",
	"https://gitlab.com",
	"https://accounts.google.com",
}

# Exact issuer match (a trailing slash is ignored): a prefix match would accept
# lookalike hosts such as https://gitlab.com.attacker.example
approved_signing_identity(identity) if {
	is_object(identity)
	is_string(identity.issuer)
	trim_suffix(identity.issuer, "/") in approved_oidc_providers
}

# =============================================================================
# SBOM (Software Bill of Materials)
# =============================================================================

violations contains msg if {
	msg := _note("SBOM: No SBOM attached to artifact (SPDX or CycloneDX required)", ["sbom", "present"])
}

violations contains "SBOM: SBOM format not recognized (expected SPDX-2.x or CycloneDX-1.x)" if {
	_true(["sbom", "present"])
	not object.get(_root, ["sbom", "format"], "") in {"SPDX-2.2", "SPDX-2.3", "CycloneDX-1.4", "CycloneDX-1.5", "CycloneDX-1.6"}
}

violations contains "SBOM: SBOM contains no components (empty bill of materials)" if {
	_true(["sbom", "present"])
	count(_list(["sbom", "components"])) == 0
}

violations contains "SBOM: SBOM missing required field 'document_namespace'" if {
	_true(["sbom", "present"])
	not _text(["sbom", "document_namespace"])
}

violations contains "SBOM: SBOM missing required field 'creation_timestamp'" if {
	_true(["sbom", "present"])
	not _text(["sbom", "creation_timestamp"])
}

violations contains "SBOM: SBOM components are missing PURL (Package URL) identifiers" if {
	_true(["sbom", "present"])
	some component in _list(["sbom", "components"])
	not _item_text(component, "purl")
}

violations contains "SBOM: SBOM components missing license declarations" if {
	_true(["sbom", "present"])
	some component in _list(["sbom", "components"])
	not _item_text(component, "license_declared")
	not _item_text(component, "license_concluded")
}

# =============================================================================
# DEPENDENCY HYGIENE
# =============================================================================

violations contains sprintf("Dependencies: Floating version constraint '%s' found in %s (pin to exact version)", [dep.version, dep.name]) if {
	some dep in _list(["dependencies"])
	is_floating_version(dep.version)
}

is_floating_version(version) if version == "latest"
is_floating_version(version) if version == "*"
is_floating_version(version) if version == ""
is_floating_version(version) if startswith(version, "^")
is_floating_version(version) if startswith(version, "~")
is_floating_version(version) if startswith(version, ">")
is_floating_version(version) if regex.match(`(^|\.)[xX*](\.|$)`, version)

violations contains sprintf("Dependencies: %s@%s has known CVE %s (CVSS %.1f — %s)", [dep.name, dep.version, vuln.cve_id, vuln.cvss_score, vuln.severity]) if {
	some dep in _list(["dependencies"])
	some vuln in dep.vulnerabilities
	is_number(vuln.cvss_score)
	vuln.cvss_score >= 7.0
	not vuln_exempt(vuln)
}

# A vulnerability whose CVSS score is not a number cannot be ruled below the 7.0 threshold (null sorts below
# every number, so `null >= 7.0` is false and the finding above would silently not fire).
violations contains sprintf("Dependencies: %s@%s CVE %s has no numeric CVSS score (got %v); treat as high until scored", [dep.name, dep.version, object.get(vuln, "cve_id", "unknown"), object.get(vuln, "cvss_score", null)]) if {
	some dep in _list(["dependencies"])
	some vuln in dep.vulnerabilities
	not is_number(object.get(vuln, "cvss_score", null))
	not vuln_exempt(vuln)
}

violations contains sprintf("Dependencies: %s@%s has critical CVE %s with no exemption", [dep.name, dep.version, vuln.cve_id]) if {
	some dep in _list(["dependencies"])
	some vuln in dep.vulnerabilities
	vuln.severity == "critical"
	not vuln_exempt(vuln)
}

# Collectors and humans use both spellings; either one grants the exemption.
vuln_exempt(vuln) if vuln.exempted == true

vuln_exempt(vuln) if vuln.exemption_approved == true

# =============================================================================
# LICENSE COMPLIANCE
# =============================================================================

# Copyleft licenses that require special handling in commercial products
strong_copyleft_licenses := {
	"GPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later",
	"GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later",
	"AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later",
	"SSPL-1.0",
}

# Whether licences are enforced must be stated (true or false); it is never inferred from a missing field.
violations contains msg if {
	msg := concat("", ["License: policy.enforce_license_compliance not stated as true or false — ", _problem(_root, ["policy", "enforce_license_compliance"])])
}

violations contains sprintf("License: %s uses %s (strong copyleft — legal review required for commercial distribution)", [dep.name, dep.license_concluded]) if {
	_true(["policy", "enforce_license_compliance"])
	some dep in _list(["sbom", "components"])
	dep.license_concluded in strong_copyleft_licenses
	not _item_true(dep, "license_exemption_approved")
}

violations contains sprintf("License: %s has no license declaration (unknown license risk)", [dep.name]) if {
	_true(["policy", "enforce_license_compliance"])
	some dep in _list(["sbom", "components"])
	not _item_text(dep, "license_concluded")
	not _item_text(dep, "license_declared")
}

# =============================================================================
# BUILD PROVENANCE INTEGRITY
# =============================================================================

violations contains "Provenance: Build source URI missing from provenance (cannot verify repository)" if {
	_true(["provenance", "exists"])
	not _text(["provenance", "build_definition", "external_parameters", "source_uri"])
}

# Decision 2026-10-19: keep. A missing expected source means the check is
# unconfigured, which is a violation rather than a silent skip.
violations contains "Provenance: policy.expected_source_uri_prefix is not set (source URI cannot be verified)" if {
	_true(["provenance", "exists"])
	not _text(["policy", "expected_source_uri_prefix"])
}

violations contains "Provenance: Build source URI does not match expected repository" if {
	_true(["provenance", "exists"])
	_text(["provenance", "build_definition", "external_parameters", "source_uri"])
	_text(["policy", "expected_source_uri_prefix"])
	not startswith(
		_fact(_root, ["provenance", "build_definition", "external_parameters", "source_uri"]),
		_fact(_root, ["policy", "expected_source_uri_prefix"]),
	)
}

# Whether the artifact is a release must be stated: a release built from a branch is the finding, and a missing
# or mistyped is_release is never read as "not a release".
violations contains msg if {
	_true(["provenance", "exists"])
	msg := concat("", ["Provenance: artifact.is_release not stated as true or false — ", _problem(_root, ["artifact", "is_release"])])
}

violations contains "Provenance: Build triggered from unprotected ref (branch builds not allowed for releases)" if {
	_true(["provenance", "exists"])
	_true(["artifact", "is_release"])
	_fact(_root, ["provenance", "build_definition", "external_parameters", "ref_type"]) == "branch"
}

violations contains "Provenance: Provenance predicate type not SLSA v1.0" if {
	_true(["provenance", "exists"])
	object.get(_root, ["provenance", "predicate_type"], "") != "https://slsa.dev/provenance/v1"
}

violations contains "Provenance: Builder identity not in approved builder registry" if {
	_true(["provenance", "exists"])
	not approved_builder(object.get(_root, ["provenance", "run_details", "builder", "id"], ""))
}

approved_builders := {
	"https://github.com/actions/runner",
	"https://github.com/slsa-framework/slsa-github-generator",
	"https://cloudbuild.googleapis.com/GoogleHostedWorker",
	"https://gitlab.com/gitlab-org/gitlab-runner",
}

# The builder id is the approved id itself, or the approved id followed by a path or @ref
# (reusable-workflow ids look like <repo>/.github/workflows/x.yml@refs/tags/v1)
approved_builder(builder_id) if {
	is_string(builder_id)
	some approved in approved_builders
	builder_id == approved
}

approved_builder(builder_id) if {
	some approved in approved_builders
	startswith(builder_id, concat("", [approved, "/"]))
}

approved_builder(builder_id) if {
	some approved in approved_builders
	startswith(builder_id, concat("", [approved, "@"]))
}

# =============================================================================
# COMPLIANCE REPORT
# =============================================================================

slsa_assessment := {
	"compliant": compliant,
	"slsa_level_achieved": current_slsa_level,
	"slsa_level_required": required_slsa_level,
	"slsa_level_met": current_slsa_level >= required_slsa_level,
	"artifact_signed": _is_true(["artifact", "signed"]),
	"sbom_present": _is_true(["sbom", "present"]),
	"violation_count": count(violations),
	"violations": [v | some v in violations],
}

compliance_report := {
	"framework": "SLSA v1.2 + Supply Chain Governance",
	"standard": "supply_chain.slsa",
	"compliant": compliant,
	"assessment": slsa_assessment,
	"controls_checked": {
		"provenance": is_object(object.get(_root, "provenance", null)),
		"signing": is_object(object.get(_root, "artifact", null)),
		"sbom": is_object(object.get(_root, "sbom", null)),
		"dependencies": is_array(object.get(_root, "dependencies", null)),
		"licenses": _is_true(["policy", "enforce_license_compliance"]),
	},
}
