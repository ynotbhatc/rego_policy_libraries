# This module has its own package. Until 2026-12 it shared `package supply_chain.slsa` with the substrate overlay
# in benchmarks/supply_chain/slsa/slsa.rego; the two are separate packages now (audit 2026-12-14, L4). The overlay
# keeps `supply_chain.slsa` (level, report); the governance gate is `supply_chain.slsa_governance` (violations,
# compliant, compliance_report).
#
# One fact-name contract since 2026-12-16: both modules read the same names, so one input document feeds both.
# Where the substrate (benchmarks/supply_chain/_substrate/substrate.rego) already had a name it is the name used
# here; the facts only this gate reads carry the SLSA v1 requirement words ("Hosted", "Isolated", "Provenance is
# Unforgeable", https://slsa.dev/spec/v1.2/build-requirements). Retired names are listed in _slsa_retired: an
# input that still carries one gets "SLSA: evidence invalid - input.<old> was renamed input.<new>", and the old
# value is never read by a gate. The contract and the mapping from each provider's provenance fields to these
# facts are in benchmarks/supply_chain/README.md and benchmarks/supply_chain/PROVENANCE_MAPPING.md.

# METADATA
# title: "SLSA v1.2 and supply-chain governance gate (provenance, signing, SBOM, dependencies)"
# custom:
#   class: enforcement
#   framework: enforcement_supply_chain
#   source: aac
#   domains: [supply-chain]
#   coverage:
#     checks: 53
#     cited: 4
#     density: gate
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: n/a
#     as_of: v2.8.0
package supply_chain.slsa_governance

# Software Supply Chain Security — SLSA Framework Governance
#
# Implements SLSA (Supply chain Levels for Software Artifacts) v1.2 verification
# and broader supply chain integrity controls. The SLSA v1.2 Build track is the
# v1.0 Build track unchanged; v1.2 adds a separate Source track (L1-L4).
#
# Build levels (as gated below) follow the SLSA v1.x Build track, which v1.2 keeps unchanged
# (https://slsa.dev/spec/v1.2/build-track-basics, https://slsa.dev/spec/v1.2/build-requirements). The build
# platform requirements, by the specification's own names:
#
#   Build L1  "Provenance Exists"                       provenance.present
#   Build L2  "Provenance is Authentic" and "Hosted"    + provenance.signed, build.hosted
#   Build L3  "Provenance is Unforgeable" and "Isolated" + provenance.unforgeable, build.isolated, build.hardened
#
# build.hardened is the organization's statement that the platform is the hardened one Build L3 is named for
# ("Build L3: Hardened builds"); the substrate's build-hardening theme reads it with build.isolated, and the
# overlay in benchmarks/supply_chain/slsa/slsa.rego uses the same three definitions, so both report the same
# Build level for any document.
#
# What is reported beside the Build level and does not decide it (changed 2026-12-16; until then these gates kept
# the SLSA v0.1 shape, which mixed source and build items in one level):
#
#   build.scripted                        the producer requirement "Follow a consistent build process"
#   build.service_generated_provenance    part of "Provenance is Authentic": the platform generated the provenance
#   source.version_controlled             Source track, "Level 1: Version controlled"
#   source.verified_history               Source track, "Level 2: History & Provenance"
#                                         (https://slsa.dev/spec/v1.2/source-requirements)
#
# Their findings keep the conditions they had, so the gate's verdict for a given required level is as strict as
# before; only the Build level number no longer moves with them. v1.0 took the source items out of the Build
# track, and v1.2 gives them a Source track of their own, which this gate does not grade.
#
# Also covers: SBOM completeness, dependency hygiene, license compliance,
# artifact signing (Sigstore/Cosign), and CVE policy enforcement.
#
# OPA endpoint: POST http://localhost:8181/v1/data/supply_chain/slsa_governance
# Input: artifact metadata, provenance attestation, SBOM, build environment facts (benchmarks/supply_chain/README.md)

import rego.v1

# The input document, or {} when there is none: with no input document at all `input` is undefined, and an
# object.get(input, ...) inside the report would leave the whole report undefined instead of not compliant.
default _input := {}

_input := input if is_object(input)

default compliant := false

compliant if count(violations) == 0

# =============================================================================
# SLSA LEVEL ASSESSMENT
# =============================================================================

# Minimum SLSA level required (configurable per environment)
# The level comes from the same input as the build facts, so it has a floor: a level below 1 is not a SLSA level
# and would switch every level gate off (0 and -1 did until 2026-12-16). Such a value is reported and the
# default of 2 applies.
required_slsa_level := input.policy.required_slsa_level if {
	is_number(input.policy.required_slsa_level)
	input.policy.required_slsa_level >= 1
} else := 2

violations contains sprintf("SLSA Level: input.policy.required_slsa_level is %v, below SLSA level 1; the default of 2 applies", [input.policy.required_slsa_level]) if {
	is_number(input.policy.required_slsa_level)
	input.policy.required_slsa_level < 1
}

# A configured level that is not a number ("3" or null) cannot be compared; the default of 2 then applies and
# the configuration itself is reported.
violations contains "SLSA Level: evidence missing - input.policy.required_slsa_level is not a number" if {
	_slsa_has(["policy", "required_slsa_level"])
	not is_number(object.get(_input, ["policy", "required_slsa_level"], 0))
}

# -----------------------------------------------------------------------------
# Yes/no facts: only the boolean true passes (library rule since #358 / #361).
# A missing fact, null, or a value of another type (the strings "true" / "false",
# 1, ...) never satisfies a gate; a present value that is not a boolean is also
# reported as evidence invalid. `input.x` as a bare condition is truthy for any
# value but false/undefined, and `not input.x` is false for the string "false",
# so neither is used on a yes/no fact here.
# -----------------------------------------------------------------------------

_slsa_bool_facts := [
	["provenance", "present"],
	["provenance", "signed"],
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
	["artifact", "is_release"],
	["sbom", "present"],
	["policy", "enforce_license_compliance"],
]

# true when the leaf at path is present in the input (any value, null included)
_slsa_has(path) if {
	parent := object.get(_input, array.slice(path, 0, count(path) - 1), null)
	is_object(parent)
	path[count(path) - 1] in object.keys(parent)
}

_slsa_true(path) if object.get(_input, path, null) == true

# the same test as a value that is always defined (true or false), for report fields
_slsa_is_true(path) := object.get(_input, path, null) == true

violations contains sprintf("SLSA: evidence invalid - input.%s is not a boolean (got %s)", [concat(".", path), type_name(object.get(_input, path, null))]) if {
	some path in _slsa_bool_facts
	_slsa_has(path)
	not is_boolean(object.get(_input, path, null))
}

# -----------------------------------------------------------------------------
# Retired fact names (one contract, 2026-12-16). No rule reads the old name, so its value cannot satisfy a gate;
# its presence is reported so the sender learns what to rename. There is no period in which both names count:
# an old `true` next to a new `false` would otherwise pass.
# -----------------------------------------------------------------------------

_slsa_retired := [
	{"old": ["provenance", "exists"], "new": "provenance.present"},
	{"old": ["build", "hardened_platform"], "new": "build.hardened"},
	{"old": ["build", "isolated_environment"], "new": "build.isolated"},
	{"old": ["build", "build_service_used"], "new": "build.hosted"},
	{"old": ["build", "non_falsifiable_provenance"], "new": "provenance.unforgeable"},
	{"old": ["artifact", "signed"], "new": "signing.artifacts_signed"},
	{"old": ["artifact", "signature_verified"], "new": "signing.signature_verified"},
	{"old": ["artifact", "signing_identity"], "new": "signing.identity"},
]

violations contains sprintf("SLSA: evidence invalid - input.%s was renamed input.%s", [concat(".", r.old), r.new]) if {
	some r in _slsa_retired
	_slsa_has(r.old)
}

# The dependency list was the top-level array input.dependencies; the substrate reads input.dependencies as an
# object (pinned, vetted, unresolved_purls), so one document could not feed both. The list is
# input.dependencies.packages.
violations contains "SLSA: evidence invalid - input.dependencies[] was renamed input.dependencies.packages[]" if {
	is_array(object.get(_input, "dependencies", null))
}

violations contains sprintf("Dependencies: evidence invalid - input.dependencies.packages is not an array (got %s)", [type_name(object.get(_input, ["dependencies", "packages"], null))]) if {
	_slsa_has(["dependencies", "packages"])
	not is_array(object.get(_input, ["dependencies", "packages"], null))
}

violations contains sprintf("License: evidence invalid - input.sbom.components[%d].license_exemption_approved is not a boolean (got %s)", [i, type_name(dep.license_exemption_approved)]) if {
	some i, dep in input.sbom.components
	is_object(dep)
	"license_exemption_approved" in object.keys(dep)
	not is_boolean(dep.license_exemption_approved)
}

# Build L1: "Provenance Exists".
slsa_level_1_met if _slsa_true(["provenance", "present"])

# Build L2: "Provenance is Authentic" (the signature on the provenance was verified) and "Hosted".
slsa_level_2_met if {
	slsa_level_1_met
	_slsa_true(["provenance", "signed"])
	_slsa_true(["build", "hosted"])
}

# Build L3: "Provenance is Unforgeable" and "Isolated", on the hardened platform the level is named for.
slsa_level_3_met if {
	slsa_level_2_met
	_slsa_true(["provenance", "unforgeable"])
	_slsa_true(["build", "isolated"])
	_slsa_true(["build", "hardened"])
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

violations contains "SLSA: Build provenance attestation is missing" if {
	not _slsa_true(["provenance", "present"])
}

violations contains "SLSA Level 1: Build process is not scripted (manual build steps detected)" if {
	_slsa_true(["provenance", "present"])
	not _slsa_true(["build", "scripted"])
}

violations contains sprintf("SLSA Level %d: Required minimum SLSA level not met (current: %d)", [required_slsa_level, current_slsa_level]) if {
	current_slsa_level < required_slsa_level
}

violations contains "SLSA Level 2: Provenance not generated by the build service itself" if {
	is_number(required_slsa_level)
	required_slsa_level >= 2
	not _slsa_true(["build", "service_generated_provenance"])
}

violations contains "SLSA Level 2: Provenance is not signed, or its signature was not verified (Provenance is Authentic)" if {
	is_number(required_slsa_level)
	required_slsa_level >= 2
	not _slsa_true(["provenance", "signed"])
}

violations contains "SLSA Level 2: Build did not run on a hosted build platform (Hosted)" if {
	is_number(required_slsa_level)
	required_slsa_level >= 2
	not _slsa_true(["build", "hosted"])
}

# Source track, reported beside the Build level. The conditions are the ones these two facts had while they
# decided a level (version control from required level 2, verified history from 3), so no gate got looser.
violations contains "SLSA Source track: Source code not in a version control system (Source Level 1: Version controlled)" if {
	is_number(required_slsa_level)
	required_slsa_level >= 2
	not _slsa_true(["source", "version_controlled"])
}

violations contains "SLSA Source track: Source history is not verified (Source Level 2: History & Provenance)" if {
	is_number(required_slsa_level)
	required_slsa_level >= 3
	not _slsa_true(["source", "verified_history"])
}

violations contains "SLSA Level 3: Build platform is not hardened (shared/mutable environment)" if {
	is_number(required_slsa_level)
	required_slsa_level >= 3
	not _slsa_true(["build", "hardened"])
}

# "Isolated" is not "Hermetic": the specification says the two are "not to be confused"
# (https://slsa.dev/spec/v1.2/build-requirements), so the finding no longer asks for hermetic builds.
violations contains "SLSA Level 3: Build environment is not isolated (Isolated)" if {
	is_number(required_slsa_level)
	required_slsa_level >= 3
	not _slsa_true(["build", "isolated"])
}

violations contains "SLSA Level 3: Provenance is not unforgeable (Provenance is Unforgeable)" if {
	is_number(required_slsa_level)
	required_slsa_level >= 3
	not _slsa_true(["provenance", "unforgeable"])
}

# =============================================================================
# ARTIFACT SIGNING (Sigstore / Cosign)
# =============================================================================

violations contains "Signing: Artifact is not signed (Cosign/Sigstore signature missing)" if {
	not _slsa_true(["signing", "artifacts_signed"])
}

violations contains "Signing: Artifact signature verification failed" if {
	_slsa_true(["signing", "artifacts_signed"])
	not _slsa_true(["signing", "signature_verified"])
}

violations contains "Signing: Signing identity not from an approved OIDC provider" if {
	_slsa_true(["signing", "artifacts_signed"])
	_slsa_true(["signing", "signature_verified"])
	not approved_signing_identity(object.get(_input, ["signing", "identity"], ""))
}

approved_oidc_providers := {
	"https://token.actions.githubusercontent.com",
	"https://gitlab.com",
	"https://accounts.google.com",
}

# Exact issuer match (a trailing slash is ignored): a prefix match would accept
# lookalike hosts such as https://gitlab.com.attacker.example
approved_signing_identity(identity) if {
	trim_suffix(identity.issuer, "/") in approved_oidc_providers
}

# =============================================================================
# SBOM (Software Bill of Materials)
# =============================================================================

violations contains "SBOM: No SBOM attached to artifact (SPDX or CycloneDX required)" if {
	not _slsa_true(["sbom", "present"])
}

violations contains "SBOM: SBOM format not recognized (expected SPDX-2.x or CycloneDX-1.x)" if {
	_slsa_true(["sbom", "present"])
	not object.get(_input, ["sbom", "format"], "") in {"SPDX-2.2", "SPDX-2.3", "CycloneDX-1.4", "CycloneDX-1.5", "CycloneDX-1.6"}
}

violations contains "SBOM: SBOM contains no components (empty bill of materials)" if {
	_slsa_true(["sbom", "present"])
	object.get(_input, ["sbom", "components"], null) in {null, []}
}

# a fact that is stated as text: null, "" and any other type state nothing
_slsa_text(v) if {
	is_string(v)
	trim_space(v) != ""
}

_slsa_name(o) := o.name if {
	_slsa_text(o.name)
} else := "<unnamed>"

violations contains sprintf("SBOM: evidence invalid - input.sbom.components is not an array of objects (got %s)", [_slsa_rows_problem(rows)]) if {
	_slsa_true(["sbom", "present"])
	rows := object.get(_input, ["sbom", "components"], null)
	rows != null
}

# what is wrong with a list whose rows must be objects; undefined when nothing is
_slsa_rows_problem(rows) := type_name(rows) if {
	not is_array(rows)
} else := sprintf("a row that is %s", [type_name(bad[0])]) if {
	bad := [r | some r in rows; not is_object(r)]
	count(bad) > 0
}

violations contains "SBOM: SBOM missing required field 'document_namespace'" if {
	_slsa_true(["sbom", "present"])
	not _slsa_text(object.get(_input, ["sbom", "document_namespace"], null))
}

violations contains "SBOM: SBOM missing required field 'creation_timestamp'" if {
	_slsa_true(["sbom", "present"])
	not _slsa_text(object.get(_input, ["sbom", "creation_timestamp"], null))
}

violations contains "SBOM: SBOM components are missing PURL (Package URL) identifiers" if {
	_slsa_true(["sbom", "present"])
	some component in input.sbom.components
	not _slsa_text(object.get(component, "purl", null))
}

violations contains "SBOM: SBOM components missing license declarations" if {
	_slsa_true(["sbom", "present"])
	some component in input.sbom.components
	not _slsa_text(object.get(component, "license_declared", null))
	not _slsa_text(object.get(component, "license_concluded", null))
}

# =============================================================================
# DEPENDENCY HYGIENE
# =============================================================================

violations contains sprintf("Dependencies: Floating version constraint '%s' found in %s (pin to exact version)", [dep.version, _slsa_name(dep)]) if {
	some dep in _slsa_packages
	is_floating_version(dep.version)
}

# The dependency list is required evidence: without it the pinning and known-vulnerability checks below judge
# nothing, and until 2026-12-16 a document with no list passed them (found by the bad-input harness: dropping
# `dependencies` from an all-pass document stayed compliant). A product with no third-party package sends an
# empty list.
violations contains "Dependencies: evidence missing - input.dependencies.packages not collected (send an empty list when there is none); version pinning and known vulnerabilities could not be judged" if {
	not _slsa_has(["dependencies", "packages"])
}

# The dependency list, or nothing when it is absent or not an array (a value of another type is reported above).
_slsa_packages := input.dependencies.packages if is_array(input.dependencies.packages)

violations contains sprintf("Dependencies: evidence invalid - input.dependencies.packages holds %s; it was not judged", [_slsa_rows_problem(_slsa_packages)])

violations contains sprintf("Dependencies: evidence missing - %s has no version (pin to exact version)", [_slsa_name(dep)]) if {
	some dep in _slsa_packages
	is_object(dep)
	not is_string(object.get(dep, "version", null))
}

violations contains sprintf("Dependencies: evidence invalid - the vulnerabilities of %s are not an array of objects (got %s)", [_slsa_name(dep), _slsa_rows_problem(listed)]) if {
	some dep in _slsa_packages
	is_object(dep)
	listed := object.get(dep, "vulnerabilities", null)
	listed != null
}

# Absent or null: nobody looked, or the result was lost. A package with no known vulnerability has an empty list.
violations contains sprintf("Dependencies: evidence missing - the vulnerabilities of %s were not collected (send an empty list when none is known)", [_slsa_name(dep)]) if {
	some dep in _slsa_packages
	is_object(dep)
	object.get(dep, "vulnerabilities", null) == null
}

is_floating_version(version) if version == "latest"
is_floating_version(version) if version == "*"
is_floating_version(version) if version == ""
is_floating_version(version) if startswith(version, "^")
is_floating_version(version) if startswith(version, "~")
is_floating_version(version) if startswith(version, ">")
is_floating_version(version) if regex.match(`(^|\.)[xX*](\.|$)`, version)

violations contains sprintf("Dependencies: %s@%s has known CVE %s (CVSS %.1f — %v)", [_slsa_name(dep), _slsa_version(dep), _slsa_cve(vuln), vuln.cvss_score, object.get(vuln, "severity", "no severity")]) if {
	some dep in _slsa_packages
	some vuln in dep.vulnerabilities
	is_number(vuln.cvss_score)
	vuln.cvss_score >= 7.0
	not vuln_exempt(vuln)
}

# A vulnerability whose CVSS score is not a number cannot be ruled below the 7.0 threshold (null sorts below
# every number, so `null >= 7.0` is false and the finding above would silently not fire).
violations contains sprintf("Dependencies: %s@%s CVE %s has no numeric CVSS score (got %v); treat as high until scored", [_slsa_name(dep), _slsa_version(dep), _slsa_cve(vuln), object.get(vuln, "cvss_score", null)]) if {
	some dep in _slsa_packages
	some vuln in dep.vulnerabilities
	not is_number(object.get(vuln, "cvss_score", null))
	not vuln_exempt(vuln)
}

violations contains sprintf("Dependencies: %s@%s has critical CVE %s with no exemption", [_slsa_name(dep), _slsa_version(dep), _slsa_cve(vuln)]) if {
	some dep in _slsa_packages
	some vuln in dep.vulnerabilities
	lower(trim_space(vuln.severity)) == "critical"
	not vuln_exempt(vuln)
}

# Names for messages. A finding must never disappear because what it names has no name.
_slsa_version(dep) := sprintf("%v", [object.get(dep, "version", "<no version>")])

_slsa_cve(vuln) := vuln.cve_id if {
	_slsa_text(vuln.cve_id)
} else := "<no id>"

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

violations contains sprintf("License: %s uses %s (strong copyleft — legal review required for commercial distribution)", [_slsa_name(dep), dep.license_concluded]) if {
	_slsa_true(["policy", "enforce_license_compliance"])
	some dep in input.sbom.components
	dep.license_concluded in strong_copyleft_licenses
	not dep.license_exemption_approved == true
}

violations contains sprintf("License: %s has no license declaration (unknown license risk)", [_slsa_name(dep)]) if {
	_slsa_true(["policy", "enforce_license_compliance"])
	some dep in input.sbom.components
	not _slsa_text(object.get(dep, "license_concluded", null))
	not _slsa_text(object.get(dep, "license_declared", null))
}

# =============================================================================
# BUILD PROVENANCE INTEGRITY
# =============================================================================

# source_uri and ref_type are collector-normalised: no provider's provenance carries these two names. SLSA leaves
# the content of externalParameters to each buildType (https://slsa.dev/spec/v1.2/build-provenance), so the
# collector fills them from the provider's own fields (GitHub externalParameters.workflow.repository / .ref,
# Cloud Build externalParameters.sourceToBuild or buildConfigSource, GitLab externalParameters.source); the table
# is benchmarks/supply_chain/PROVENANCE_MAPPING.md. The rest of input.provenance is the verified statement in the
# snake_case of the SLSA v1 proto (predicate_type, build_definition, run_details.builder.id).
violations contains "Provenance: Build source URI missing from provenance (cannot verify repository)" if {
	_slsa_true(["provenance", "present"])
	not input.provenance.build_definition.external_parameters.source_uri
}

# Decision 2026-10-19: keep. A missing expected source means the check is
# unconfigured, which is a violation rather than a silent skip.
violations contains "Provenance: policy.expected_source_uri_prefix is not set (source URI cannot be verified)" if {
	_slsa_true(["provenance", "present"])
	not input.policy.expected_source_uri_prefix
}

# The source URI is held to the organization's namespace with a boundary: it is the expected value itself, or
# continues it after "/" (a path below it) or "@" (a ref, as in git+https://host/owner/repo@refs/tags/v1). Until
# 2026-12-16 this was a bare startswith, so the expected value https://github.com/acme also matched
# https://github.com/acme-evil/app, and a value such as "https://" matched every repository.
violations contains "Provenance: Build source URI does not match expected repository" if {
	_slsa_true(["provenance", "present"])
	input.provenance.build_definition.external_parameters.source_uri
	input.policy.expected_source_uri_prefix
	not _slsa_source_in_namespace(input.provenance.build_definition.external_parameters.source_uri)
}

_slsa_source_in_namespace(uri) if {
	_slsa_clean_uri(uri)
	uri == _slsa_source_base
}

_slsa_source_in_namespace(uri) if {
	_slsa_clean_uri(uri)
	some boundary in ["/", "@"]
	startswith(uri, concat("", [_slsa_source_base, boundary]))
}

# The expected value without its trailing slash, defined only when it names at least an owner below the host
# (https://<host>/<owner>, optionally git+https://). A host alone, or a scheme alone, is every repository on that
# host and is refused below.
_slsa_source_base := trim_suffix(input.policy.expected_source_uri_prefix, "/") if {
	is_string(input.policy.expected_source_uri_prefix)
	regex.match(`^(git\+)?https://[^/]+/[^/]+`, input.policy.expected_source_uri_prefix)
	_slsa_clean_uri(input.policy.expected_source_uri_prefix)
}

violations contains sprintf("Provenance: evidence invalid - input.policy.expected_source_uri_prefix is %s: it must be an https:// URL (optionally git+https://) that names at least an owner below the host, with no '..', '.', empty path segment, '%%', '?' or '#'; no source URI matches it and no builder is trusted by default", [json.marshal(input.policy.expected_source_uri_prefix)]) if {
	_slsa_true(["provenance", "present"])
	input.policy.expected_source_uri_prefix
	not _slsa_source_base
}

# A URI is compared as text, so it must not hold anything a URL parser would resolve to another place:
# "/../" and "/./" segments, an empty segment ("//" after the scheme), percent-encoding, a query or a fragment.
_slsa_clean_uri(uri) if {
	is_string(uri)
	rest := substring(uri, indexof(uri, "://") + 3, -1)
	not contains(rest, "//")
	not regex.match(`(^|/)\.\.?(/|@|$)`, rest)
	not regex.match(`[%?#\\\s]`, uri)
}

violations contains sprintf("Provenance: evidence invalid - %s is %s, which holds a '..' or '.' segment, an empty path segment, '%%', '?', '#', a backslash or white space; it is not compared and matches nothing", [f.name, json.marshal(v)]) if {
	_slsa_true(["provenance", "present"])
	some f in [
		{"name": "provenance.build_definition.external_parameters.source_uri", "path": ["provenance", "build_definition", "external_parameters", "source_uri"]},
		{"name": "provenance.run_details.builder.id", "path": ["provenance", "run_details", "builder", "id"]},
	]
	v := object.get(_input, f.path, null)
	is_string(v)
	v != ""
	not _slsa_clean_uri(v)
}

violations contains "Provenance: Build triggered from unprotected ref (branch builds not allowed for releases)" if {
	_slsa_true(["provenance", "present"])
	_slsa_true(["artifact", "is_release"])
	input.provenance.build_definition.external_parameters.ref_type == "branch"
}

# The gate reads SLSA provenance v1 (predicateType https://slsa.dev/provenance/v1) only.
violations contains "Provenance: Provenance predicate type not SLSA v1.0" if {
	_slsa_true(["provenance", "present"])
	not object.get(_input, ["provenance", "predicate_type"], "") in {_slsa_predicate_v1, _slsa_predicate_v02}
}

_slsa_predicate_v1 := "https://slsa.dev/provenance/v1"

_slsa_predicate_v02 := "https://slsa.dev/provenance/v0.2"

# slsa-github-generator's generic and container generators emit predicateType https://slsa.dev/provenance/v0.2
# inside an in-toto v0.1 statement, with other field names (predicate.builder.id,
# predicate.invocation.configSource): https://github.com/slsa-framework/slsa-github-generator/blob/main/internal/builders/generic/README.md
# The project is archived and recommends GitHub artifact attestations. Such a statement is named for what it is
# instead of being left to fail the builder check with no reason given.
violations contains "Provenance: predicate v0.2 is not supported (https://slsa.dev/provenance/v0.2, as slsa-github-generator emits it); send SLSA provenance v1 (https://slsa.dev/provenance/v1)" if {
	_slsa_true(["provenance", "present"])
	object.get(_input, ["provenance", "predicate_type"], "") == _slsa_predicate_v02
}

# -----------------------------------------------------------------------------
# Trusted builders
#
# SLSA: builder.id is the "URI indicating the transitive closure of the trusted build platform. This is intended
# to be the sole determiner of the SLSA Build level." (https://slsa.dev/spec/v1.2/build-provenance). Which builder
# ids to trust is the organization's decision, so it is a policy parameter:
#
#   input.policy.trusted_builder_ids       array of strings, each one whole builder id
#   input.policy.trusted_builder_prefixes  array of strings, each an https:// URL ending in "/"; a builder id
#                                          that starts with one is trusted
#
# When the organization sends either list, only its lists count. When it sends neither, the default set below
# applies. It follows what each provider documents as its builder.id (read 2026-12-16):
#
#   Google Cloud Build   exactly https://cloudbuild.googleapis.com/GoogleHostedWorker
#                        https://cloud.google.com/build/gcb-buildtypes/google-worker/v1
#   GitHub               the workflow that generated the provenance, github.server_url + "/" +
#                        github.job_workflow_ref: https://github.com/<owner>/<repo>/.github/workflows/<file>@<ref>
#                        https://github.com/actions/buildtypes/tree/main/workflow/v1
#   GitLab               the runner's page, https://gitlab.com/<group>/<project>/-/runners/<id>
#                        https://docs.gitlab.com/ci/runners/configure_runners/#artifact-provenance-metadata
#
# A GitHub or GitLab id names a workflow or runner anyone can create, so by default one is trusted only inside
# the organization's own namespace, input.policy.expected_source_uri_prefix (the same value the source check
# uses). A reusable workflow in another owner's repository, a group or instance runner, GitHub Enterprise Server
# and self-managed GitLab hosts are trusted by listing them. A builder id that matches nothing is a finding.
#
# Until 2026-12-16 the registry held https://github.com/actions/runner, https://gitlab.com/gitlab-org/gitlab-runner
# and https://github.com/slsa-framework/slsa-github-generator. No GitLab runner statement carries the second as
# builder.id, and the third signs v0.2 provenance (above). The first was never a whole builder id. @actions/attest
# 1.0.0 to 1.2.x (26 Feb to 5 Jun 2024) wrote https://github.com/actions/runner/<runner_environment>, that is
# .../github-hosted or .../self-hosted, and has written the workflow ref since
# (https://github.com/actions/toolkit/commits/main/packages/attest/src/provenance.ts, commits 6079dea and 73100a7).
# That id says which kind of runner ran the job and nothing about whose workflow it was, so it is not in the
# default set: a statement that carries it gets a finding of its own, and an organization that accepts it lists
# it in policy.trusted_builder_ids.
#
# The default trust needs policy.expected_source_uri_prefix to name at least an owner (_slsa_source_base); a
# builder id that holds a "..", an empty segment, "%", "?" or "#" is never trusted, by default or through a list
# (_slsa_clean_uri); and a list that is not an array trusts nothing.
# -----------------------------------------------------------------------------

default_trusted_builder_ids := {"https://cloudbuild.googleapis.com/GoogleHostedWorker"}

_github_workflow_ref := `^https://github\.com/[^/@]+/[^/@]+/\.github/workflows/[^/@]+\.ya?ml@[^@]+$`

_gitlab_runner_url := `^https://gitlab\.com/[^@]+/-/runners/[0-9]+$`

_slsa_org_builders_supplied if _slsa_has(["policy", "trusted_builder_ids"])

_slsa_org_builders_supplied if _slsa_has(["policy", "trusted_builder_prefixes"])

# the organization's own namespace, always with one trailing slash so that https://github.com/org does not
# also cover https://github.com/org-lookalike
_slsa_own_namespace := concat("", [trim_prefix(_slsa_source_base, "git+"), "/"])

_slsa_valid_builder_prefix(prefix) if {
	is_string(prefix)
	startswith(prefix, "https://")
	endswith(prefix, "/")
	count(prefix) > count("https://") + 1
	_slsa_clean_uri(prefix)
}

approved_builder(builder_id) if {
	not _slsa_org_builders_supplied
	builder_id in default_trusted_builder_ids
}

approved_builder(builder_id) if {
	not _slsa_org_builders_supplied
	_slsa_clean_uri(builder_id)
	regex.match(_github_workflow_ref, builder_id)
	startswith(builder_id, _slsa_own_namespace)
}

approved_builder(builder_id) if {
	not _slsa_org_builders_supplied
	_slsa_clean_uri(builder_id)
	regex.match(_gitlab_runner_url, builder_id)
	startswith(builder_id, _slsa_own_namespace)
}

approved_builder(builder_id) if {
	_slsa_clean_uri(builder_id)
	builder_id != ""
	is_array(input.policy.trusted_builder_ids)
	some trusted in input.policy.trusted_builder_ids
	builder_id == trusted
}

approved_builder(builder_id) if {
	_slsa_clean_uri(builder_id)
	is_array(input.policy.trusted_builder_prefixes)
	some prefix in input.policy.trusted_builder_prefixes
	_slsa_valid_builder_prefix(prefix)
	startswith(builder_id, prefix)
}

# The runner-kind id of early GitHub artifact attestations (see the header of this section).
_slsa_github_runner_kind_ids := {"https://github.com/actions/runner/github-hosted", "https://github.com/actions/runner/self-hosted"}

violations contains sprintf("Provenance: builder id %s is the runner-kind id that GitHub artifact attestations carried from February to June 2024 (@actions/attest before 1.3.0); it names a kind of runner, not a workflow, so it is not trusted by default. Re-attest with a current actions/attest-build-provenance, or list the id in policy.trusted_builder_ids", [id]) if {
	_slsa_true(["provenance", "present"])
	id := object.get(_input, ["provenance", "run_details", "builder", "id"], "")
	id in _slsa_github_runner_kind_ids
	not approved_builder(id)
}

violations contains "Provenance: Builder identity not in approved builder registry" if {
	_slsa_true(["provenance", "present"])
	not approved_builder(object.get(_input, ["provenance", "run_details", "builder", "id"], ""))
}

violations contains sprintf("Provenance: evidence invalid - input.policy.%s is not an array of strings; no builder is trusted through it", [key]) if {
	some key in ["trusted_builder_ids", "trusted_builder_prefixes"]
	_slsa_has(["policy", key])
	not _slsa_string_array(object.get(_input, ["policy", key], null))
}

_slsa_string_array(v) if {
	is_array(v)
	every x in v {
		is_string(x)
	}
}

violations contains sprintf("Provenance: evidence invalid - input.policy.trusted_builder_prefixes entry %v is not an https:// URL ending in '/'; it is ignored", [prefix]) if {
	is_array(input.policy.trusted_builder_prefixes)
	some prefix in input.policy.trusted_builder_prefixes
	not _slsa_valid_builder_prefix(prefix)
}

# =============================================================================
# COMPLIANCE REPORT
# =============================================================================

slsa_assessment := {
	"compliant": compliant,
	"slsa_level_achieved": current_slsa_level,
	"slsa_level_required": required_slsa_level,
	"slsa_level_met": current_slsa_level >= required_slsa_level,
	"source_track": {
		"version_controlled": _slsa_is_true(["source", "version_controlled"]),
		"verified_history": _slsa_is_true(["source", "verified_history"]),
	},
	"artifact_signed": _slsa_is_true(["signing", "artifacts_signed"]),
	"sbom_present": _slsa_is_true(["sbom", "present"]),
	"violation_count": count(violations),
	"violations": [v | some v in violations],
}

compliance_report := {
	"framework": "SLSA v1.2 + Supply Chain Governance",
	"standard": "supply_chain.slsa_governance",
	"compliant": compliant,
	"assessment": slsa_assessment,
	"controls_checked": {
		"provenance": is_object(object.get(_input, "provenance", null)),
		"signing": is_object(object.get(_input, "signing", null)),
		"sbom": is_object(object.get(_input, "sbom", null)),
		"dependencies": is_array(object.get(_input, ["dependencies", "packages"], null)),
		"licenses": _slsa_is_true(["policy", "enforce_license_compliance"]),
	},
}
