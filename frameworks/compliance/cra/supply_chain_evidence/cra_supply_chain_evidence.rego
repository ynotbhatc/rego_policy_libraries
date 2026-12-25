# METADATA
# title: "CRA — Supply-chain evidence integration"
# custom:
#   class: compliance
#   framework: cra
#   source: eu
#   domains: [eu, product-security]
#   coverage:
#     checks: 15
#     cited: 6
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.8.0
package cra.supply_chain_evidence

import data.supply_chain.slsa_governance as slsa
import rego.v1

# CRA — Supply-chain evidence integration.
#
# Re-uses findings from the SLSA supply-chain governance module
# (data.supply_chain.slsa_governance) and re-frames them as CRA Annex I, Annex VII + Art.13
# violations. This avoids redefining SBOM / signing / provenance rules
# in CRA-native form; instead it consumes the SLSA evidence the
# organisation is already producing and emits CRA-language findings
# alongside SLSA's own output. Four findings name things the regulation does not (PURL identifiers, license
# fields, an OIDC signing identity, pinned dependency versions): they are good practice and are reported in
# `good_practice` (owner decision 2026-12-16).
#
# Input shape: the SAME input the supply_chain.slsa_governance module consumes
# (artifact metadata, provenance attestation, SBOM, dependencies,
# licenses, signing). This module performs no input reads of its
# own — only translation of upstream findings.

default compliant := false

# true when the good-practice checks were decided and none raised a finding; it is reported beside `compliant`
# and never feeds it. The four checks re-frame SLSA findings on the components of an SBOM, on the identity of a
# verified signature and on the dependency list, so they are decided only when the SLSA package is loaded and
# those facts were sent. Until 2026-12-16 it was true on an empty document, where nothing had been assessed.
default good_practice_met := false

good_practice_met if {
	_slsa_loaded
	_good_practice_facts_present
	count(good_practice) == 0
}

_good_practice_facts_present if {
	object.get(_document, ["sbom", "present"], null) == true
	components := object.get(_document, ["sbom", "components"], null)
	is_array(components)
	count(components) > 0
	object.get(_document, ["signing", "artifacts_signed"], null) == true
	object.get(_document, ["signing", "signature_verified"], null) == true
	is_array(object.get(_document, ["dependencies", "packages"], null))
}

# The input document itself may be absent or not an object: every fact then reads as not sent.
default _document := {}

_document := input if is_object(input)

# Helper — predicate over SLSA's violation set
slsa_finding(substr) if {
	some v in slsa.violations
	contains(v, substr)
}

# ── SBOM mapping (CRA Annex I Part II (1) — Vulnerability handling: SBOM) ─────────

violation contains msg if {
	slsa_finding("SBOM: No SBOM attached")
	msg := "CRA Annex I Part II (1) (via SLSA): No SBOM attached to the artifact — vulnerability handling cannot be effective without an inventory of components"
}

violation contains msg if {
	slsa_finding("SBOM: SBOM format not recognized")
	msg := "CRA Annex I Part II (1) (via SLSA): SBOM not in a machine-readable format (SPDX-2.x or CycloneDX-1.x required)"
}

good_practice contains msg if {
	slsa_finding("SBOM components are missing PURL")
	msg := "Good practice (not a requirement of the regulation): SBOM components missing PURL (Package URL) identifiers (SLSA finding)"
}

good_practice contains msg if {
	slsa_finding("SBOM components missing license")
	msg := "Good practice (not a requirement of the regulation): SBOM components missing license declarations (SLSA finding)"
}

violation contains msg if {
	slsa_finding("SBOM contains no components")
	msg := "CRA Annex I Part II (1) (via SLSA): SBOM exists but is empty — equivalent to no SBOM for CRA purposes"
}

# A component list that cannot be read is no inventory: SLSA counts the entries of a list, and null or a text has none to
# report on.
violation contains msg if {
	some field, components in _document.sbom
	field == "components"
	not is_array(components)
	msg := sprintf("CRA Annex I Part II (1): evidence invalid — sbom.components is not a list (got %s)", [type_name(components)])
}

# ── Integrity mapping (CRA Annex I Part I (2)(f) — code/configuration integrity) ─────

violation contains msg if {
	slsa_finding("Signing: Artifact is not signed")
	msg := "CRA Annex I Part I (2)(f) (via SLSA): Artifact is not signed — integrity of distributed code cannot be cryptographically verified"
}

violation contains msg if {
	slsa_finding("Signing: Artifact signature verification failed")
	msg := "CRA Annex I Part I (2)(f) (via SLSA): Artifact signature verification failed — distributed artifact integrity is broken"
}

good_practice contains msg if {
	slsa_finding("Signing: Signing identity not from an approved OIDC provider")
	msg := "Good practice (not a requirement of the regulation): Signing identity not from an approved OIDC provider (SLSA finding)"
}

# ── Third-party component due diligence (CRA Art.13(5), 13(6)) ─────────────────

violation contains msg if {
	slsa_finding("Dependencies:")
	slsa_finding("known CVE")
	msg := "CRA Art.13(6) (via SLSA): Third-party component has a known CVE — the duty to report it to the component's maintainer and to remediate it applies"
}

# A CVE without a numeric CVSS score cannot be ruled below the SLSA gate's threshold; the gate reports it as
# "has no numeric CVSS score ... treat as high until scored". It is the same Art.13(6) check as the finding above
# (a vulnerability identified in a component), reached through missing evidence. Until 2026-12-16 the bridge
# matched none of that finding's words, so an unscored CVE never reached the CRA report.
# The same check again, reached through a dependency list that was not collected at all: the SLSA gate says
# "Dependencies: evidence missing - input.dependencies.packages not collected", and nothing about the components
# and their known vulnerabilities was judged.
# SLSA says "evidence missing" for a list that was not sent and "evidence invalid" for one that is null or not a list
_deps_evidence_absent if slsa_finding("Dependencies: evidence missing")

_deps_evidence_absent if slsa_finding("Dependencies: evidence invalid")

# a component list that is null, or holds a null where a component or a score belongs, is no usable evidence either
_deps_evidence_absent if is_null(object.get(_document, ["dependencies", "packages"], null))

_deps_evidence_absent if {
	[_, x] := walk(object.get(_document, ["dependencies", "packages"], null))
	is_null(x)
}

violation contains msg if {
	_deps_evidence_absent
	msg := "CRA Art.13(5), Art.13(6) (via SLSA): evidence missing: the third-party components (dependencies.packages: name, version and vulnerabilities of each) were not collected, or not completely, so due diligence on components and their known vulnerabilities could not be judged; send an empty list when there is none"
}

violation contains msg if {
	slsa_finding("has no numeric CVSS score")
	msg := "CRA Art.13(6) (via SLSA): Third-party component has a CVE with no numeric CVSS score: it is treated as a known vulnerability until it is scored, and the duty to report it to the component's maintainer and to remediate it applies"
}

violation contains msg if {
	slsa_finding("Dependencies:")
	slsa_finding("has critical CVE")
	slsa_finding("with no exemption")
	msg := "CRA Art.13(6) + Annex I Part II (2) (via SLSA): Critical CVE in third-party component with no documented exemption — remediation process obligation triggered"
}

good_practice contains msg if {
	slsa_finding("Dependencies: Floating version constraint")
	msg := "Good practice (not a requirement of the regulation): Floating version constraint in dependencies: builds are not reproducible (SLSA finding)"
}

# ── Provenance mapping (CRA Art.31 + Annex VII technical documentation) ──

violation contains msg if {
	slsa_finding("SLSA: Build provenance attestation is missing")
	msg := "CRA Annex VII(2)(c) (via SLSA): Build provenance attestation missing — technical documentation requires evidence of how the artifact was built"
}

violation contains msg if {
	slsa_finding("Provenance: Build source URI does not match")
	msg := "CRA Annex VII(2)(c) (via SLSA): Build provenance source URI does not match the expected repository — traceability of the technical documentation chain is broken"
}

# The same check, reached through evidence that cannot be compared: SLSA reports the source URI missing from a
# present provenance, the expected prefix not set, or either value unusable. Until 2026-12-25 the bridge matched
# only "does not match", so a provenance without build_definition, or a document without policy, read as traceable.
_source_unverifiable if slsa_finding("Provenance: Build source URI missing")

_source_unverifiable if slsa_finding("Provenance: policy.expected_source_uri_prefix is not set")

_source_unverifiable if slsa_finding("Provenance: evidence invalid - input.policy.expected_source_uri_prefix is")

_source_unverifiable if slsa_finding("Provenance: evidence invalid - provenance.build_definition.external_parameters.source_uri is")

violation contains msg if {
	_source_unverifiable
	msg := "CRA Annex VII(2)(c) (via SLSA): evidence missing: the build provenance source URI (provenance.build_definition.external_parameters.source_uri) could not be compared with the expected repository (policy.expected_source_uri_prefix): one is not sent or not usable, so traceability of the technical documentation chain could not be judged"
}

# ── Substantial-modification interaction (CRA Art.22) ───────────────────

# If the substantial_modification module declared an SBOM change, the SLSA
# module must show the SBOM was refreshed afterwards.
violation contains msg if {
	input.substantial_modification.changes.sbom_changed == true
	slsa_finding("SBOM:")
	msg := "CRA Art.22 (via SLSA): A substantial-modification SBOM change was declared, but SLSA still reports SBOM defects — refresh did not produce a clean inventory"
}

# ── Upstream not loaded ─────────────────────────────────────────────────
# Every finding above is read from data.supply_chain.slsa_governance. When that package is not loaded, `slsa.violations` is
# undefined and none of the rules above can fire; the bridge would report zero findings and the CRA would read
# "supply chain: compliant". No evidence is not evidence of compliance: say so.
# The checks that cannot be judged because the evidence they read is absent: when SLSA reports no SBOM, the SBOM
# format and emptiness checks have nothing to read (2 checks); no signature leaves the verification check (1); no
# component list leaves the known-CVE, unscored-CVE and critical-CVE checks (3); no provenance leaves the source
# URI check (1). The finding that says the evidence is absent counts for itself; these count for the rest.
_unassessed_checks := sum(array.concat(
	array.concat([2 | slsa_finding("SBOM: No SBOM attached")], [1 | slsa_finding("Signing: Artifact is not signed")]),
	array.concat([3 | _deps_evidence_absent], [1 | slsa_finding("SLSA: Build provenance attestation is missing")]),
))

_slsa_loaded if is_set(slsa.violations)

violation contains "CRA Annex I Part II (1), Art.13(6) (via SLSA): supply-chain evidence not evaluated — data.supply_chain.slsa_governance is not loaded, so no SBOM, signing, provenance or dependency finding could be produced" if {
	not _slsa_loaded
}

# ── Compliance + report ─────────────────────────────────────────────────

compliant if count(violation) == 0

# Convenience accessors for callers that want both views
slsa_violations := slsa.violations
slsa_compliant := slsa.compliant

# Good practice (owner decision 2026-12-16). A check with no provision behind it in Regulation (EU) 2024/2847
# is kept and reported in `good_practice`. It carries no article or annex citation and takes no part in
# `compliant`, `violation` or `controls_evaluated`; `good_practice_evaluated` counts those checks.
compliance_report := {
	"family": "Supply-chain evidence integration",
	"name": "CRA × SLSA findings bridge",
	"controls_evaluated": 10,
	"controls_unassessed": _unassessed_checks,
	"violations": violation,
	"violation_count": count(violation),
	"good_practice_evaluated": 4,
	"good_practice": good_practice,
	"good_practice_count": count(good_practice),
	"good_practice_met": good_practice_met,
	"compliant": compliant,
	"upstream": {
		"module": "data.supply_chain.slsa_governance",
		"slsa_violation_count": count(slsa.violations),
		"slsa_compliant": slsa.compliant,
	},
}
