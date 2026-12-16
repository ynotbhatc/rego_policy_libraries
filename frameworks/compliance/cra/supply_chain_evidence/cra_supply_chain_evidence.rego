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
#     as_of: v2.6.0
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
# alongside SLSA's own output.
#
# Input shape: the SAME input the supply_chain.slsa_governance module consumes
# (artifact metadata, provenance attestation, SBOM, dependencies,
# licenses, signing). This module performs no input reads of its
# own — only translation of upstream findings.

default compliant := false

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

violation contains msg if {
	slsa_finding("SBOM components are missing PURL")
	msg := "CRA Annex I Part II (1) (via SLSA): SBOM components missing PURL (Package URL) identifiers — top-level dependencies not unambiguously documented"
}

violation contains msg if {
	slsa_finding("SBOM components missing license")
	msg := "CRA Annex I Part II (1) (via SLSA): SBOM components missing license declarations — the component record that third-party due diligence (Art.13(5)) relies on is incomplete"
}

violation contains msg if {
	slsa_finding("SBOM contains no components")
	msg := "CRA Annex I Part II (1) (via SLSA): SBOM exists but is empty — equivalent to no SBOM for CRA purposes"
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

violation contains msg if {
	slsa_finding("Signing: Signing identity not from an approved OIDC provider")
	msg := "CRA Annex I Part I (2)(f) (via SLSA): Signing identity not from an approved OIDC provider — tamper detection chain of trust is weakened"
}

# ── Third-party component due diligence (CRA Art.13(5), 13(6)) ─────────────────

violation contains msg if {
	slsa_finding("Dependencies:")
	slsa_finding("known CVE")
	msg := "CRA Art.13(6) (via SLSA): Third-party component has a known CVE — the duty to report it to the component's maintainer and to remediate it applies"
}

violation contains msg if {
	slsa_finding("Dependencies:")
	slsa_finding("has critical CVE")
	slsa_finding("with no exemption")
	msg := "CRA Art.13(6) + Annex I Part II (2) (via SLSA): Critical CVE in third-party component with no documented exemption — remediation process obligation triggered"
}

violation contains msg if {
	slsa_finding("Dependencies: Floating version constraint")
	msg := "CRA Art.13(5) (via SLSA): Floating version constraint in dependencies — third-party component due diligence requires reproducible builds"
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
_slsa_loaded if is_set(slsa.violations)

violation contains "CRA Annex I Part II (1), Art.13(6) (via SLSA): supply-chain evidence not evaluated — data.supply_chain.slsa_governance is not loaded, so no SBOM, signing, provenance or dependency finding could be produced" if {
	not _slsa_loaded
}

# ── Compliance + report ─────────────────────────────────────────────────

compliant if count(violation) == 0

# Convenience accessors for callers that want both views
slsa_violations := slsa.violations
slsa_compliant := slsa.compliant

compliance_report := {
	"family": "Supply-chain evidence integration",
	"name": "CRA × SLSA findings bridge",
	"controls_evaluated": 14,
	"violations": violation,
	"violation_count": count(violation),
	"compliant": compliant,
	"upstream": {
		"module": "data.supply_chain.slsa_governance",
		"slsa_violation_count": count(slsa.violations),
		"slsa_compliant": slsa.compliant,
	},
}
