# NIST SSDF (SP 800-218) mapped onto the supply-chain substrate (representative
# subset of practices). Like the SLSA file, this is a MAPPING: each practice is
# expressed via substrate rules, so `reuses_substrate` shows the overlap.
#
#   PS.2  Protect software integrity        -> signing
#   PS.3  Archive & provenance (SBOM)        -> sbom (+ provenance)
#   PW.4  Reuse well-secured components      -> dependencies
#   PW.7  Review & analyze code / changes    -> source_control
#   RV.*  Respond to vulnerabilities         -> vulns
#
# A GenAI profile (SSDF 800-218A) would add AI-contribution practices mapping to
# the same substrate plus an AI-attestation signal — left as a follow-on package.

# METADATA
# title: "NIST SSDF (SP 800-218) mapped onto the supply-chain substrate (representative"
# custom:
#   class: security
#   framework: supply_chain_ssdf
#   source: nist
#   domains: [supply-chain, secure-development]
#   coverage:
#     checks: 1
#     cited: 1
#     density: overlay
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: n/a
#     as_of: v2.7.0
package supply_chain.ssdf

import rego.v1

import data.supply_chain.substrate

practice_status := {
	"PS.2": substrate.signing_ok,
	"PS.3": substrate.sbom_ok,
	"PW.4": substrate.dependencies_ok,
	"PW.7": substrate.source_control_ok,
	"RV": substrate.vulns_ok,
}

met contains p if {
	some p, v in practice_status
	v == true
}

unmet contains p if {
	some p, v in practice_status
	v == false
}

reuses_substrate := ["signing", "sbom", "dependencies", "source_control", "vulns"]

report := {
	"framework": "NIST SSDF (SP 800-218)",
	"practices_met": count(met),
	"practices_total": count(practice_status),
	"reuses_substrate": reuses_substrate,
}

# The entrypoint every module exposes (CONTRIBUTING.md): `report` above, unchanged, plus a verdict over what this
# overlay maps. One control is one substrate theme named in reuses_substrate; it fails when
# data.supply_chain.substrate does not report it satisfied. Every theme defaults to not satisfied, so empty input
# fails every control.
violations contains msg if {
	some k in reuses_substrate
	not substrate.theme_status[k] == true
	msg := sprintf("NIST SSDF (SP 800-218): supply-chain theme '%s' not satisfied (%s)", [k, _theme_label(k)])
}

# A theme the substrate does not know (or a substrate that is not loaded) is still a finding, never a silent pass.
_theme_label(k) := sprintf("%s, 800-53 %v", [substrate.themes[k].title, substrate.themes[k].families]) if {
	substrate.themes[k]
} else := "theme not known to the loaded substrate"

total_controls := count(reuses_substrate)

default compliant := false

compliant if count(violations) == 0

failed_controls := count(violations)

compliance_report := object.union(report, {
	"compliant": compliant,
	"total_controls": total_controls,
	"failed_controls": failed_controls,
	"passed_controls": total_controls - failed_controls,
	"violations": violations,
	"violation_count": count(violations),
	"coverage_note": "Substrate overlay: the controls are the shared supply-chain themes this framework maps onto (reuses_substrate). compliant means those are satisfied; it is not an assessment of every requirement of the framework.",
})
