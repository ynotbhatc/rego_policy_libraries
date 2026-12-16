# NIST SSDF for Generative AI (SP 800-218A) mapped onto the supply-chain
# substrate. AI-generated artifacts run the SAME substrate controls as any other
# software; the GenAI profile adds one supply-chain-specific control — that AI
# contributions are attested (marked, reviewable, traceable) — and relies on the
# coverage triage (data.supply_chain.coverage) to force focused human review
# when AI-generated output touches the spine (auth / crypto / config / audit).

# METADATA
# title: "NIST SSDF for Generative AI (SP 800-218A) mapped onto the supply-chain"
# custom:
#   class: security
#   framework: supply_chain_ssdf_genai
#   source: nist
#   domains: [supply-chain, secure-development, ai]
#   coverage:
#     checks: 0
#     cited: 0
#     density: overlay
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: n/a
#     as_of: v2.4.2
package supply_chain.ssdf_genai

import rego.v1

import data.supply_chain.substrate

# AI contributions must be attested. If there are no AI contributions, the
# control is vacuously satisfied.
default ai_attested := false

ai_attested if {
	input.ai.has_ai_contributions == true
	input.ai.ai_contributions_attested == true
}

ai_attested if input.ai.has_ai_contributions == false

reuses_substrate := ["provenance", "signing", "source_control", "dependencies"]

report := {
	"framework": "NIST SSDF for GenAI (SP 800-218A)",
	"ai_contributions_attested": ai_attested,
	"reuses_substrate": reuses_substrate,
	"note": "AI-generated artifacts run the same substrate controls; the coverage triage forces focused review when AI output touches the spine.",
}

# The entrypoint every module exposes (CONTRIBUTING.md): `report` above, unchanged, plus a verdict over what this
# overlay maps. One control is one substrate theme named in reuses_substrate and the AI-contribution attestation; it fails when
# data.supply_chain.substrate does not report it satisfied. Every theme defaults to not satisfied, so empty input
# fails every control.
_theme_violations contains msg if {
	some k in reuses_substrate
	not substrate.theme_status[k] == true
	msg := sprintf("NIST SSDF for GenAI (SP 800-218A): supply-chain theme '%s' not satisfied (%s)", [k, _theme_label(k)])
}

# A theme the substrate does not know (or a substrate that is not loaded) is still a finding, never a silent pass.
_theme_label(k) := sprintf("%s, 800-53 %v", [substrate.themes[k].title, substrate.themes[k].families]) if {
	substrate.themes[k]
} else := "theme not known to the loaded substrate"

_attestation_violations contains "NIST SSDF for GenAI (SP 800-218A): AI contributions are not attested (input.ai.has_ai_contributions must be the boolean false, or true with input.ai.ai_contributions_attested true)" if not ai_attested

violations := _theme_violations | _attestation_violations

total_controls := count(reuses_substrate) + 1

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
	"coverage_note": "Substrate overlay: the controls are the shared supply-chain themes this framework maps onto (reuses_substrate) and the AI-contribution attestation. compliant means those are satisfied; it is not an assessment of every requirement of the framework.",
})
