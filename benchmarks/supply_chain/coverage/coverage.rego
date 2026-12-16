# Spine-coverage risk triage (basis of the evaluation-depth model, P28).
#
# Given an artifact's declared capabilities, compute its footprint on the
# invariant control substrate (which spine families its behavior implicates),
# score it by centrality-weighted coverage, and route it to an evaluation depth:
# little coverage -> light path; heavy coverage -> focused evaluation.
#
# The same triage applies to a dependency, a code change, or an AI-generated
# contribution — anything with a capability profile.

# METADATA
# title: "Spine-coverage risk triage (basis of the evaluation-depth model, P28)"
# custom:
#   class: security
#   framework: supply_chain_coverage
#   source: aac
#   domains: [supply-chain]
#   coverage:
#     checks: 0
#     cited: 0
#     density: overlay
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: n/a
#     as_of: v2.4.2
package supply_chain.coverage

import rego.v1

# Which spine control family each capability implicates.
capability_family := {
	"auth": "IA", "credentials": "IA",
	"access_control": "AC", "privileged": "AC",
	"crypto": "SC", "secrets": "SC", "data_at_rest": "SC",
	"audit": "AU", "logging": "AU",
	"config": "CM",
}

# Centrality weight per spine family (reuses the spine weighting).
family_weight := {"AC": 3, "AU": 3, "CM": 3, "IA": 3, "SC": 3}

# The artifact's spine footprint: the set of families it touches.
touched_families contains f if {
	some cap in input.artifact.capabilities
	f := capability_family[cap]
}

# Centrality-weighted coverage score.
score := sum([w |
	some f in touched_families
	w := family_weight[f]
])

# Evaluation depth from the score.
evaluation_depth := "focused" if score >= 6

evaluation_depth := "standard" if {
	is_number(score)
	score >= 3
	score < 6
}

evaluation_depth := "light" if score < 3

# The input document, or {} when there is none: with no input document at all `input` is undefined, and
# object.get(input, ...) inside the report left the whole report undefined.
default _input := {}

_input := input if is_object(input)

report := {
	"artifact": object.get(_input, ["artifact", "name"], "(unnamed)"),
	"touched_families": touched_families,
	"coverage_score": score,
	"evaluation_depth": evaluation_depth,
}

# The entrypoint every module exposes (CONTRIBUTING.md): `report` above, unchanged, plus a verdict. This module is
# a triage (how deep to evaluate an artifact), not a control set, so the one thing it can fail is its own evidence:
# input.artifact.capabilities must be a list of strings. Absent, null or of another type, the triage could not be
# read and the result is not compliant; an empty list is a readable answer (an artifact that touches no spine
# family).
violations contains "Supply-chain coverage triage: evidence missing - input.artifact.capabilities not collected, so the triage could not be evaluated" if {
	object.get(_input, ["artifact", "capabilities"], null) == null
}

violations contains msg if {
	caps := object.get(_input, ["artifact", "capabilities"], null)
	caps != null
	not is_array(caps)
	msg := sprintf("Supply-chain coverage triage: evidence invalid - input.artifact.capabilities is not a list (got %s)", [type_name(caps)])
}

violations contains msg if {
	caps := object.get(_input, ["artifact", "capabilities"], null)
	is_array(caps)
	some i, cap in caps
	not is_string(cap)
	msg := sprintf("Supply-chain coverage triage: evidence invalid - input.artifact.capabilities[%d] is not a string (got %s)", [i, type_name(cap)])
}

total_controls := 1

default compliant := false

compliant if count(violations) == 0

default failed_controls := 1

failed_controls := 0 if compliant

compliance_report := object.union(report, {
	"compliant": compliant,
	"total_controls": total_controls,
	"failed_controls": failed_controls,
	"passed_controls": total_controls - failed_controls,
	"violations": violations,
	"violation_count": count(violations),
	"coverage_note": "Triage result, not a control verdict: compliant means the triage input (input.artifact.capabilities) was readable. The one control counted is that evidence check.",
})
