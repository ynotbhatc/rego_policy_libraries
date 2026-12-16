# SLSA v1.2 (build track) mapped onto the supply-chain substrate.
#
# SLSA v1.2 (2025-11-24) keeps the v1.0 Build track unchanged: the same three
# levels and the same requirements (provenance exists / authentic /
# unforgeable, hosted, isolated). v1.1 and v1.2 only reworded them and added a
# RECOMMENDED (not required) signing method that eases key-compromise
# detection, such as transparency logs or time stamping. v1.2 adds a separate
# Source track (L1-L4), which this overlay does not map.
#
# The point of this file is the mapping, not new logic: SLSA's build-track
# levels are expressed entirely in terms of substrate rules the baseline and
# other frameworks also use. `reuses_substrate` names the shared rules — the
# overlap that makes the collapse visible.
#
# Build track requirements by the specification's own names
# (https://slsa.dev/spec/v1.2/build-track-basics, https://slsa.dev/spec/v1.2/build-requirements):
#
#   L1  "Provenance Exists"                        -> provenance.present
#   L2  "Provenance is Authentic" and "Hosted"     -> substrate.provenance_ok (present, signed) + build.hosted
#   L3  "Provenance is Unforgeable" and "Isolated" -> + substrate.build_hardening_ok (hardened, isolated)
#                                                     + provenance.unforgeable
#
# Artifact signing does not decide a Build level (changed 2026-12-16): Build L2 asks for signed provenance, not
# for a signed artifact. The signing theme stays in reuses_substrate, so it is still one of the controls of
# compliance_report below, beside the level.
#
# "Hosted" and "Provenance is Unforgeable" have no substrate theme, so this file reads build.hosted and
# provenance.unforgeable itself, under the names the governance gate uses.

# This package is the overlay only. The governance gate is `package supply_chain.slsa_governance`
# (enforcement/supply_chain/slsa_governance.rego). Both read the same fact names and define the three Build
# levels over the same facts, so they report the same Build level for any document;
# enforcement/supply_chain/tests/test_slsa_levels_agree.rego holds that, on partial documents too.

# METADATA
# title: "SLSA v1.2 (build track) mapped onto the supply-chain substrate"
# custom:
#   class: security
#   framework: supply_chain_slsa
#   source: openssf
#   domains: [supply-chain, cicd]
#   coverage:
#     checks: 4
#     cited: 3
#     density: overlay
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: n/a
#     as_of: v2.7.0
package supply_chain.slsa

import rego.v1

import data.supply_chain.substrate

build_l1 if input.provenance.present == true

build_l2 if {
	build_l1
	substrate.provenance_ok
	input.build.hosted == true
}

build_l3 if {
	build_l2
	substrate.build_hardening_ok
	input.provenance.unforgeable == true
}

level := 3 if build_l3

else := 2 if build_l2

else := 1 if build_l1

else := 0

reuses_substrate := ["provenance", "signing", "build_hardening"]

report := {
	"framework": "SLSA v1.2 (build track)",
	"build_level": level,
	"reuses_substrate": reuses_substrate,
}

# The entrypoint every module exposes (CONTRIBUTING.md): `report` above, unchanged, plus a verdict over what this
# overlay maps. A control is a substrate theme named in reuses_substrate, which fails when
# data.supply_chain.substrate does not report it satisfied, or one of the two Build-track facts no theme holds
# (level_facts), which fails unless it is the boolean true. Every one defaults to not satisfied, so empty input
# fails every control. compliant is true only at build_level 3 with the signing theme satisfied as well;
# build_level states the level reached.
violations contains msg if {
	some k in reuses_substrate
	not substrate.theme_status[k] == true
	msg := sprintf("SLSA v1.2 Build track: supply-chain theme '%s' not satisfied (%s)", [k, _theme_label(k)])
}

level_facts := [
	{"path": ["build", "hosted"], "requirement": "Hosted, Build L2"},
	{"path": ["provenance", "unforgeable"], "requirement": "Provenance is Unforgeable, Build L3"},
]

# read through _input: object.get on an input that is not an object (none at all, null, a list) is undefined,
# and both findings were lost there (passed_controls 2 with no input, until 2026-12-16)
default _input := {}

_input := input if is_object(input)

violations contains msg if {
	some f in level_facts
	not object.get(_input, f.path, null) == true
	msg := sprintf("SLSA v1.2 Build track: input.%s is not true (%s)", [concat(".", f.path), f.requirement])
}

# A theme the substrate does not know (or a substrate that is not loaded) is still a finding, never a silent pass.
_theme_label(k) := sprintf("%s, 800-53 %v", [substrate.themes[k].title, substrate.themes[k].families]) if {
	substrate.themes[k]
} else := "theme not known to the loaded substrate"

total_controls := count(reuses_substrate) + count(level_facts)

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
	"coverage_note": "Substrate overlay: the controls are the shared supply-chain themes this framework maps onto (reuses_substrate) and the two Build-track facts no theme holds (level_facts). compliant means those are satisfied; it is not an assessment of every requirement of the framework.",
})
