package supply_chain.slsa_levels_agree_test

import rego.v1

import data.supply_chain.slsa as overlay
import data.supply_chain.slsa_bool_facts_test.all_pass
import data.supply_chain.slsa_governance as gate

# Build levels follow the SLSA v1.x Build track since 2026-12-16
# (https://slsa.dev/spec/v1.2/build-requirements):
#   L1 Provenance Exists; L2 + Provenance is Authentic, Hosted; L3 + Provenance is Unforgeable, Isolated (hardened).
# The governance gate and the substrate overlay define the levels over the same six facts, so they report the
# same Build level for every document: partial ones included, not only when every fact is set.

level_facts := [
	["provenance", "present"],
	["provenance", "signed"],
	["build", "hosted"],
	["provenance", "unforgeable"],
	["build", "isolated"],
	["build", "hardened"],
]

# the document that holds exactly the level facts whose bit is set in n, each at value
_subset(n, value) := {"provenance": _section(n, value, "provenance"), "build": _section(n, value, "build")}

# (`v := value` and not `k: value`: the pre-commit hook's older opa rejects a bare function argument there)
_section(n, value, name) := {k: v |
	some k in _keys(n, name)
	v := value
}

_keys(n, name) := {p[1] |
	some i, p in level_facts
	p[0] == name
	bits.and(n, bits.lsh(1, i)) != 0
}

# the level the specification gives a document with exactly those facts true
_expected(n) := 3 if {
	n == 63
} else := 2 if {
	bits.and(n, 7) == 7
} else := 1 if {
	bits.and(n, 1) == 1
} else := 0

_agree(doc, want) if {
	want == gate.current_slsa_level with input as doc
	want == overlay.level with input as doc
	want == overlay.compliance_report.build_level with input as doc
	want == gate.compliance_report.assessment.slsa_level_achieved with input as doc
}

# all 64 subsets of the six level facts, nothing else in the document
test_levels_agree_on_every_subset_of_the_level_facts if {
	every n in numbers.range(0, 63) {
		_agree(_subset(n, true), _expected(n))
	}
}

test_expected_levels_cover_all_four if {
	{_expected(n) | some n in numbers.range(0, 63)} == {0, 1, 2, 3}
	_expected(1) == 1
	_expected(7) == 2
	_expected(62) == 0
}

# the same subsets with every other fact of the all-pass document present: the other facts move neither level
test_levels_agree_on_every_subset_inside_a_full_document if {
	rest := json.remove(all_pass, [concat("/", array.concat([""], p)) | some p in level_facts])
	not rest.provenance.present
	rest.build.scripted == true
	every n in numbers.range(0, 63) {
		sub := _subset(n, true)
		doc := object.union(rest, {"provenance": object.union(rest.provenance, sub.provenance), "build": object.union(rest.build, sub.build)})
		_agree(doc, _expected(n))
	}
}

# a level fact that is false, a string, a number or null counts as not set, in both modules
test_levels_agree_when_a_level_fact_is_not_the_boolean_true if {
	every i, p in level_facts {
		every bad in [false, "true", "false", 1, null] {
			doc := json.patch(all_pass, [{"op": "replace", "path": concat("/", array.concat([""], p)), "value": bad}])
			_agree(doc, _expected(63 - bits.lsh(1, i)))
		}
	}
}

test_levels_agree_when_every_fact_is_a_bad_value if {
	every bad in [false, "true", "false", 1, null] {
		every n in numbers.range(0, 63) {
			_agree(_subset(n, bad), 0)
		}
	}
}

test_levels_agree_on_empty_and_all_pass if {
	_agree({}, 0)
	_agree(all_pass, 3)
}

# ── what no longer decides a Build level ──
_without(path, value) := json.patch(all_pass, [{"op": "replace", "path": concat("/", array.concat([""], path)), "value": value}])

# Before 2026-12-16: gate level 1 without source.version_controlled, 2 without source.verified_history.
test_source_facts_do_not_decide_the_build_level if {
	every p in [["source", "version_controlled"], ["source", "verified_history"]] {
		_agree(_without(p, false), 3)
		_agree(json.remove(all_pass, [concat("/", array.concat([""], p))]), 3)
	}
	_agree(object.remove(all_pass, ["source"]), 3)
}

# ...and are reported as Source-track findings, on the conditions they had: the verdict is as strict as before
test_source_facts_are_source_track_findings if {
	vc := "SLSA Source track: Source code not in a version control system (Source Level 1: Version controlled)"
	vh := "SLSA Source track: Source history is not verified (Source Level 2: History & Provenance)"
	no_vc := _without(["source", "version_controlled"], false)
	no_vh := _without(["source", "verified_history"], false)
	vc in gate.violations with input as no_vc
	not gate.compliant with input as no_vc
	vh in gate.violations with input as no_vh
	not gate.compliant with input as no_vh
	gate.compliance_report.assessment.source_track == {"version_controlled": true, "verified_history": false} with input as no_vh

	# required level 2: verified history was not asked for at level 2 and still is not
	at2 := json.patch(no_vh, [{"op": "replace", "path": "/policy/required_slsa_level", "value": 2}])
	gate.compliant with input as at2
	vc in gate.violations with input as json.patch(no_vc, [{"op": "replace", "path": "/policy/required_slsa_level", "value": 2}])

	# required level 1: neither was asked for
	at1 := json.patch(object.remove(all_pass, ["source"]), [{"op": "replace", "path": "/policy/required_slsa_level", "value": 1}])
	gate.compliant with input as at1
}

# Before: gate level 0 without build.scripted, 1 without build.service_generated_provenance. Both keep their finding.
test_producer_and_generation_facts_do_not_decide_the_build_level if {
	no_script := _without(["build", "scripted"], false)
	_agree(no_script, 3)
	"SLSA Level 1: Build process is not scripted (manual build steps detected)" in gate.violations with input as no_script
	not gate.compliant with input as no_script
	no_gen := _without(["build", "service_generated_provenance"], false)
	_agree(no_gen, 3)
	"SLSA Level 2: Provenance not generated by the build service itself" in gate.violations with input as no_gen
	not gate.compliant with input as no_gen
}

# Before: overlay level 1 without signing.artifacts_signed. Build L2 asks for signed provenance, not a signed artifact.
test_artifact_signing_does_not_decide_the_build_level if {
	unsigned := _without(["signing", "artifacts_signed"], false)
	_agree(unsigned, 3)
	overlay.compliance_report.compliant == false with input as unsigned
	not gate.compliant with input as unsigned
	_agree(object.remove(all_pass, ["signing"]), 3)
}

# ── what now does ──
# Before: the gate reached level 2 and 3 without provenance.signed.
test_gate_needs_signed_provenance_for_level_2 if {
	every doc in [_without(["provenance", "signed"], false), json.remove(all_pass, ["/provenance/signed"])] {
		_agree(doc, 1)
		"SLSA Level 2: Provenance is not signed, or its signature was not verified (Provenance is Authentic)" in gate.violations with input as doc
		not gate.compliant with input as doc
	}
}

# Before: the overlay reached level 2 without build.hosted and level 3 without provenance.unforgeable.
test_overlay_needs_hosted_for_level_2_and_unforgeable_for_level_3 if {
	not_hosted := _without(["build", "hosted"], false)
	_agree(not_hosted, 1)
	"SLSA Level 2: Build did not run on a hosted build platform (Hosted)" in gate.violations with input as not_hosted
	"SLSA v1.2 Build track: input.build.hosted is not true (Hosted, Build L2)" in overlay.violations with input as not_hosted
	forgeable := _without(["provenance", "unforgeable"], false)
	_agree(forgeable, 2)
	"SLSA Level 3: Provenance is not unforgeable (Provenance is Unforgeable)" in gate.violations with input as forgeable
	"SLSA v1.2 Build track: input.provenance.unforgeable is not true (Provenance is Unforgeable, Build L3)" in overlay.violations with input as forgeable
	overlay.compliance_report.compliant == false with input as forgeable
}

test_level_findings_follow_the_required_level if {
	doc := {"policy": {"required_slsa_level": 1}, "provenance": {"present": true}}
	vs := gate.violations with input as doc
	every v in vs {
		not startswith(v, "SLSA Level 2")
		not startswith(v, "SLSA Level 3")
		not startswith(v, "SLSA Source track")
	}
	gate.current_slsa_level == 1 with input as doc
}

test_isolated_finding_no_longer_asks_for_hermetic_builds if {
	vs := gate.violations with input as _without(["build", "isolated"], false)
	"SLSA Level 3: Build environment is not isolated (Isolated)" in vs
	every v in vs {
		not contains(v, "hermetic")
	}
}
