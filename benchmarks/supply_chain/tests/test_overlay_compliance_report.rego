package supply_chain.overlay_compliance_report_test

import rego.v1

import data.supply_chain.coverage
import data.supply_chain.s2c2f
import data.supply_chain.scrm_800_161
import data.supply_chain.slsa
import data.supply_chain.ssdf
import data.supply_chain.ssdf_genai

# compliance_report is the entrypoint name every module exposes; `report` stays (audit 2026-12-14, entrypoint
# name). For an overlay the controls are the substrate themes it names.

# The facts of each substrate theme, all passing. A module's all-pass document holds only the themes it names
# (reuses_substrate), so a bad value on any fact in it fails that module.
_theme_facts := {
	"sbom": {"sbom": {"present": true, "components": [{"purl": "pkg:pypi/requests@2.31"}]}},
	"provenance": {"provenance": {"present": true, "signed": true}},
	"signing": {"signing": {"artifacts_signed": true}},
	"source_control": {"source": {"branch_protection": true, "required_reviews": 1, "code_owner_review": true}},
	"dependencies": {"dependencies": {"pinned": true, "vetted": true, "unresolved_purls": 0}},
	"vulns": {"vulnerabilities": {"kev_hits": 0, "unaddressed": 0}},
	"build_hardening": {"build": {"hardened": true, "isolated": true}},
}

_facts_for(names) := object.union_n([_theme_facts[n] | some n in names])

# the SLSA overlay also reads the two Build-track facts no theme holds (slsa.level_facts)
slsa_all_pass := object.union_n([
	_facts_for(slsa.reuses_substrate),
	{"provenance": {"present": true, "signed": true, "unforgeable": true}},
	{"build": {"hardened": true, "isolated": true, "hosted": true}},
])

ssdf_all_pass := _facts_for(ssdf.reuses_substrate)

s2c2f_all_pass := _facts_for(s2c2f.reuses_substrate)

scrm_800_161_all_pass := _facts_for(scrm_800_161.reuses_substrate)

ssdf_genai_all_pass := object.union(_facts_for(ssdf_genai.reuses_substrate), {"ai": {"has_ai_contributions": false}})

coverage_all_pass := {"artifact": {"capabilities": ["auth"]}}

# Every field of `report` is carried over unchanged. `violations` is the one exception, for scrm_800_161 only: its
# report holds the level-selector findings, and compliance_report adds the theme findings to them.
_keeps_report(r, old) if {
	every k, v in object.remove(old, ["violations"]) {
		r[k] == v
	}
	every v in object.get(old, "violations", set()) {
		v in r.violations
	}
}

_counts_ok(r) if {
	is_number(r.total_controls)
	r.total_controls > 0
	r.passed_controls == r.total_controls - r.failed_controls
	r.violation_count == count(r.violations)
}

# ── slsa ──
test_slsa_compliance_report_fails_closed_on_empty_input if {
	r := slsa.compliance_report with input as {}
	r.compliant == false
	r.total_controls == 5
	r.failed_controls == 5
	count(r.violations) > 0
	_counts_ok(r)
	_keeps_report(r, slsa.report) with input as {}
}

test_slsa_compliance_report_passes_on_full_facts if {
	r := slsa.compliance_report with input as slsa_all_pass
	r.compliant == true
	r.failed_controls == 0
	count(r.violations) == 0
	_counts_ok(r)
}

test_slsa_compliance_report_string_true_is_not_a_pass if {
	bad := json.patch(slsa_all_pass, [{"op": "replace", "path": "/signing/artifacts_signed", "value": "true"}])
	r := slsa.compliance_report with input as bad
	r.compliant == false
	r.failed_controls == 1
}

# ── ssdf ──
test_ssdf_compliance_report_fails_closed_on_empty_input if {
	r := ssdf.compliance_report with input as {}
	r.compliant == false
	r.total_controls == 5
	r.failed_controls == 5
	count(r.violations) > 0
	_counts_ok(r)
	_keeps_report(r, ssdf.report) with input as {}
}

test_ssdf_compliance_report_passes_on_full_facts if {
	r := ssdf.compliance_report with input as ssdf_all_pass
	r.compliant == true
	r.failed_controls == 0
	count(r.violations) == 0
	_counts_ok(r)
}

test_ssdf_compliance_report_string_true_is_not_a_pass if {
	bad := json.patch(ssdf_all_pass, [{"op": "replace", "path": "/signing/artifacts_signed", "value": "true"}])
	r := ssdf.compliance_report with input as bad
	r.compliant == false
	r.failed_controls == 1
}

# ── s2c2f ──
test_s2c2f_compliance_report_fails_closed_on_empty_input if {
	r := s2c2f.compliance_report with input as {}
	r.compliant == false
	r.total_controls == 4
	r.failed_controls == 4
	count(r.violations) > 0
	_counts_ok(r)
	_keeps_report(r, s2c2f.report) with input as {}
}

test_s2c2f_compliance_report_passes_on_full_facts if {
	r := s2c2f.compliance_report with input as s2c2f_all_pass
	r.compliant == true
	r.failed_controls == 0
	count(r.violations) == 0
	_counts_ok(r)
}

test_s2c2f_compliance_report_string_true_is_not_a_pass if {
	bad := json.patch(s2c2f_all_pass, [{"op": "replace", "path": "/signing/artifacts_signed", "value": "true"}])
	r := s2c2f.compliance_report with input as bad
	r.compliant == false
	r.failed_controls == 1
}

# ── scrm_800_161 ──
test_scrm_800_161_compliance_report_fails_closed_on_empty_input if {
	r := scrm_800_161.compliance_report with input as {}
	r.compliant == false

	# four themes; the level was not sent, so the selector is not a control and nothing counts as passed
	r.total_controls == 4
	r.failed_controls == 4
	r.passed_controls == 0
	count(r.violations) > 0
	_counts_ok(r)
	_keeps_report(r, scrm_800_161.report) with input as {}
}

test_scrm_800_161_compliance_report_passes_on_full_facts if {
	r := scrm_800_161.compliance_report with input as scrm_800_161_all_pass
	r.compliant == true
	r.failed_controls == 0
	count(r.violations) == 0
	_counts_ok(r)
}

test_scrm_800_161_compliance_report_string_true_is_not_a_pass if {
	bad := json.patch(scrm_800_161_all_pass, [{"op": "replace", "path": "/provenance/signed", "value": "true"}])
	r := scrm_800_161.compliance_report with input as bad
	r.compliant == false
	r.failed_controls == 1
}

# ── ssdf_genai ──
test_ssdf_genai_compliance_report_fails_closed_on_empty_input if {
	r := ssdf_genai.compliance_report with input as {}
	r.compliant == false
	r.total_controls == 5
	r.failed_controls == 5
	count(r.violations) > 0
	_counts_ok(r)
	_keeps_report(r, ssdf_genai.report) with input as {}
}

test_ssdf_genai_compliance_report_passes_on_full_facts if {
	r := ssdf_genai.compliance_report with input as ssdf_genai_all_pass
	r.compliant == true
	r.failed_controls == 0
	count(r.violations) == 0
	_counts_ok(r)
}

test_ssdf_genai_compliance_report_string_true_is_not_a_pass if {
	bad := json.patch(ssdf_genai_all_pass, [{"op": "replace", "path": "/signing/artifacts_signed", "value": "true"}])
	r := ssdf_genai.compliance_report with input as bad
	r.compliant == false
	r.failed_controls == 1
}

test_ssdf_genai_unattested_ai_contributions_fail if {
	bad := json.patch(ssdf_genai_all_pass, [{"op": "replace", "path": "/ai", "value": {"has_ai_contributions": true}}])
	r := ssdf_genai.compliance_report with input as bad
	r.compliant == false
	r.failed_controls == 1
	some v in r.violations
	contains(v, "not attested")
}

test_ssdf_genai_string_false_has_ai_contributions_fails if {
	bad := json.patch(ssdf_genai_all_pass, [{"op": "replace", "path": "/ai", "value": {"has_ai_contributions": "false"}}])
	r := ssdf_genai.compliance_report with input as bad
	r.compliant == false
}

test_scrm_bad_level_selector_is_a_failed_control if {
	bad := object.union(scrm_800_161_all_pass, {"scrm_800_161": {"level": "level_9"}})
	r := scrm_800_161.compliance_report with input as bad
	r.compliant == false
	r.failed_controls == 1
	good := scrm_800_161.compliance_report with input as object.union(scrm_800_161_all_pass, {"scrm_800_161": {"level": "level_1"}})
	good.compliant == true
}

test_slsa_compliant_only_at_build_level_3 if {
	l2 := json.patch(slsa_all_pass, [{"op": "replace", "path": "/build/hardened", "value": false}])
	r := slsa.compliance_report with input as l2
	r.build_level == 2
	r.compliant == false
	r3 := slsa.compliance_report with input as slsa_all_pass
	r3.build_level == 3
	r3.compliant == true
}

# The two facts no theme holds are controls of their own: only the boolean true passes.
test_slsa_level_facts_are_controls if {
	every p in ["/build/hosted", "/provenance/unforgeable"] {
		every bad in [false, "true", 1, null] {
			r := slsa.compliance_report with input as json.patch(slsa_all_pass, [{"op": "replace", "path": p, "value": bad}])
			r.compliant == false
			r.failed_controls == 1
			r.build_level < 3
		}
		gone := slsa.compliance_report with input as json.remove(slsa_all_pass, [p])
		gone.compliant == false
		gone.failed_controls == 1
	}
}

# Artifact signing does not decide the Build level (2026-12-16); the signing theme is still a control.
test_slsa_unsigned_artifact_keeps_build_level_3_and_fails_the_signing_control if {
	r := slsa.compliance_report with input as json.patch(slsa_all_pass, [{"op": "replace", "path": "/signing/artifacts_signed", "value": false}])
	r.build_level == 3
	r.compliant == false
	r.failed_controls == 1
}

# A theme name the substrate does not know is a finding, not a silent pass; so is a substrate that is not loaded.
test_unknown_theme_is_a_finding if {
	r := ssdf.compliance_report with input as ssdf_all_pass with ssdf.reuses_substrate as ["signing", "no_such_theme"]
	r.compliant == false
	r.failed_controls == 1
}

test_substrate_not_loaded_fails_every_theme if {
	r := slsa.compliance_report with input as slsa_all_pass with data.supply_chain.substrate as {}
	r.compliant == false
	r.failed_controls == 3
	r.total_controls == 5
}

# ── coverage (triage) ──
test_coverage_compliance_report_fails_closed_on_empty_input if {
	r := coverage.compliance_report with input as {}
	r.compliant == false
	r.total_controls == 1
	r.failed_controls == 1
	count(r.violations) == 1
	_counts_ok(r)
	_keeps_report(r, coverage.report) with input as {}
}

test_coverage_compliance_report_defined_without_input_document if {
	coverage.compliance_report.compliant == false
	is_number(coverage.compliance_report.total_controls)
}

test_coverage_compliance_report_passes_on_readable_triage_input if {
	r := coverage.compliance_report with input as coverage_all_pass
	r.compliant == true
	r.failed_controls == 0
	r.evaluation_depth == "standard"
	empty := coverage.compliance_report with input as {"artifact": {"capabilities": []}}
	empty.compliant == true
}

test_coverage_compliance_report_bad_types_fail if {
	every caps in ["auth", null, {"auth": true}, 3, [1], ["auth", null]] {
		r := coverage.compliance_report with input as {"artifact": {"capabilities": caps}}
		r.compliant == false
		r.failed_controls == 1
		count(r.violations) > 0
	}
}

# Verification of 2026-12-16: a level that was not sent is not a passed control; a stated level is the fifth control.
test_scrm_stated_level_is_a_control_and_a_defaulted_one_is_not if {
	absent := scrm_800_161.compliance_report with input as scrm_800_161_all_pass
	absent.level_defaulted == true
	absent.total_controls == 4
	absent.passed_controls == 4
	stated := scrm_800_161.compliance_report with input as object.union(scrm_800_161_all_pass, {"scrm_800_161": {"level": "level_1"}})
	stated.total_controls == 5
	stated.passed_controls == 5
	bad := scrm_800_161.compliance_report with input as {"scrm_800_161": {"level": "level_9"}}
	bad.total_controls == 5
	bad.failed_controls == 5
	bad.passed_controls == 0
}

# Verification of 2026-12-16 (item 5): with an input that is not an object the two Build-track facts are still
# findings; nothing counts as passed.
test_slsa_overlay_fails_every_control_on_input_that_is_not_an_object if {
	every inp in [null, [], "x", 1, true] {
		r := slsa.compliance_report with input as inp
		r.compliant == false
		r.total_controls == 5
		r.failed_controls == 5
		r.passed_controls == 0
	}
}
