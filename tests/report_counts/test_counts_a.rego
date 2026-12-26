# Control counts in compliance_report, batch A: passed, failed and total are per control, not per finding.
# For each framework: a partly failing input, the passing fixture, and the empty input (nothing assessed).
package report_counts_a_test

import data.ai_governance.all_pass_test as ai_fixture
import data.ami_headend.all_pass_test as headend_fixture
import data.ami_nist_ir7628.all_pass_test as ir7628_fixture
import data.as9100d_fixture_test as as9100d_fixture
import data.cfr_part_11.main_test as cfr_fixture
import data.cisa_cpg.main_test as cpg_fixture
import data.cobit.main_test as cobit_fixture
import rego.v1

# ── helpers: one report per package, so every `with` sits in a rule body ──────

_ai(inp) := r if {
	r := data.ai_governance.main.compliance_report with input as inp
}

_headend(inp) := r if {
	r := data.ami_headend.main.compliance_report with input as inp
}

_ir7628(inp) := r if {
	r := data.ami_nist_ir7628.main.compliance_report with input as inp
}

_as9100d(inp) := r if {
	r := data.as9100d.main.compliance_report with input as inp
}

_cfr(inp) := r if {
	r := data.cfr_part_11.main.compliance_report with input as inp
}

_cpg(inp) := r if {
	r := data.cisa_cpg.main.compliance_report with input as inp
}

_cobit(inp) := r if {
	r := data.cobit.main.compliance_report with input as inp
}

_na(r) := object.get(r, "not_applicable_controls", 0)

# passed + failed + not applicable == total, and the two sides of `compliant` agree with failed_controls.
_consistent(r) if {
	(r.passed_controls + r.failed_controls) + _na(r) == r.total_controls
	_assessed_verdict(r) == (r.failed_controls == 0)
}

# Decision 1 (validation 2026-12-25): a partial-coverage report carries the verdict for what it assessed apart from
# `compliant`, which stays false until the whole standard is assessed.
_assessed_verdict(r) := r.assessed_controls_compliant if "assessed_controls_compliant" in object.keys(r)

else := r.compliant

_empty(r, total) if {
	r.compliant == false
	r.passed_controls == 0
	r.failed_controls + _na(r) == total
	r.total_controls == total
	r.failed_controls >= 1
}

# ── ai_governance: one control, the allow/deny decision ───────────────────────

test_ai_governance_pass if {
	r := _ai(ai_fixture.allowed_action)
	r.total_controls == 1
	r.failed_controls == 0
	r.passed_controls == 1
	_consistent(r)
}

# Without the approval the decision is pending_approval: the one control is failed, not two findings.
test_ai_governance_unmet if {
	r := _ai(object.remove(ai_fixture.allowed_action, ["approval"]))
	r.total_controls == 1
	r.failed_controls == 1
	r.passed_controls == 0
	_consistent(r)
}

# Before: total 2, failed 2 (the decision finding plus the no-facts finding, counted as controls).
test_ai_governance_empty if {
	r := _ai({})
	r.violation_count == 2
	_empty(r, 1)
}

# ── ami_headend: 19 controls ───────────────────────────────────────────────────

test_headend_pass if {
	r := _headend(headend_fixture.all_pass_headend)
	r.total_controls == 19
	r.failed_controls == 0
	r.passed_controls == 19
	_consistent(r)
}

# Removing the audit section fails HEADEND-AUD-1..4, four controls, nothing else.
test_headend_audit_section_removed if {
	r := _headend(json.remove(headend_fixture.all_pass_headend, ["/mdms/audit_logging"]))
	r.total_controls == 19
	r.failed_controls == 4
	r.passed_controls == 15
	_consistent(r)
}

# Before: total 20, failed 20 (19 findings plus the no-facts finding).
test_headend_empty if {
	r := _headend({})
	r.violation_count == 20
	_empty(r, 19)
}

# ── ami_nist_ir7628: 32 controls, some with several findings ──────────────────

test_ir7628_pass if {
	r := _ir7628(ir7628_fixture.all_pass_ami)
	r.compliant == false
	r.assessed_controls_compliant == true
	r.total_controls == 32
	r.failed_controls == 0
	r.passed_controls == 32
	_consistent(r)
}

# Removing the audit family gives six findings and six failed controls: since 2026-12-25 the retention check is SG.AU-10
# (Audit Record Retention in NISTIR 7628 Rev 1), no longer a second finding under SG.AU-5.
test_ir7628_audit_family_removed if {
	r := _ir7628(json.remove(ir7628_fixture.all_pass_ami, ["/audit"]))
	r.violation_count == 6
	r.total_controls == 32
	r.failed_controls == 6
	r.passed_controls == 26
	_consistent(r)
}

# Before: total 37, failed 37 (36 findings plus the no-facts finding, more than the 32 controls).
test_ir7628_empty if {
	r := _ir7628({})
	r.violation_count == 37
	_empty(r, 32)
}

# ── as9100d: 71 rows ───────────────────────────────────────────────────────────

test_as9100d_pass if {
	r := _as9100d(as9100d_fixture.full)
	r.total_controls == 71
	r.failed_controls == 0
	r.passed_controls == 71
	_consistent(r)
}

# Without the measuring-equipment register rows 7.1.5.1 and 7.1.5.2 fail.
test_as9100d_equipment_removed if {
	r := _as9100d(json.remove(as9100d_fixture.full, ["/as9100d/measuring_equipment"]))
	r.failed_controls == 2
	r.passed_controls == 69
	r.total_controls == 71
	_consistent(r)
}

test_as9100d_empty if {
	_empty(_as9100d({}), 71)
}

# A row with two gaps is one failed row: every fact of 8.1.2 broken in one record gives more violations than rows.
test_as9100d_failed_counts_rows_not_violations if {
	broken := object.union(as9100d_fixture.full, {"as9100d": object.union(as9100d_fixture.full.as9100d, {"measuring_equipment": [{"id": " "}]})})
	r := _as9100d(broken)
	r.violation_count > r.failed_controls
	r.failed_controls == 2
	_consistent(r)
}

# ── cfr_part_11: 50 checks, five scope declarations, not applicable sections ──

test_cfr_pass if {
	r := _cfr(cfr_fixture.all_pass)
	r.total_controls == 50
	r.failed_controls == 0
	r.passed_controls == 50
	r.not_applicable_controls == 0
	_consistent(r)
}

# One failed check; identification codes declared not in use takes seven checks out of the count.
test_cfr_partly_failing_and_not_applicable if {
	inp := json.patch(cfr_fixture.all_pass, [
		{"op": "replace", "path": "/identification_codes/in_use", "value": false},
		{"op": "replace", "path": "/system_validation/validated", "value": false},
	])
	r := _cfr(inp)
	r.total_controls == 50
	r.failed_controls == 1
	r.not_applicable_controls == 7
	r.passed_controls == 42
	_consistent(r)
}

test_cfr_every_section_not_applicable if {
	inp := json.patch(cfr_fixture.all_pass, [
		{"op": "replace", "path": "/open_systems/in_use", "value": false},
		{"op": "replace", "path": "/electronic_signatures/biometric/in_use", "value": true},
		{"op": "replace", "path": "/electronic_signatures/non_biometric/in_use", "value": false},
		{"op": "replace", "path": "/identification_codes/in_use", "value": false},
	])
	r := _cfr(inp)
	r.failed_controls == 0
	r.not_applicable_controls == 14
	r.passed_controls == 36
	_consistent(r)
}

test_cfr_empty if {
	_empty(_cfr({}), 50)
}

# ── cisa_cpg: 34 goals, 2.A has two findings ───────────────────────────────────

test_cpg_pass if {
	r := _cpg(cpg_fixture.compliant_input)
	r.total_controls == 34
	r.failed_controls == 0
	r.passed_controls == 34
	_consistent(r)
}

# Both 2.A facts missing: two findings, one failed goal (before: failed 2).
test_cpg_two_findings_one_goal if {
	r := _cpg(json.remove(cpg_fixture.compliant_input, ["/identify/asset_management"]))
	r.violation_count == 2
	r.failed_controls == 1
	r.passed_controls == 33
	r.total_controls == 34
	_consistent(r)
}

# Before: failed 34 of 34 as well, but from 35 findings clamped; now counted by goal.
test_cpg_empty if {
	r := _cpg({})
	r.violation_count == 38
	_empty(r, 34)
}

# ── cobit: 18 objective clusters ───────────────────────────────────────────────

test_cobit_pass if {
	r := _cobit(cobit_fixture.compliant_input)
	r.compliant == false # 18 of 40 objectives assessed (decision 1)
	r.assessed_controls_compliant == true
	r.total_controls == 18
	r.failed_controls == 0
	r.passed_controls == 18
	_consistent(r)
}

test_cobit_one_fact_wrong_type if {
	r := _cobit(json.patch(cobit_fixture.compliant_input, [{"op": "replace", "path": "/edm/governance_framework_established", "value": "true"}]))
	r.failed_controls == 1
	r.passed_controls == 17
	r.total_controls == 18
	_consistent(r)
}

test_cobit_empty if {
	_empty(_cobit({}), 18)
}
