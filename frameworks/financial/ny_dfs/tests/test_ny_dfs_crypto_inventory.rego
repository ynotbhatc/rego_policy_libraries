# Optional cryptographic inventory evidence toward 23 NYCRR 500.15(a): it reads the inventory the PQC readiness
# module reads (input.pqc.*) and runs only when the caller supplies input.pqc. 500.13(a) is the inventory of
# information systems and never reads input.pqc. Pass, fail, not-evaluated and malformed-input cases.
package ny_dfs.crypto_inventory_test

import rego.v1

import data.ny_dfs.main

_fx := data.ny_dfs.evidence_rule_test.all_pass_input

_with(patch) := object.union(_fx, patch)

_without(path) := json.remove(_fx, [path])

_v(doc) := v if {
	v := main.violations with input as doc
}

_standards_finding(doc) := [m | some m in _v(doc); startswith(m, "23 NYCRR 500.15(a): evidence toward")]

_any_pqc_finding(doc) := [m | some m in _v(doc); contains(m, "pqc.")]

# ── pass ────────────────────────────────────────────────────────────────────

test_crypto_inventory_evidence_passes_on_the_fixture if {
	_v(_fx) == set()
	r := main.compliance_report with input as _fx
	r.compliant == true
	r.total_controls == 53
	r.passed_controls == 53
	r.not_applicable_controls == 0
	r.not_evaluated == []
}

test_review_date_is_not_read_by_part_500 if {
	_v(_with({"pqc": {"inventory": {"reviewed_date": "2020-01-01"}}})) == set()
	_v(_without("/pqc/inventory/reviewed_date")) == set()
	_v(_without("/pqc/assessment_date")) == set()
}

# ── not evaluated when input.pqc is absent: no violation, no pass, named in the report ──

test_absent_pqc_raises_no_violation_and_is_not_evaluated if {
	doc := _without("/pqc")
	_any_pqc_finding(doc) == []
	_standards_finding(doc) == []
	r := main.compliance_report with input as doc
	r.compliant == true
	r.failed_controls == 0
	r.total_controls == 53
	r.not_applicable_controls == 1
	r.passed_controls == 52
	count(r.not_evaluated) == 1
	r.not_evaluated[0].control == "23 NYCRR 500.15(a)"
}

test_empty_input_does_not_fail_500_13_or_500_15_for_pqc if {
	_any_pqc_finding({}) == []
	r := main.compliance_report with input as {}
	r.total_controls == 53
	r.failed_controls == 52
	r.not_applicable_controls == 1
	r.passed_controls == 0
}

test_no_input_document_is_not_evaluated if {
	r := main.compliance_report
	r.not_applicable_controls == 1
	count([m | some m in main.violations; contains(m, "pqc.")]) == 0
}

test_500_13_a_never_reads_pqc if {
	count([m | some m in _v({"pqc": {}}); startswith(m, "23 NYCRR 500.13(a)"); contains(m, "pqc")]) == 0
	count([m | some m in _v(_with({"pqc": null})); startswith(m, "23 NYCRR 500.13")]) == 0
}

# ── supplied but incomplete fails, worded as missing evidence ───────────────

test_supplied_empty_object_fails_as_missing_evidence if {
	f := _standards_finding({"pqc": {}})
	count(f) == 1
	contains(f[0], "this is missing evidence, not a finding that the encryption is deficient")
	contains(f[0], "evidence missing: pqc.crypto_inventory not collected")
	contains(f[0], "evidence missing: pqc.inventory.migration_plan_exists not collected")
	r := main.compliance_report with input as {"pqc": {}}
	r.not_applicable_controls == 0
	r.not_evaluated == []
}

test_missing_inventory_fails if {
	count(_standards_finding(_without("/pqc/crypto_inventory"))) == 1
}

test_missing_plan_fails if {
	doc := _without("/pqc/inventory/migration_plan_exists")
	count(_standards_finding(doc)) == 1
	contains(_standards_finding(doc)[0], "evidence missing: pqc.inventory.migration_plan_exists not collected")
}

test_null_and_malformed_pqc_fail_closed if {
	count(_standards_finding(_with({"pqc": {"crypto_inventory": null}}))) == 1
	count(_standards_finding(_with({"pqc": {"inventory": {"migration_plan_exists": null}}}))) == 1
	count(_standards_finding(_with({"pqc": null}))) == 1
	count(_standards_finding(_with({"pqc": "collected"}))) == 1
	count(_standards_finding(_with({"pqc": []}))) == 1
	contains(_standards_finding(_with({"pqc": "collected"}))[0], "evidence invalid: pqc is not an object")
	r := main.compliance_report with input as _with({"pqc": null})
	r.not_applicable_controls == 0
}

test_empty_inventory_fails if {
	contains(_standards_finding(_with({"pqc": {"crypto_inventory": []}}))[0], "pqc.crypto_inventory is empty")
}

test_inventory_that_is_not_a_list_fails if {
	doc := _with({"pqc": {"crypto_inventory": {"asset": "a", "algorithm": "AES-256", "usage": "symmetric"}}})
	contains(_standards_finding(doc)[0], "evidence invalid: pqc.crypto_inventory is not a list (got object)")
}

test_row_without_asset_algorithm_or_usage_fails if {
	rows := [
		{"asset": "customer-portal-tls", "algorithm": "ECDHE-P256", "usage": "key_establishment"},
		{"asset": "npi-database", "algorithm": "AES-256"},
		"AES-256",
	]
	f := _standards_finding(_with({"pqc": {"crypto_inventory": rows}}))
	contains(f[0], "pqc.crypto_inventory[1] does not state asset, algorithm and usage")
	contains(f[0], "pqc.crypto_inventory[2] does not state asset, algorithm and usage")
	not contains(f[0], "pqc.crypto_inventory[0]")
}

test_only_boolean_true_attests_the_plan if {
	contains(_standards_finding(_with({"pqc": {"inventory": {"migration_plan_exists": false}}}))[0], "pqc.inventory.migration_plan_exists is false")
	contains(_standards_finding(_with({"pqc": {"inventory": {"migration_plan_exists": "true"}}}))[0], "evidence invalid: pqc.inventory.migration_plan_exists is not a boolean (got string)")
	count(_standards_finding(_with({"pqc": {"inventory": {"migration_plan_exists": 1}}}))) == 1
}

# One control is one finding however many problems the evidence has, so failed_controls never exceeds the total.
test_the_evidence_check_is_one_finding if {
	doc := _with({"pqc": {"crypto_inventory": [{}, {}, {}], "inventory": {"migration_plan_exists": "no"}}})
	count(_standards_finding(doc)) == 1
	r := main.compliance_report with input as doc
	r.failed_controls == 1
	r.passed_controls == 52
}
