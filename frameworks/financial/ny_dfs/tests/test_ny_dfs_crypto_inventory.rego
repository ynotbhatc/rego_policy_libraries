# Cryptographic inventory evidence checks of 23 NYCRR 500.13(a) and 500.15(a): they read the inventory the PQC
# readiness module reads (input.pqc.*). Pass, fail and missing-input cases; missing input always fails.
package ny_dfs.crypto_inventory_test

import rego.v1

import data.ny_dfs.main

_fx := data.ny_dfs.evidence_rule_test.all_pass_input

_with(patch) := object.union(_fx, patch)

_without(path) := json.remove(_fx, [path])

_v(doc) := v if {
	v := main.violations with input as doc
}

_inventory_finding(doc) := [m | some m in _v(doc); startswith(m, "23 NYCRR 500.13(a), (a)(2): cryptographic assets")]

_standards_finding(doc) := [m | some m in _v(doc); startswith(m, "23 NYCRR 500.15(a): no evidence that the encryption in use")]

# ── pass ────────────────────────────────────────────────────────────────────

test_crypto_inventory_evidence_passes_on_the_fixture if {
	_v(_fx) == set()
	r := main.compliance_report with input as _fx
	r.compliant == true
	r.total_controls == 47
	r.passed_controls == 47
}

test_review_exactly_12_months_before_the_assessment_passes if {
	_v(_with({"pqc": {"inventory": {"reviewed_date": "2025-12-01"}}})) == set()
}

# ── missing input fails (fail closed) ───────────────────────────────────────

test_empty_input_fails_both_evidence_checks if {
	_inventory_finding({}) == ["23 NYCRR 500.13(a), (a)(2): cryptographic assets are not in a documented inventory reviewed within the last 12 months — evidence missing: pqc.assessment_date not collected; evidence missing: pqc.crypto_inventory not collected; evidence missing: pqc.inventory.reviewed_date not collected"]
	_standards_finding({}) == ["23 NYCRR 500.15(a): no evidence that the encryption in use is kept to industry standards (the algorithms are not inventoried, or no plan exists to replace those the standards retire) — evidence missing: pqc.crypto_inventory not collected; evidence missing: pqc.inventory.migration_plan_exists not collected"]
}

test_no_input_document_fails_both_evidence_checks if {
	v := main.violations
	count([m | some m in v; contains(m, "pqc.crypto_inventory not collected")]) == 2
}

test_attested_facts_alone_do_not_pass if {
	doc := _without("/pqc")
	count(_inventory_finding(doc)) == 1
	count(_standards_finding(doc)) == 1
	r := main.compliance_report with input as doc
	r.compliant == false
	r.failed_controls == 2
	r.passed_controls == 45
}

test_missing_inventory_fails_both if {
	doc := _without("/pqc/crypto_inventory")
	count(_inventory_finding(doc)) == 1
	count(_standards_finding(doc)) == 1
}

test_missing_dates_fail_the_inventory_check_only if {
	every path in ["/pqc/inventory/reviewed_date", "/pqc/assessment_date"] {
		doc := _without(path)
		count(_inventory_finding(doc)) == 1
		contains(_inventory_finding(doc)[0], "evidence missing")
		_standards_finding(doc) == []
	}
}

test_missing_plan_fails_the_standards_check_only if {
	doc := _without("/pqc/inventory/migration_plan_exists")
	_inventory_finding(doc) == []
	count(_standards_finding(doc)) == 1
	contains(_standards_finding(doc)[0], "evidence missing: pqc.inventory.migration_plan_exists not collected")
}

test_null_evidence_fails if {
	count(_inventory_finding(_with({"pqc": {"crypto_inventory": null}}))) == 1
	count(_inventory_finding(_with({"pqc": {"inventory": {"reviewed_date": null}}}))) == 1
	count(_standards_finding(_with({"pqc": {"inventory": {"migration_plan_exists": null}}}))) == 1
	count(_inventory_finding(_with({"pqc": null}))) == 1
	count(_standards_finding(_with({"pqc": "collected"}))) == 1
}

# ── present and non-compliant fails ─────────────────────────────────────────

test_empty_inventory_fails_both if {
	doc := _with({"pqc": {"crypto_inventory": []}})
	contains(_inventory_finding(doc)[0], "pqc.crypto_inventory is empty")
	contains(_standards_finding(doc)[0], "pqc.crypto_inventory is empty")
}

test_inventory_that_is_not_a_list_fails if {
	doc := _with({"pqc": {"crypto_inventory": {"asset": "a", "algorithm": "AES-256", "usage": "symmetric"}}})
	contains(_inventory_finding(doc)[0], "evidence invalid: pqc.crypto_inventory is not a list (got object)")
	count(_standards_finding(doc)) == 1
}

test_row_without_asset_algorithm_or_usage_fails if {
	rows := [
		{"asset": "customer-portal-tls", "algorithm": "ECDHE-P256", "usage": "key_establishment"},
		{"asset": "npi-database", "algorithm": "AES-256"},
		"AES-256",
	]
	doc := _with({"pqc": {"crypto_inventory": rows}})
	contains(_inventory_finding(doc)[0], "pqc.crypto_inventory[1] does not state asset, algorithm and usage")
	contains(_inventory_finding(doc)[0], "pqc.crypto_inventory[2] does not state asset, algorithm and usage")
	not contains(_inventory_finding(doc)[0], "pqc.crypto_inventory[0]")
}

test_review_older_than_12_months_fails if {
	doc := _with({"pqc": {"inventory": {"reviewed_date": "2025-11-30"}}})
	_inventory_finding(doc) == ["23 NYCRR 500.13(a), (a)(2): cryptographic assets are not in a documented inventory reviewed within the last 12 months — inventory last reviewed 2025-11-30, more than 12 months before the assessment date 2026-12-01"]
	_standards_finding(doc) == []
}

test_review_dated_after_the_assessment_fails if {
	doc := _with({"pqc": {"inventory": {"reviewed_date": "2026-12-02"}}})
	contains(_inventory_finding(doc)[0], "pqc.inventory.reviewed_date 2026-12-02 is after pqc.assessment_date 2026-12-01")
}

test_unparseable_dates_fail if {
	every bad in ["30/06/2026", "2026-13-45", 20260630, true] {
		doc := _with({"pqc": {"inventory": {"reviewed_date": bad}}})
		contains(_inventory_finding(doc)[0], "evidence invalid: pqc.inventory.reviewed_date is not a YYYY-MM-DD date")
	}
	contains(_inventory_finding(_with({"pqc": {"assessment_date": "today"}}))[0], "evidence invalid: pqc.assessment_date is not a YYYY-MM-DD date")
}

test_only_boolean_true_attests_the_plan if {
	contains(_standards_finding(_with({"pqc": {"inventory": {"migration_plan_exists": false}}}))[0], "pqc.inventory.migration_plan_exists is false")
	contains(_standards_finding(_with({"pqc": {"inventory": {"migration_plan_exists": "true"}}}))[0], "evidence invalid: pqc.inventory.migration_plan_exists is not a boolean (got string)")
	count(_standards_finding(_with({"pqc": {"inventory": {"migration_plan_exists": 1}}}))) == 1
}

# One control is one finding however many problems the evidence has, so failed_controls never exceeds the total.
test_each_evidence_check_is_one_finding if {
	doc := _with({"pqc": {"crypto_inventory": [{}, {}, {}], "assessment_date": "x", "inventory": {"reviewed_date": "y", "migration_plan_exists": "no"}}})
	count(_inventory_finding(doc)) == 1
	count(_standards_finding(doc)) == 1
	r := main.compliance_report with input as doc
	r.failed_controls == 2
}
