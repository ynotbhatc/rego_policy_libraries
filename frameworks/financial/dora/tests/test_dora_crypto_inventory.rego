# Cryptographic inventory evidence checks for DORA (dora.crypto_inventory): they read the inventory the PQC
# readiness module reads (input.pqc.*) as evidence for Regulation (EU) 2022/2554 Arts 7, 8(4), 8(6), 9(4)(d) and
# Delegated Regulation (EU) 2024/1774 Arts 6 and 7. Pass, fail and missing-input cases; missing input always fails.
package dora.crypto_inventory_test

import rego.v1

import data.dora.crypto_inventory
import data.dora.main

_fx := {"pqc": {
	"assessment_date": "2026-12-01",
	"inventory": {"reviewed_date": "2026-06-30", "migration_plan_exists": true},
	"crypto_inventory": [
		{"asset": "payments-api-tls", "algorithm": "ECDHE-P256", "usage": "key_establishment"},
		{"asset": "ledger-database", "algorithm": "AES-256", "usage": "symmetric"},
	],
}}

_with(patch) := object.union(_fx, patch)

_without(path) := json.remove(_fx, [path])

_v(doc) := v if {
	v := crypto_inventory.violation with input as doc
}

_maintained(doc) := [m | some m in _v(doc); contains(m, "Art.8(4), Art.8(6)")]

_identified(doc) := [m | some m in _v(doc); contains(m, "Art.9(4)(d)")]

_update_plan(doc) := [m | some m in _v(doc); contains(m, "2024/1774 Art.6(4)")]

# ── pass ────────────────────────────────────────────────────────────────────

test_crypto_inventory_evidence_passes if {
	_v(_fx) == set()
	r := crypto_inventory.compliance_report with input as _fx
	r.compliant == true
	r.total_controls == 3
	r.passed_controls == 3
	r.failed_controls == 0
}

test_review_exactly_12_months_before_the_assessment_passes if {
	_v(_with({"pqc": {"inventory": {"reviewed_date": "2025-12-01"}}})) == set()
}

# ── missing input fails (fail closed) ───────────────────────────────────────

test_empty_input_fails_every_check if {
	r := crypto_inventory.compliance_report with input as {}
	r.compliant == false
	r.total_controls == 3
	r.failed_controls == 3
	r.passed_controls == 0
	_maintained({}) == ["DORA cryptographic inventory evidence — Regulation (EU) 2022/2554 Art.8(4), Art.8(6): cryptographic assets are not in an inventory updated within the last 12 months — evidence missing: pqc.assessment_date not collected; evidence missing: pqc.crypto_inventory not collected; evidence missing: pqc.inventory.reviewed_date not collected"]
	_identified({}) == ["DORA cryptographic inventory evidence — Regulation (EU) 2022/2554 Art.9(4)(d); Delegated Regulation (EU) 2024/1774 Art.6(1)-(3), Art.7(1)-(2): the cryptographic techniques and keys in use are not identified per asset and use — evidence missing: pqc.crypto_inventory not collected"]
	_update_plan({}) == ["DORA cryptographic inventory evidence — Delegated Regulation (EU) 2024/1774 Art.6(4); Regulation (EU) 2022/2554 Art.7: no plan to update or change the cryptographic technology in use as cryptanalysis develops — evidence missing: pqc.crypto_inventory not collected; evidence missing: pqc.inventory.migration_plan_exists not collected"]
}

# The total is the number of check rules: on an empty input every rule fires.
test_total_controls_equals_the_rules_implemented if {
	count(crypto_inventory.violation) == crypto_inventory.total_controls with input as {}
}

test_no_input_document_fails_every_check if {
	r := crypto_inventory.compliance_report
	r.compliant == false
	r.failed_controls == 3
}

test_input_that_is_not_an_object_fails_every_check if {
	every doc in ["true", null, [], 7] {
		r := crypto_inventory.compliance_report with input as doc
		r.failed_controls == 3
	}
}

test_missing_inventory_fails_every_check if {
	doc := _without("/pqc/crypto_inventory")
	count(_maintained(doc)) == 1
	count(_identified(doc)) == 1
	count(_update_plan(doc)) == 1
}

test_missing_dates_fail_the_maintained_check_only if {
	every path in ["/pqc/inventory/reviewed_date", "/pqc/assessment_date"] {
		doc := _without(path)
		count(_maintained(doc)) == 1
		contains(_maintained(doc)[0], "evidence missing")
		_identified(doc) == []
		_update_plan(doc) == []
	}
}

test_missing_plan_fails_the_update_check_only if {
	doc := _without("/pqc/inventory/migration_plan_exists")
	_maintained(doc) == []
	_identified(doc) == []
	contains(_update_plan(doc)[0], "evidence missing: pqc.inventory.migration_plan_exists not collected")
}

test_null_evidence_fails if {
	count(_identified(_with({"pqc": {"crypto_inventory": null}}))) == 1
	count(_maintained(_with({"pqc": {"inventory": {"reviewed_date": null}}}))) == 1
	count(_update_plan(_with({"pqc": {"inventory": {"migration_plan_exists": null}}}))) == 1
	count(_v({"pqc": null})) == 3
}

# ── present and non-compliant fails ─────────────────────────────────────────

test_empty_inventory_fails_every_check if {
	doc := _with({"pqc": {"crypto_inventory": []}})
	count(_v(doc)) == 3
	contains(_identified(doc)[0], "pqc.crypto_inventory is empty")
}

test_inventory_that_is_not_a_list_fails if {
	doc := _with({"pqc": {"crypto_inventory": "AES-256"}})
	contains(_identified(doc)[0], "evidence invalid: pqc.crypto_inventory is not a list (got string)")
	count(_v(doc)) == 3
}

test_row_without_asset_algorithm_or_usage_fails if {
	rows := [
		{"asset": "payments-api-tls", "algorithm": "ECDHE-P256", "usage": "key_establishment"},
		{"asset": "ledger-database", "algorithm": "AES-256", "usage": ""},
		["AES-256"],
	]
	doc := _with({"pqc": {"crypto_inventory": rows}})
	contains(_identified(doc)[0], "pqc.crypto_inventory[1] does not state asset, algorithm and usage")
	contains(_identified(doc)[0], "pqc.crypto_inventory[2] does not state asset, algorithm and usage")
	not contains(_identified(doc)[0], "pqc.crypto_inventory[0]")
}

test_review_older_than_12_months_fails if {
	doc := _with({"pqc": {"inventory": {"reviewed_date": "2025-11-30"}}})
	contains(_maintained(doc)[0], "inventory last reviewed 2025-11-30, more than 12 months before the assessment date 2026-12-01")
	_identified(doc) == []
	_update_plan(doc) == []
}

test_review_dated_after_the_assessment_fails if {
	doc := _with({"pqc": {"inventory": {"reviewed_date": "2026-12-02"}}})
	contains(_maintained(doc)[0], "pqc.inventory.reviewed_date 2026-12-02 is after pqc.assessment_date 2026-12-01")
}

test_unparseable_dates_fail if {
	every bad in ["30/06/2026", "2026-13-45", 20260630, true] {
		doc := _with({"pqc": {"inventory": {"reviewed_date": bad}}})
		contains(_maintained(doc)[0], "evidence invalid: pqc.inventory.reviewed_date is not a YYYY-MM-DD date")
	}
	contains(_maintained(_with({"pqc": {"assessment_date": "today"}}))[0], "evidence invalid: pqc.assessment_date is not a YYYY-MM-DD date")
}

test_only_boolean_true_attests_the_plan if {
	contains(_update_plan(_with({"pqc": {"inventory": {"migration_plan_exists": false}}}))[0], "pqc.inventory.migration_plan_exists is false")
	contains(_update_plan(_with({"pqc": {"inventory": {"migration_plan_exists": "true"}}}))[0], "evidence invalid: pqc.inventory.migration_plan_exists is not a boolean (got string)")
	count(_update_plan(_with({"pqc": {"inventory": {"migration_plan_exists": 1}}}))) == 1
}

# ── aggregation into dora.main ──────────────────────────────────────────────

test_main_counts_and_lists_the_evidence_checks if {
	r := main.compliance_report with input as {}
	r.control_summary.cryptographic_inventory_evidence == {"total_controls": 3, "failed_controls": 3, "passed_controls": 0}
	count(r.pillar_summary.cryptographic_inventory_evidence) == 3
	every m in r.pillar_summary.cryptographic_inventory_evidence {
		m in r.violations
	}
	ok := main.compliance_report with input as _fx
	ok.control_summary.cryptographic_inventory_evidence == {"total_controls": 3, "failed_controls": 0, "passed_controls": 3}
	ok.total_controls == r.total_controls
	ok.failed_controls == r.failed_controls - 3
}

test_evidence_findings_are_not_counted_as_level_1_or_rts_checks if {
	r := main.compliance_report with input as {}
	l1 := main.level1_failed_checks with input as {}
	every m in r.pillar_summary.cryptographic_inventory_evidence {
		not m in l1
		not startswith(m, "DORA RTS ")
		not contains(m, "RTS 2024/1774")
	}
}
