# Cryptographic inventory evidence checks for DORA (dora.crypto_inventory): they read the inventory the PQC
# readiness module reads (input.pqc.*) as evidence for Regulation (EU) 2022/2554 Arts 7, 8(4), 8(6), 9(4)(d) and
# Delegated Regulation (EU) 2024/1774 Arts 6 and 7. The checks are optional: they run only when input.pqc is
# supplied. Pass, fail, not-evaluated and malformed-input cases; supplied-but-incomplete input always fails.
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

# ── input.pqc absent: not evaluated, never passed, never failed ─────────────

test_absent_pqc_is_not_evaluated if {
	every doc in [{}, _without("/pqc"), "true", null, [], 7] {
		_v(doc) == set()
		r := crypto_inventory.compliance_report with input as doc
		r.total_controls == 3
		r.failed_controls == 0
		r.passed_controls == 0
		r.not_applicable_controls == 3
		count(r.not_evaluated) == 3
	}
	r := crypto_inventory.compliance_report
	r.not_applicable_controls == 3
	r.violation_count == 0
}

# Not evaluated is not a pass: with no inventory supplied (empty input, no input document, input that is not an
# object) the package's own verdict is false, nothing is counted as evaluated or passed, and every check is named
# under not_evaluated with the reason.
test_absent_pqc_is_never_compliant if {
	every doc in [{}, _without("/pqc"), "true", null, [], 7] {
		r := crypto_inventory.compliance_report with input as doc
		r.compliant == false
		r.controls_evaluated == 0
		r.passed_controls == 0
		every e in r.not_evaluated {
			contains(e.reason, "input.pqc was not supplied")
			contains(e.reason, "not evaluated")
		}
		not crypto_inventory.compliant with input as doc
	}
	r := crypto_inventory.compliance_report
	r.compliant == false
	r.controls_evaluated == 0
	count(r.not_evaluated) == 3
}

# ── supplied but incomplete fails (fail closed) ─────────────────────────────

test_supplied_empty_pqc_fails_every_check if {
	doc := {"pqc": {}}
	r := crypto_inventory.compliance_report with input as doc
	r.compliant == false
	r.total_controls == 3
	r.failed_controls == 3
	r.passed_controls == 0
	r.not_applicable_controls == 0
	r.not_evaluated == []
	_maintained(doc) == ["DORA cryptographic inventory evidence — Regulation (EU) 2022/2554 Art.8(4), Art.8(6): cryptographic assets are not in an inventory updated within the last 12 months — evidence missing: pqc.assessment_date not collected; evidence missing: pqc.crypto_inventory not collected; evidence missing: pqc.inventory.reviewed_date not collected"]
	_identified(doc) == ["DORA cryptographic inventory evidence — evidence toward Regulation (EU) 2022/2554 Art.9(4)(d) and Delegated Regulation (EU) 2024/1774 Art.6(1)-(3), Art.7(1)-(2): the cryptographic algorithms and keys in use are not listed per asset and use; a list is evidence toward key protection, an encryption policy and key lifecycle management, not proof of them, and this finding does not state that those provisions are met or failed — evidence missing: pqc.crypto_inventory not collected"]
	_update_plan(doc) == ["DORA cryptographic inventory evidence — Delegated Regulation (EU) 2024/1774 Art.6(4): no plan to update or change the cryptographic technology in use as cryptanalysis develops is recorded (Regulation (EU) 2022/2554 Art.7, ICT systems and tools kept updated, is context only and is not shown met by a plan) — evidence missing: pqc.crypto_inventory not collected; evidence missing: pqc.inventory.migration_plan_exists not collected"]
}

# The total is the number of check rules: when input.pqc is supplied empty, every rule fires.
test_total_controls_equals_the_rules_implemented if {
	count(crypto_inventory.violation) == crypto_inventory.total_controls with input as {"pqc": {}}
}

test_malformed_pqc_fails_every_check if {
	every pqc in ["true", null, [], 7] {
		r := crypto_inventory.compliance_report with input as {"pqc": pqc}
		r.failed_controls == 3
		r.not_applicable_controls == 0
	}
	contains(_identified({"pqc": "x"})[0], "evidence invalid: pqc is not an object")
}

test_check_2_never_claims_the_provisions_are_met_or_failed if {
	doc := {"pqc": {}}
	contains(_identified(doc)[0], "evidence toward")
	contains(_identified(doc)[0], "not proof of them")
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
	r := main.compliance_report with input as {"pqc": {}}
	r.control_summary.cryptographic_inventory_evidence == {"total_controls": 3, "failed_controls": 3, "passed_controls": 0, "not_applicable_controls": 0}
	count(r.pillar_summary.cryptographic_inventory_evidence) == 3
	every m in r.pillar_summary.cryptographic_inventory_evidence {
		m in r.violations
	}
	ok := main.compliance_report with input as _fx
	ok.control_summary.cryptographic_inventory_evidence == {"total_controls": 3, "failed_controls": 0, "passed_controls": 3, "not_applicable_controls": 0}
	ok.total_controls == r.total_controls
	ok.failed_controls == r.failed_controls - 3
}

test_main_does_not_fail_or_pass_the_evidence_checks_without_pqc if {
	r := main.compliance_report with input as {}
	r.control_summary.cryptographic_inventory_evidence == {"total_controls": 3, "failed_controls": 0, "passed_controls": 0, "not_applicable_controls": 3}
	r.pillar_summary.cryptographic_inventory_evidence == set()
	r.not_applicable_controls == 3
	count(r.not_evaluated) == 3
	(r.passed_controls + r.failed_controls) + r.not_applicable_controls == r.total_controls
}

test_evidence_findings_are_not_counted_as_level_1_or_rts_checks if {
	r := main.compliance_report with input as {"pqc": {}}
	l1 := main.level1_failed_checks with input as {"pqc": {}}
	every m in r.pillar_summary.cryptographic_inventory_evidence {
		not m in l1
		not startswith(m, "DORA RTS ")
		not contains(m, "RTS 2024/1774")
	}
}
