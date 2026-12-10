# The regulation evidence view of the PQC report (pqc.regulation_evidence): three evidence facts and, for each
# PCI DSS, DORA and 23 NYCRR Part 500 control that reads them, whether the evidence is there. Pass, fail and
# missing-input cases; missing input is never "met".
package pqc.regulation_evidence_test

import rego.v1

import data.pqc.regulation_evidence

_fx := {"pqc": {
	"profile": "general",
	"assessment_date": "2026-12-01",
	"inventory": {
		"complete": true, "refreshed_within_year": true, "hndl_data_identified": true,
		"migration_plan_exists": true, "reviewed_date": "2026-06-30",
	},
	"agility": {"algorithms_replaceable": true, "library_inventory_maintained": true, "vendor_roadmaps_tracked": true},
	"crypto_inventory": [
		{"asset": "payments-api-tls", "algorithm": "X25519MLKEM768", "usage": "key_establishment"},
		{"asset": "ledger-database", "algorithm": "AES-256", "usage": "symmetric"},
	],
}}

_with(patch) := object.union(_fx, patch)

_without(path) := json.remove(_fx, [path])

_report(doc) := r if {
	r := regulation_evidence.compliance_report with input as doc
}

_met(doc) := {sprintf("%s %s", [c.framework_key, c.control]) | some c in _report(doc).controls; c.evidence_met == true}

_all := {
	"pci_dss 12.3.3",
	"dora Art.8(4), Art.8(6)",
	"dora Art.9(4)(d); RTS Art.6(1)-(3), Art.7(1)-(2)",
	"dora RTS Art.6(4); Art.7",
	"ny_dfs 500.13(a)",
	"ny_dfs 500.15(a)",
}

# ── pass ────────────────────────────────────────────────────────────────────

test_regulation_evidence_all_met if {
	r := _report(_fx)
	r.evidence == {"inventory_listed": true, "inventory_reviewed_within_12_months": true, "migration_plan_attested": true}
	r.all_evidence_met == true
	r.controls_reading_this_evidence == 6
	r.controls_with_evidence_met == 6
	_met(_fx) == _all
	every c in r.controls {
		c.evidence_not_met == []
	}
}

test_regulation_evidence_review_exactly_12_months_old_is_met if {
	_report(_with({"pqc": {"inventory": {"reviewed_date": "2025-12-01"}}})).evidence.inventory_reviewed_within_12_months == true
}

# ── missing input is never met (fail closed) ────────────────────────────────

test_regulation_evidence_empty_input_meets_nothing if {
	r := _report({})
	r.evidence == {"inventory_listed": false, "inventory_reviewed_within_12_months": false, "migration_plan_attested": false}
	r.all_evidence_met == false
	r.controls_with_evidence_met == 0
	_met({}) == set()
}

test_regulation_evidence_no_input_document_meets_nothing if {
	r := regulation_evidence.compliance_report
	r.all_evidence_met == false
	r.controls_with_evidence_met == 0
}

test_regulation_evidence_missing_inventory_meets_nothing if {
	_met(_without("/pqc/crypto_inventory")) == set()
}

test_regulation_evidence_missing_dates_fail_the_controls_that_need_a_current_inventory if {
	every path in ["/pqc/inventory/reviewed_date", "/pqc/assessment_date"] {
		_met(_without(path)) == {
			"dora Art.9(4)(d); RTS Art.6(1)-(3), Art.7(1)-(2)",
			"dora RTS Art.6(4); Art.7",
			"ny_dfs 500.15(a)",
		}
	}
}

test_regulation_evidence_missing_plan_fails_the_controls_that_need_a_plan if {
	doc := _without("/pqc/inventory/migration_plan_exists")
	_met(doc) == {
		"dora Art.8(4), Art.8(6)",
		"dora Art.9(4)(d); RTS Art.6(1)-(3), Art.7(1)-(2)",
		"ny_dfs 500.13(a)",
	}
	some c in _report(doc).controls
	c.control == "12.3.3"
	c.evidence_not_met == ["migration_plan_attested"]
}

test_regulation_evidence_null_facts_are_not_met if {
	_report(_with({"pqc": {"crypto_inventory": null}})).evidence.inventory_listed == false
	_report(_with({"pqc": {"inventory": {"reviewed_date": null}}})).evidence.inventory_reviewed_within_12_months == false
	_report(_with({"pqc": {"inventory": {"migration_plan_exists": null}}})).evidence.migration_plan_attested == false
}

# ── present and non-compliant is not met ────────────────────────────────────

test_regulation_evidence_empty_or_malformed_inventory_is_not_listed if {
	every rows in [[], "AES-256", {"asset": "a", "algorithm": "AES-256", "usage": "symmetric"}, [{"asset": "a", "algorithm": "AES-256"}], ["AES-256"], [{"asset": "", "algorithm": "AES-256", "usage": "symmetric"}]] {
		_report(_with({"pqc": {"crypto_inventory": rows}})).evidence.inventory_listed == false
	}
}

test_regulation_evidence_stale_future_or_unparseable_review_is_not_current if {
	every d in ["2025-11-30", "2026-12-02", "30/06/2026", "2026-13-45", 20260630, true] {
		_report(_with({"pqc": {"inventory": {"reviewed_date": d}}})).evidence.inventory_reviewed_within_12_months == false
	}
	_report(_with({"pqc": {"assessment_date": "today"}})).evidence.inventory_reviewed_within_12_months == false
}

test_regulation_evidence_only_boolean_true_attests_the_plan if {
	every v in [false, "true", 1, "yes"] {
		_report(_with({"pqc": {"inventory": {"migration_plan_exists": v}}})).evidence.migration_plan_attested == false
	}
}

# ── the PQC report carries the view and its own counts do not move ──────────

test_pqc_report_carries_regulation_evidence_beside_its_own_verdict if {
	r := data.pqc.main.compliance_report with input as _fx
	r.regulation_evidence == _report(_fx)
	r.compliant == true
	r.total_controls == 14
	empty := data.pqc.main.compliance_report with input as {}
	empty.total_controls == 14
	empty.regulation_evidence.all_evidence_met == false
}

# The PQC module's own verdict does not read reviewed_date: an inventory with no review date is still assessed.
test_pqc_verdict_does_not_depend_on_reviewed_date if {
	r := data.pqc.main.compliance_report with input as _without("/pqc/inventory/reviewed_date")
	r.compliant == true
	r.regulation_evidence.evidence.inventory_reviewed_within_12_months == false
}
