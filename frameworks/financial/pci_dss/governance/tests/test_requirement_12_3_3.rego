# PCI DSS v4.0.1 requirement 12.3.3 (cryptographic cipher suites and protocols in use are documented and
# reviewed at least once every 12 months). The check reads the cryptographic inventory the PQC readiness
# module reads (input.pqc.*) plus one PCI fact. Pass, fail and missing-input cases; missing input always fails.
# The requirement number is cited; PCI DSS text is not quoted.
package pci_dss_tests.governance.requirement_12_3_3_test

import rego.v1

import data.pci_dss.governance.requirement_12

_evidence := {
	"pqc": {
		"assessment_date": "2026-12-01",
		"inventory": {"reviewed_date": "2026-06-30", "migration_plan_exists": true},
		"crypto_inventory": [
			{"asset": "payment-gateway-tls", "algorithm": "ECDHE-P256", "usage": "key_establishment"},
			{"asset": "pan-vault", "algorithm": "AES-256", "usage": "symmetric"},
		],
	},
	"pci": {"cryptography_review": {"industry_trends_monitored": true}},
}

_with(patch) := object.union(_evidence, patch)

_without(path) := json.remove(_evidence, [path])

_passes(fx) if requirement_12.cryptographic_suites_reviewed with input as fx

# ── pass ────────────────────────────────────────────────────────────────────

test_12_3_3_passes_on_current_inventory_plan_and_monitoring if {
	_passes(_evidence)
}

test_12_3_3_review_exactly_12_months_before_assessment_passes if {
	_passes(_with({"pqc": {"inventory": {"reviewed_date": "2025-12-01"}}}))
}

test_12_3_3_review_on_the_assessment_date_passes if {
	_passes(_with({"pqc": {"inventory": {"reviewed_date": "2026-12-01"}}}))
}

# ── missing input fails (fail closed) ───────────────────────────────────────

test_12_3_3_empty_input_fails if {
	not _passes({})
}

test_12_3_3_no_pqc_evidence_fails if {
	not _passes(_without("/pqc"))
}

test_12_3_3_missing_inventory_fails if {
	not _passes(_without("/pqc/crypto_inventory"))
}

test_12_3_3_missing_reviewed_date_fails if {
	not _passes(_without("/pqc/inventory/reviewed_date"))
}

test_12_3_3_missing_assessment_date_fails if {
	not _passes(_without("/pqc/assessment_date"))
}

test_12_3_3_missing_migration_plan_fails if {
	not _passes(_without("/pqc/inventory/migration_plan_exists"))
}

test_12_3_3_missing_trend_monitoring_fails if {
	not _passes(_without("/pci"))
}

test_12_3_3_null_facts_fail if {
	not _passes(_with({"pqc": {"crypto_inventory": null}}))
	not _passes(_with({"pqc": {"inventory": {"reviewed_date": null}}}))
	not _passes(_with({"pqc": {"inventory": {"migration_plan_exists": null}}}))
}

# ── present and non-compliant fails ─────────────────────────────────────────

test_12_3_3_empty_inventory_fails if {
	not _passes(_with({"pqc": {"crypto_inventory": []}}))
}

test_12_3_3_inventory_that_is_not_a_list_fails if {
	not _passes(_with({"pqc": {"crypto_inventory": {"asset": "a", "algorithm": "AES-256", "usage": "symmetric"}}}))
	not _passes(_with({"pqc": {"crypto_inventory": "AES-256"}}))
}

test_12_3_3_row_without_usage_or_asset_fails if {
	not _passes(_with({"pqc": {"crypto_inventory": [{"asset": "pan-vault", "algorithm": "AES-256"}]}}))
	not _passes(_with({"pqc": {"crypto_inventory": [{"asset": " ", "algorithm": "AES-256", "usage": "symmetric"}]}}))
	not _passes(_with({"pqc": {"crypto_inventory": ["AES-256"]}}))
}

test_12_3_3_review_older_than_12_months_fails if {
	not _passes(_with({"pqc": {"inventory": {"reviewed_date": "2025-11-30"}}}))
}

test_12_3_3_review_dated_after_the_assessment_fails if {
	not _passes(_with({"pqc": {"inventory": {"reviewed_date": "2026-12-02"}}}))
}

test_12_3_3_unparseable_dates_fail if {
	not _passes(_with({"pqc": {"inventory": {"reviewed_date": "30/06/2026"}}}))
	not _passes(_with({"pqc": {"inventory": {"reviewed_date": "2026-13-45"}}}))
	not _passes(_with({"pqc": {"inventory": {"reviewed_date": 20260630}}}))
	not _passes(_with({"pqc": {"assessment_date": "today"}}))
}

test_12_3_3_only_boolean_true_attests_the_plan_and_the_monitoring if {
	not _passes(_with({"pqc": {"inventory": {"migration_plan_exists": false}}}))
	not _passes(_with({"pqc": {"inventory": {"migration_plan_exists": "true"}}}))
	not _passes(_with({"pci": {"cryptography_review": {"industry_trends_monitored": false}}}))
	not _passes(_with({"pci": {"cryptography_review": {"industry_trends_monitored": "yes"}}}))
}

# ── roll-up: 12.3.3 gates requirement 12 and is reported by pci_dss.main ────

_main_all_pass := data.pci_dss_tests.main_evidence_test._all_pass

_req_12(fx) := r if {
	rs := data.pci_dss.main.requirement_results with input as fx
	some r in rs
	r.id == "req_12_governance"
}

test_12_3_3_is_in_the_requirement_12_findings_and_gates_it if {
	f := requirement_12.pci_requirement_12_findings with input as _main_all_pass
	f.requirement_12_3.cryptographic_suites_reviewed == true
	requirement_12.pci_requirement_12_compliant with input as _main_all_pass
	not requirement_12.pci_requirement_12_compliant with input as json.remove(_main_all_pass, ["/pqc"])
}

test_12_3_3_stale_review_is_a_fail_in_the_main_report if {
	fx := object.union(_main_all_pass, {"pqc": {"inventory": {"reviewed_date": "2024-01-15"}}})
	r := _req_12(fx)
	r.status == "fail"
	r.failing_checks == ["cryptographic_suites_reviewed"]
	report := data.pci_dss.main.compliance_report with input as fx
	report.compliant == false
	report.total_controls == 12
}

test_12_3_3_empty_inventory_is_a_fail_in_the_main_report if {
	r := _req_12(object.union(_main_all_pass, {"pqc": {"crypto_inventory": []}}))
	r.status == "fail"
	r.failing_checks == ["cryptographic_suites_reviewed"]
}

test_12_3_3_uncollected_evidence_is_named_in_the_main_report if {
	r := _req_12(json.remove(_main_all_pass, ["/pqc"]))
	r.status == "evidence_missing"
	r.evidence_missing_checks == ["cryptographic_suites_reviewed"]
	r.evidence_missing == [
		"input.pqc.assessment_date",
		"input.pqc.crypto_inventory",
		"input.pqc.inventory.migration_plan_exists",
		"input.pqc.inventory.reviewed_date",
	]
}

test_12_3_3_unparseable_date_is_evidence_missing_in_the_main_report if {
	r := _req_12(object.union(_main_all_pass, {"pqc": {"inventory": {"reviewed_date": "30/06/2026"}}}))
	r.status == "evidence_missing"
	r.evidence_missing == ["input.pqc.inventory.reviewed_date"]
}
