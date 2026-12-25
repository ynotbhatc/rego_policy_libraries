# One cryptographic inventory (input.pqc.*) is evidence for PCI DSS v4.0.1 12.3.3, DORA and 23 NYCRR Part 500.
# Each framework module evaluates the evidence itself; pqc.regulation_evidence states the same facts once for the
# PQC report. These tests run every module on the same inputs and require the same answer from each, so the
# copies of the evidence rule cannot drift apart.
package tests.pqc_regulation_evidence

import rego.v1

_good := {
	"pqc": {
		"assessment_date": "2026-12-01",
		"inventory": {"reviewed_date": "2026-06-30", "migration_plan_exists": true},
		"crypto_inventory": [
			{"asset": "payments-api-tls", "algorithm": "ECDHE-P256", "usage": "key_establishment"},
			{"asset": "ledger-database", "algorithm": "AES-256", "usage": "symmetric"},
		],
	},
	# the one fact PCI DSS 12.3.3 reads beside the PQC evidence
	"pci": {"cryptography_review": {"industry_trends_monitored": true}},
}

_pqc(patch) := object.union(_good, {"pqc": patch})

_cases := {
	"good": _good,
	"empty input": {},
	"no pqc evidence": json.remove(_good, ["/pqc"]),
	"pqc is null": object.union(_good, {"pqc": null}),
	"inventory missing": json.remove(_good, ["/pqc/crypto_inventory"]),
	"inventory empty": _pqc({"crypto_inventory": []}),
	"inventory not a list": _pqc({"crypto_inventory": "AES-256"}),
	"row without usage": _pqc({"crypto_inventory": [{"asset": "a", "algorithm": "AES-256"}]}),
	"row with blank asset": _pqc({"crypto_inventory": [{"asset": " ", "algorithm": "AES-256", "usage": "symmetric"}]}),
	"row not an object": _pqc({"crypto_inventory": ["AES-256"]}),
	"review date missing": json.remove(_good, ["/pqc/inventory/reviewed_date"]),
	"assessment date missing": json.remove(_good, ["/pqc/assessment_date"]),
	"review 12 months old": _pqc({"inventory": {"reviewed_date": "2025-12-01"}}),
	"review 12 months and a day old": _pqc({"inventory": {"reviewed_date": "2025-11-30"}}),
	"review after assessment": _pqc({"inventory": {"reviewed_date": "2026-12-02"}}),
	"review date unparseable": _pqc({"inventory": {"reviewed_date": "30/06/2026"}}),
	"review date a number": _pqc({"inventory": {"reviewed_date": 20260630}}),
	"assessment date unparseable": _pqc({"assessment_date": "today"}),
	"plan missing": json.remove(_good, ["/pqc/inventory/migration_plan_exists"]),
	"plan false": _pqc({"inventory": {"migration_plan_exists": false}}),
	"plan a string": _pqc({"inventory": {"migration_plan_exists": "true"}}),
	"plan null": _pqc({"inventory": {"migration_plan_exists": null}}),
}

_view(doc) := {sprintf("%s %s", [c.framework_key, c.control]): c.evidence_met |
	some c in data.pqc.regulation_evidence.controls with input as doc
}

_has(msgs, marker) if {
	some m in msgs
	contains(m, marker)
}

_dora(doc) := v if {
	v := data.dora.crypto_inventory.violation with input as doc
}

_ny(doc) := v if {
	v := data.ny_dfs.main.violations with input as doc
}

_pci(doc) if data.pci_dss.governance.requirement_12.cryptographic_suites_reviewed with input as doc

test_the_view_lists_the_five_controls if {
	object.keys(_view({})) == {
		"pci_dss 12.3.3",
		"dora Art.8(4), Art.8(6)",
		"dora Art.9(4)(d); RTS Art.6(1)-(3), Art.7(1)-(2)",
		"dora RTS Art.6(4); Art.7",
		"ny_dfs 500.15(a)",
	}
}

test_good_evidence_passes_everywhere_and_empty_input_nowhere if {
	every _, met in _view(_good) {
		met == true
	}
	every _, met in _view({}) {
		met == false
	}
	_pci(_good)
	not _pci({})
	_dora(_good) == set()

	# DORA and Part 500 evidence checks are optional: no input.pqc, no finding
	_dora({}) == set()
	count(_dora({"pqc": {}})) == 3
}

# PCI DSS 12.3.3: with the PCI-side fact attested, the check passes exactly when the PQC evidence is met.
test_pci_dss_12_3_3_agrees_with_the_view_on_every_case if {
	disagree := [name |
		some name, doc in _cases
		with_fact := object.union({"pci": {"cryptography_review": {"industry_trends_monitored": true}}}, doc)
		not _same(_view(with_fact)["pci_dss 12.3.3"], _truth_pci(with_fact))
	]
	disagree == []
}

_truth_pci(doc) if _pci(doc)

else := false

_same(a, b) if a == b

# The DORA checks are optional as well: they run only when input.pqc is supplied and then agree with the view.
test_dora_checks_agree_with_the_view_on_every_case if {
	markers := {
		"dora Art.8(4), Art.8(6)": "Art.8(4), Art.8(6)",
		"dora Art.9(4)(d); RTS Art.6(1)-(3), Art.7(1)-(2)": "Art.9(4)(d)",
		"dora RTS Art.6(4); Art.7": "2024/1774 Art.6(4)",
	}
	disagree := [sprintf("%s: %s", [name, key]) |
		some name, doc in _cases
		_supplied(doc)
		some key, marker in markers
		not _same(_view(doc)[key], _no_finding(_dora(doc), marker))
	]
	disagree == []
	absent := [name | some name, doc in _cases; not _supplied(doc); count(_dora(doc)) > 0]
	absent == []
}

# 23 NYCRR 500.15(a) evidence check is optional: it runs only when input.pqc is supplied (any value, null
# included). Then it agrees with the view; when input.pqc is absent it raises no finding.
test_ny_dfs_checks_agree_with_the_view_on_every_case if {
	marker := "23 NYCRR 500.15(a): evidence toward"
	disagree := [name |
		some name, doc in _cases
		_supplied(doc)
		not _same(_view(doc)["ny_dfs 500.15(a)"], _no_finding(_ny(doc), marker))
	]
	disagree == []
}

test_ny_dfs_raises_no_pqc_finding_when_pqc_is_absent_and_never_reads_it_for_500_13 if {
	absent := [name | some name, doc in _cases; not _supplied(doc)]
	count(absent) >= 2
	bad_absent := [name | some name, doc in _cases; not _supplied(doc); _has(_ny(doc), "pqc.")]
	bad_absent == []
	bad_13 := [name | some name, doc in _cases; _has(_ny(doc), "23 NYCRR 500.13(a), (a)(2): cryptographic assets")]
	bad_13 == []
}

_supplied(doc) if "pqc" in object.keys(doc)

_no_finding(msgs, marker) if not _has(msgs, marker)

else := false

# The framework reports stay populated, with a numeric total, on an input that carries nothing but PQC evidence.
test_framework_reports_are_populated_on_pqc_only_input if {
	doc := {"pqc": _good.pqc}
	pci := data.pci_dss.main.compliance_report with input as doc
	is_number(pci.total_controls)
	pci.compliant == false
	dora := data.dora.main.compliance_report with input as doc
	is_number(dora.total_controls)
	dora.control_summary.cryptographic_inventory_evidence.failed_controls == 0
	ny := data.ny_dfs.main.compliance_report with input as doc
	ny.total_controls == 53
	ny.failed_controls == 52
	ny.not_applicable_controls == 0
}
