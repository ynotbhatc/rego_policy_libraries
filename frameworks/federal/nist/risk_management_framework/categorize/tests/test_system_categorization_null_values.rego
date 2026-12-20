package nist.rmf.categorize_null_values_test

import rego.v1

# `x != ""` is true for null: a null rationale or impact counted as documented (regrade 2026-12-20, H7 class).
_impact := {"impact_level": "low", "rationale": "public information", "loss_scenario_documented": true}

_row := {"confidentiality_impact": "not_applicable", "integrity_impact": "low", "availability_impact": "moderate"}

_pkg := data.nist.rmf.categorize

test_rationale if {
	_pkg.integrity_properly_categorized with input as {"system_categorization": {"integrity": _impact}}
	every v in [null, "", true, [null]] {
		not _pkg.confidentiality_properly_categorized with input as {"system_categorization": {"confidentiality": object.union(_impact, {"rationale": v})}}
		not _pkg.integrity_properly_categorized with input as {"system_categorization": {"integrity": object.union(_impact, {"rationale": v})}}
		not _pkg.availability_properly_categorized with input as {"system_categorization": {"availability": object.union(_impact, {"rationale": v})}}
	}
}

test_information_types if {
	_pkg.information_types_identified with input as {"system_categorization": {"information_types": [_row]}}
	every rows in [null, "PII", [null], {"a": _row}, [object.union(_row, {"availability_impact": null})], [object.union(_row, {"integrity_impact": "banana"})], [_row, {}]] {
		not _pkg.information_types_identified with input as {"system_categorization": {"information_types": rows}}
	}
}
