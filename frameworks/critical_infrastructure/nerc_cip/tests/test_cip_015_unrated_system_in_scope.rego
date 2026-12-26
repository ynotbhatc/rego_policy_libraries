package nerc_cip_cip015_unrated_test

import rego.v1

import data.nerc_cip_cip015 as c

# Decision 6 for CIP-015 Parts 1.1 to 1.3: a listed system whose rating cannot be read, or whose External Routable
# Connectivity is not stated, is judged, not skipped. Found 2026-12-26 by the bad-input harness: with every fact
# null, Parts 1.1 to 1.3 passed over the one unreadable row.

_row(extra) := object.union({"system_id": "S9", "esp_name": "ESP-9"}, extra)

_parts(doc) := [p11, p12, p13] if {
	p11 := c.part_1_1 with input as doc
	p12 := c.r2_2_compliant with input as doc
	p13 := c.r2_4_compliant with input as doc
}

test_unrated_row_is_judged if {
	_parts({"insm": {"systems": [_row({"has_external_routable_connectivity": true})]}}) == [false, false, false]
}

test_row_without_erc_flag_is_judged if {
	_parts({"insm": {"systems": [_row({"impact_categorization": "medium"})]}}) == [false, false, false]
}

test_null_row_is_judged if {
	_parts({"insm": {"systems": [{"system_id": null, "impact_categorization": null}]}}) == [false, false, false]
}

test_low_row_and_medium_without_erc_stay_out_of_scope if {
	doc := {"insm": {"systems": [
		_row({"impact_categorization": "low"}),
		_row({"impact_categorization": "medium", "has_external_routable_connectivity": false}),
	]}}
	_parts(doc) == [true, true, true]
}
