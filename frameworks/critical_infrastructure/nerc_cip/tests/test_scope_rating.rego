# A system or vendor is out of scope only when it is rated low, in any letter case. The key may be absent, null or hold
# another word: the row is judged then. An absent key was skipped, because `not row.key in [...]` is undefined without it.
package nerc_cip.scope_rating_test

import rego.v1

_unrated := [{"system_id": "Z"}, {"system_id": "Z", "impact_categorization": null}, {"system_id": "Z", "impact_categorization": "unknown"}, {"system_id": "Z", "impact_categorization": "High"}]

_low := [{"system_id": "Z", "impact_categorization": "low"}, {"system_id": "Z", "impact_categorization": "Low"}]

_add(doc, row) := json.patch(doc, [{"op": "add", "path": "/bes_cyber_systems/-", "value": row}])

test_an_unrated_system_is_judged if {
	every row in _unrated {
		r5 := data.nerc_cip.cip_005.compliance_report with input as _add(data.nerc_cip.cip_005_parts_test.all_pass, row)
		r5.compliant == false
		r9 := data.nerc_cip.cip_009.compliance_report with input as _add(data.nerc_cip.cip_009_parts_test.all_pass_dated_from_today, row)
		r9.compliant == false
		r10 := data.nerc_cip.cip_010.compliance_report with input as _add(data.nerc_cip.cip_010_parts_test.all_pass_dated_from_today, row)
		r10.compliant == false
	}
}

test_a_system_rated_low_is_out_of_scope if {
	every row in _low {
		r := data.nerc_cip.cip_010.compliance_report with input as _add(data.nerc_cip.cip_010_parts_test.all_pass_dated_from_today, row)
		r.compliant == true
	}
}
