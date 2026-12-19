package cis_amazon_linux_2023.unassessed_evidence_test

import data.cis_amazon_linux_2023.all_pass_fixture_test.fixture_compliant as fixture
import rego.v1

# No control counts as passed without evidence (scripts/check_bad_input_fails.py, unassessed-pass).
# _all_null is the passing fixture with every leaf set to null: every scalar, and every list or object that holds nothing.

_ptr(p) := concat("/", array.concat([""], [replace(replace(sprintf("%v", [k]), "~", "~0"), "/", "~1") | some k in p]))

_all_null(doc) := json.patch(doc, [{"op": "replace", "path": _ptr(p), "value": null} |
	walk(doc, [p, v])
	count(p) > 0
	_is_leaf(v)
])

_is_leaf(v) if {
	not is_object(v)
	not is_array(v)
}

_is_leaf(v) if {
	is_object(v)
	count(v) == 0
}

_is_leaf(v) if {
	is_array(v)
	count(v) == 0
}

test_all_null_facts_leave_no_control_unfailed if {
	nulled := _all_null(fixture)
	unfailed := data.cis_amazon_linux_2023.applicable_ids - data.cis_amazon_linux_2023.failing_ids with input as nulled
	count(unfailed) == 0
}

test_all_null_facts_report_counts_no_control_as_passed if {
	r := data.cis_amazon_linux_2023.main.compliance_report with input as _all_null(fixture)
	r.compliant == false
	r.failed_controls >= 1
	r.passed_controls == 0
}

# a whole section missing: the number passed drops by every control that reads it, not by one
test_section_removed_drops_every_control_that_reads_it if {
	full := data.cis_amazon_linux_2023.main.compliance_report with input as fixture
	cut := data.cis_amazon_linux_2023.main.compliance_report with input as object.remove(fixture, ["ansible_facts"])
	full.passed_controls - cut.passed_controls == 18
}
