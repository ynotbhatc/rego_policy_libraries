package git_audit.playbook_documentation_no_input_test

import rego.v1

import data.git_audit.playbook_documentation as pd

# The report is defined, and the audit does not pass, when there is no input document, when the input is not
# an object, and when `playbooks` is absent, null or not a list. It used to be undefined in each of these.

_empty(r) if {
	r.audit_passed == false
	r.summary.total_playbooks == 0
	r.playbooks == []
	r.repository == "unknown"
}

test_report_is_defined_with_no_input_document if _empty(pd.report)

test_report_is_defined_when_input_is_not_an_object if {
	every bad in [null, "x", 3, []] {
		_empty(pd.report) with input as bad
	}
}

test_report_is_defined_when_playbooks_is_not_a_list if {
	every bad in [{}, {"playbooks": null}, {"playbooks": "x"}, {"playbooks": {"a": 1}}] {
		_empty(pd.report) with input as bad
	}
}

# Rows that are not objects cannot be audited; the audit does not pass on them.
test_non_object_rows_do_not_pass if {
	r := pd.report with input as {"playbooks": ["x", 3, null]}
	r.audit_passed == false
	r.summary.total_playbooks == 3
	r.summary.compliant == 0
}

test_identity_fields_are_still_read if {
	r := pd.report with input as {"repository": "org/repo", "branch": "main", "commit": "abc1234", "playbooks": []}
	r.repository == "org/repo"
	r.branch == "main"
	r.commit == "abc1234"
}
