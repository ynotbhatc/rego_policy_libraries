# Regression tests for the 2025-2026 final-rule reconciliation.

package itar.main_2026_test

import rego.v1

import data.itar.main

test_classification_recency_flagged if {
	v := main.violations with input as {}
	count([m | some m in v; contains(m, "reviewed against the USML in effect on the assessment date")]) == 1
}

# The finding does not rest on a closed list of revisions: the standard is the USML in effect on the assessment date,
# and the 2026-11-20 Category I(e) firearm suppressor rule (91 FR 46279) is named with the earlier two.
test_classification_finding_is_not_a_closed_list if {
	v := main.violations with input as {}
	msgs := [m | some m in v; contains(m, "USML in effect on the assessment date")]
	count(msgs) == 1
	every m in msgs {
		contains(m, "2025-09-15")
		contains(m, "2026-10-19")
		contains(m, "2026-11-20")
		contains(m, "Category I(e)")
		contains(m, "91 FR 46279")
		contains(m, "for example")
		not contains(m, "as revised eff.")
	}
}

test_classification_review_true_clears_the_finding if {
	inp := {"jurisdiction": {"classification_reviewed_after_usml_revision": true}}
	v := main.violations with input as inp
	count([m | some m in v; contains(m, "USML in effect on the assessment date")]) == 0
}

test_aukus_path_satisfies_access_rule if {
	inp := {"access": {"aukus": {
		"both_parties_on_authorized_user_list": true,
		"item_not_on_excluded_technology_list": true,
		"ddtc_registration_current": true,
	}}}
	v := main.violations with input as inp
	count([m | some m in v; contains(m, "120.50/127.1")]) == 0
}

test_aukus_partial_facts_fail_closed if {
	inp := {"access": {"aukus": {
		"both_parties_on_authorized_user_list": true,
		"item_not_on_excluded_technology_list": "true",
		"ddtc_registration_current": true,
	}}}
	v := main.violations with input as inp
	count([m | some m in v; contains(m, "120.50/127.1")]) == 1
}

test_sent_from_condition_present if {
	v := main.violations with input as {}
	count([m | some m in v; contains(m, "120.54(a)(5)(v)")]) == 1
}

test_corrected_cites_present if {
	v := main.violations with input as {}
	count([m | some m in v; contains(m, "120.54(a)(5)(ii)-(iii)")]) == 1
	count([m | some m in v; contains(m, "120.54(a)(5)(iv)")]) == 1
	count([m | some m in v; contains(m, "120.54(b)(1)")]) == 1
	count([m | some m in v; contains(m, "120.54(a)(5)(i):")]) == 0
}
