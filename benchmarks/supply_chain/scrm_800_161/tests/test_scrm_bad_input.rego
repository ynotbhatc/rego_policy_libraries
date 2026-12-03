package supply_chain.scrm_800_161_bad_input_test

import rego.v1

import data.supply_chain.scrm_800_161 as scrm

# The tailoring overlay selects the controls of one C-SCRM level; it is not an assessment and its report carries
# no compliance verdict. What it must not do is read a malformed selector as "level absent" without saying so.

_invalid(t) := sprintf("SP 800-161r1 Appendix B: evidence invalid, input.scrm_800_161 is not an object (got %s); the level could not be read (evaluated at level_3)", [t])

test_valid_level_has_no_violation if {
	r := scrm.report with input as {"scrm_800_161": {"level": "level_1"}}
	r.level == "level_1"
	r.level_defaulted == false
	count(r.violations) == 0
}

test_absent_selector_is_the_documented_default if {
	r := scrm.report with input as {}
	r.level == "level_3"
	r.level_defaulted == true
	count(r.violations) == 0
	not "compliant" in object.keys(r)
}

# no `with input`: no input document at all
test_report_defined_without_input_document if {
	scrm.report.level == "level_3"
	scrm.report.level_defaulted == true
}

test_selector_section_that_is_not_an_object_is_a_violation if {
	every bad in [null, "true", "1", "level_1", 3, true, ["level_1"]] {
		r := scrm.report with input as {"scrm_800_161": bad}
		r.level == "level_3"
		r.level_defaulted == true
		r.violations[_invalid(type_name(bad))]
	}
}

test_level_of_another_type_is_still_a_violation if {
	every bad in [null, true, 3, "LEVEL_1"] {
		r := scrm.report with input as {"scrm_800_161": {"level": bad}}
		r.level == "level_3"
		count(r.violations) == 1
	}
}
