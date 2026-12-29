package cjis.systems_communications_protection_test

import rego.v1

import data.cjis.systems_communications_protection

all_controls := {id: true | some id, _ in systems_communications_protection.requirements}

with_controls(c) := {"cjis": {"systems_communications_protection": {"controls": c}}}

# Pass: every control attested. The area is still not compliant, because it is assessed in part.
test_all_attested if {
	r := systems_communications_protection.compliance_report with input as with_controls(all_controls)
	r.violation_count == 0
	r.failed_controls == 0
	r.assessed_controls < r.standard_total
	r.assessed_checks_compliant == true
	count(r.not_assessed) > 0
	r.compliant == false
}

# Fail: each control on its own is one finding that names it, for every value that is not true.
test_each_control_fails_alone if {
	every id, _ in systems_communications_protection.requirements {
		every bad in [false, null, "true", 1, {}] {
			r := systems_communications_protection.compliance_report with input as with_controls(object.union(all_controls, {id: bad}))
			r.violation_count == 1
			some msg in r.violations
			contains(msg, sprintf(" %s: ", [id]))
			r.assessed_checks_compliant == false
			r.compliant == false
		}
	}
}

# Missing evidence: every control is a finding.
test_missing_input_fails_every_control if {
	every inp in [{}, {"cjis": {}}, with_controls("all"), with_controls([true])] {
		r := systems_communications_protection.compliance_report with input as inp
		r.violation_count == count(systems_communications_protection.requirements)
		r.assessed_checks_compliant == false
		r.compliant == false
	}
}

# The v5.9.x input leaf is not read.
test_old_requirements_leaf_is_not_read if {
	r := systems_communications_protection.compliance_report with input as {"cjis": {"systems_communications_protection": {"requirements": all_controls}}}
	r.violation_count == count(systems_communications_protection.requirements)
}

test_report_identifies_the_area if {
	r := systems_communications_protection.compliance_report with input as {}
	r.policy_area == "SC"
	r.area_name == "System and Communications Protection"
	r.requirements_evaluated == 4
	r.standard_total == 26
	count(r.not_assessed) == 22
}
