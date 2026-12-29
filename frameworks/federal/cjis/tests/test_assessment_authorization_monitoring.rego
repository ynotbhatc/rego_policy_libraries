package cjis.assessment_authorization_monitoring_test

import rego.v1

import data.cjis.assessment_authorization_monitoring

all_controls := {id: true | some id, _ in assessment_authorization_monitoring.requirements}

with_controls(c) := {"cjis": {"assessment_authorization_monitoring": {"controls": c}}}

# Pass: every control attested. The area is still not compliant, because it is assessed in part.
test_all_attested if {
	r := assessment_authorization_monitoring.compliance_report with input as with_controls(all_controls)
	r.violation_count == 0
	r.failed_controls == 0
	r.assessed_controls < r.standard_total
	r.assessed_checks_compliant == true
	count(r.not_assessed) > 0
	r.compliant == false
}

# Fail: each control on its own is one finding that names it, for every value that is not true.
test_each_control_fails_alone if {
	every id, _ in assessment_authorization_monitoring.requirements {
		every bad in [false, null, "true", 1, {}] {
			r := assessment_authorization_monitoring.compliance_report with input as with_controls(object.union(all_controls, {id: bad}))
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
		r := assessment_authorization_monitoring.compliance_report with input as inp
		r.violation_count == count(assessment_authorization_monitoring.requirements)
		r.assessed_checks_compliant == false
		r.compliant == false
	}
}

# The v5.9.x input leaf is not read.
test_old_requirements_leaf_is_not_read if {
	r := assessment_authorization_monitoring.compliance_report with input as {"cjis": {"assessment_authorization_monitoring": {"requirements": all_controls}}}
	r.violation_count == count(assessment_authorization_monitoring.requirements)
}

test_report_identifies_the_area if {
	r := assessment_authorization_monitoring.compliance_report with input as {}
	r.policy_area == "CA"
	r.area_name == "Assessment, Authorization, and Monitoring"
	r.requirements_evaluated == 2
	r.standard_total == 10
	count(r.not_assessed) == 8
}
