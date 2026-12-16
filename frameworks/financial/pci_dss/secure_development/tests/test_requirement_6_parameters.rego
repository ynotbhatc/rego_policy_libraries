package pci_dss_tests.secure_development.requirement_6_parameters_test

import rego.v1

import data.pci_dss.secure_development.requirement_6 as r6

# An interval of zero or less is not a schedule (threshold review 2026-12-04): 6.2.2 training and the
# public-facing web application test both compared "at most 12 months" with no lower bound.

_training(freq) := {"pci": {"developer_training": {
	"secure_coding": {"conducted": true},
	"frequency_months": freq,
	"records": {"maintained": true},
}}}

test_6_2_2_twelve_months_passes if r6.developer_security_training with input as _training(12)

test_6_2_2_thirteen_months_fails if not r6.developer_security_training with input as _training(13)

test_6_2_2_zero_negative_string_or_null_fails if {
	every bad in [0, -1, "12", null] {
		not r6.developer_security_training with input as _training(bad)
	}
}

_webapp(freq) := {"pci": {
	"public_web_apps": {"in_scope": true},
	"penetration_testing": {"web_app": {
		"performed": true,
		"frequency_months": freq,
		"owasp_top10": {"tested": true},
		"remediation": {"tracked": true},
		"qualified_personnel": true,
	}},
}}

test_web_app_test_twelve_months_passes if r6.web_app_pen_testing with input as _webapp(12)

test_web_app_test_zero_or_negative_fails if {
	every bad in [0, -1] {
		not r6.web_app_pen_testing with input as _webapp(bad)
	}
}
