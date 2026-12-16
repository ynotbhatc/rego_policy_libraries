package cra.manufacturer_obligations_numeric_guards_test

import rego.v1

test_non_number_support_years_is_evidence_missing if {
	every v in ["1", null, "x"] {
		msgs := data.cra.manufacturer_obligations.violation with input as {"manufacturer": {"support_period": {"declared": true, "years": v}}}
		"CRA Art.13(8): evidence missing — support_period.years is not a number; the declared support period cannot be verified" in msgs
		not data.cra.manufacturer_obligations.compliant with input as {"manufacturer": {"support_period": {"declared": true, "years": v}}}
	}
}

test_numeric_support_years_below_minimum if {
	msgs := data.cra.manufacturer_obligations.violation with input as {"manufacturer": {"support_period": {"declared": true, "years": 3}}}
	"CRA Art.13(8): Declared support period (3 years) is below the 5-year minimum and no shorter expected-use time applies" in msgs
	not "CRA Art.13(8): evidence missing — support_period.years is not a number; the declared support period cannot be verified" in msgs
}

test_numeric_support_years_at_minimum if {
	msgs := data.cra.manufacturer_obligations.violation with input as {"manufacturer": {"support_period": {"declared": true, "years": 5}}}
	every m in msgs {
		not startswith(m, "CRA Art.13(8): Declared support period")
		not startswith(m, "CRA Art.13(8): evidence missing")
		not startswith(m, "CRA Art.13(8): Manufacturer has not declared")
	}
}

# Art.13(8), third subparagraph: where the product is expected to be in use for less than five years, the support
# period corresponds to the expected use time. Until 2026-12-16 a 3-year support period for a product with a
# 3-year expected use time was a violation.
_sp(years, use) := {"manufacturer": {"support_period": {"declared": true, "years": years, "expected_use_years": use}}}

_sp_msgs(v) := {m |
	some m in v
	some p in ["CRA Art.13(8): Declared support period", "CRA Art.13(8): evidence"]
	startswith(m, p)
}

test_support_period_equal_to_shorter_expected_use_passes if {
	msgs := data.cra.manufacturer_obligations.violation with input as _sp(3, 3)
	count(_sp_msgs(msgs)) == 0
}

test_support_period_below_shorter_expected_use_fails if {
	msgs := data.cra.manufacturer_obligations.violation with input as _sp(2, 3)
	"CRA Art.13(8): Declared support period (2 years) is shorter than the product's expected use time (3 years)" in msgs
}

test_expected_use_of_five_or_more_keeps_the_floor if {
	msgs := data.cra.manufacturer_obligations.violation with input as _sp(3, 8)
	"CRA Art.13(8): Declared support period (3 years) is below the 5-year minimum and no shorter expected-use time applies" in msgs
}

# Bad input never shortens the floor: missing, null, a string, 0 and a negative number.
test_bad_expected_use_does_not_shorten_the_floor if {
	floor := "CRA Art.13(8): Declared support period (3 years) is below the 5-year minimum and no shorter expected-use time applies"
	floor in data.cra.manufacturer_obligations.violation with input as {"manufacturer": {"support_period": {"declared": true, "years": 3}}}
	every bad in [null, "3", true, 0, -1] {
		msgs := data.cra.manufacturer_obligations.violation with input as _sp(3, bad)
		floor in msgs
		some m in msgs
		startswith(m, "CRA Art.13(8): evidence invalid: manufacturer.support_period.expected_use_years")
	}
}

# Owner decision 2026-12-16: a product security role and a documented Article 14 reporting process have no
# provision behind them. They were violations (citing "CRA Art.13" and "CRA Art.14"); they are good practice now.
test_psirt_role_and_reporting_process_are_good_practice if {
	r := data.cra.manufacturer_obligations.compliance_report with input as {"manufacturer": {
		"governance": {"product_security_role_assigned": false},
		"reporting": {"process_to_enisa_documented": false},
	}}
	r.good_practice_count == 2
	r.good_practice_met == false
	r.controls_evaluated == 12
	r.good_practice_evaluated == 2
	every g in r.good_practice {
		startswith(g, "Good practice (not a requirement of the regulation): ")
		not contains(g, "Art.")
	}
	every v in r.violations {
		not contains(v, "PSIRT")
		not contains(v, "Process for reporting")
	}
}

test_psirt_role_and_reporting_process_followed if {
	r := data.cra.manufacturer_obligations.compliance_report with input as {"manufacturer": {
		"governance": {"product_security_role_assigned": true},
		"reporting": {"process_to_enisa_documented": true},
	}}
	r.good_practice_count == 0
	r.good_practice_met == true
}
