package cra.retention_support_period_test

import rego.v1

# Validation 2026-12-25: Art.13(13), 18(3)(a) and 19(6) keep documentation "for at least 10 years ... or for the
# support period, whichever is longer". The three checks read a number of years and the support period.

_td(years, support) := {"technical_documentation": {"retention": {"years": years, "support_period_years": support}}}

_td_hits(inp) := [v | some v in data.cra.technical_documentation.violation with input as inp; startswith(v, "CRA Art.13(13): Technical documentation not kept")]

test_ten_years_with_a_five_year_support_period_passes if count(_td_hits(_td(10, 5))) == 0

test_ten_years_with_a_twelve_year_support_period_fails if count(_td_hits(_td(10, 12))) == 1

test_twelve_years_with_a_twelve_year_support_period_passes if count(_td_hits(_td(12, 12))) == 0

test_nine_years_fails if count(_td_hits(_td(9, 3))) == 1

test_missing_years_is_evidence_missing if {
	some v in _td_hits({"technical_documentation": {"retention": {"support_period_years": 5}}})
	contains(v, "evidence missing: technical_documentation.retention.years not collected")
}

test_string_years_is_evidence_invalid if {
	some v in _td_hits(_td("10", 5))
	contains(v, "evidence invalid: technical_documentation.retention.years is not a number")
}

_ar(years, support) := {"authorised_representative": {"appointed": true, "tasks": {"retention_years": years, "support_period_years": support}}}

_ar_hits(inp) := [v | some v in data.cra.authorised_representative.violation with input as inp; startswith(v, "CRA Art.18(3)(a): Authorised representative does not keep")]

test_ar_longer_support_period_governs if {
	count(_ar_hits(_ar(10, 15))) == 1
	count(_ar_hits(_ar(15, 15))) == 0
}

_imp(years, support) := {"importer": {"cooperation": {"declaration_retention_years": years, "support_period_years": support}}}

_imp_hits(inp) := [v | some v in data.cra.importer_obligations.violation with input as inp; startswith(v, "CRA Art.19(6)")]

test_importer_longer_support_period_governs if {
	count(_imp_hits(_imp(10, 11))) == 1
	count(_imp_hits(_imp(11, 11))) == 0
	count(_imp_hits(_imp(10, 4))) == 0
}
