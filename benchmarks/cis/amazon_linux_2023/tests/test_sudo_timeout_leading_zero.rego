package cis_amazon_linux_2023.sudo_timeout_leading_zero_test

import rego.v1

# Review of 2026-12-16: sudo reads timestamp_timeout as a decimal number, so 015 is 15 minutes. The verdict was
# right, but the helper value sudo_timeouts held a number with a leading zero, which cannot be written as JSON:
# evaluating the rule, or the whole package, failed with "cannot parse "015" as JSON number".

_doc(value) := {"sudo": {"sudoers_content": sprintf("Defaults timestamp_timeout=%s\n", [value])}}

_not_met(doc) := {v |
	some v in data.cis_amazon_linux_2023.sudo.violations with input as doc
	startswith(v, "4.3.5: not met")
}

test_timeout_with_leading_zero_is_a_plain_number if {
	ts := data.cis_amazon_linux_2023.sudo.sudo_timeouts with input as _doc("015")
	ts == [15]
	json.marshal(ts) == "[15]"
	data.cis_amazon_linux_2023.sudo.sudo_timeout_minutes("0015") == 15
	data.cis_amazon_linux_2023.sudo.sudo_timeout_minutes("00") == 0
	data.cis_amazon_linux_2023.sudo.sudo_timeout_minutes("00.5") == 0.5
	data.cis_amazon_linux_2023.sudo.sudo_timeout_minutes("-01") == -1
}

test_timeout_015_passes_as_15_minutes if {
	count(_not_met(_doc("015"))) == 0
	count(_not_met(_doc("15"))) == 0
	count(_not_met(_doc("\"015\""))) == 0
}

# leading zeros do not make a value octal or smaller: 016 is 16 minutes and 0100 is 100
test_timeout_over_the_limit_with_leading_zero_fails if {
	count(_not_met(_doc("016"))) == 1
	count(_not_met(_doc("0100"))) == 1
	count(_not_met(_doc("015.5"))) == 1
	count(_not_met(_doc("-01"))) == 1
}
