package cis.oracle_19c_unreadable_rows_test

import rego.v1

# rows that cannot be read do not show that no row is a finding
test_unreadable_rows_are_not_a_pass if {
	every v in [null, "unreadable", [null], [{}]] {
		not data.cis.oracle_19c.oracle_not_root with input as {"oracle": {"processes": v}}
		not data.cis.oracle_19c.default_accounts_secured with input as {"oracle": {"default_accounts": v}}
	}
	data.cis.oracle_19c.oracle_not_root with input as {"oracle": {"processes": [{"user": "oracle"}]}}
}
