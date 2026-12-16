package cis.server.mysql_test

import rego.v1

# Generated smoke test for benchmarks/cis/web_servers/mysql/mysql_security.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_mysql_security_loads_on_empty_input if {
	m := data.cis.server.mysql with input as {}
	is_object(m)
}

test_mysql_security_fail_closed_on_empty_input if {
	data.cis.server.mysql.mysql_server_compliance.overall_compliant == false with input as {}
	data.cis.server.mysql.mysql_server_compliant == false with input as {}
}
