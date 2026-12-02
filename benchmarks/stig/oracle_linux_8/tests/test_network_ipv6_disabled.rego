package stig.oracle_linux_8.network_ipv6_disabled_test

import rego.v1

import data.stig.oracle_linux_8.network

# An all-pass input on which the two IPv6 sysctl rules are Not_Applicable because IPv6 is disabled on the system
# (input.ipv6_disabled == true) and the IPv6 sysctls are not collected. On the green fixture both sysctls are 0,
# so input.ipv6_disabled decides nothing there; here it is the fact the verdict rests on, and only the boolean
# true makes the rules Not_Applicable (issue #301).

ipv6_disabled_fixture := json.patch(data.stig.oracle_linux_8.network_rules_test.green_fixture, [
	{"op": "replace", "path": "/ipv6_disabled", "value": true},
	{"op": "remove", "path": "/kernel_params/net.ipv6.conf.all.accept_redirects"},
	{"op": "remove", "path": "/kernel_params/net.ipv6.conf.all.accept_source_route"},
])

test_ipv6_disabled_fixture_is_compliant if {
	network.compliant with input as ipv6_disabled_fixture
	network.status_ol08_00_040280 == "Not_Applicable" with input as ipv6_disabled_fixture
	network.status_ol08_00_040240 == "Not_Applicable" with input as ipv6_disabled_fixture
}

test_ipv6_disabled_must_be_boolean_true if {
	every bad in [false, "true", "false", "no", 1, null] {
		inp := json.patch(ipv6_disabled_fixture, [{"op": "replace", "path": "/ipv6_disabled", "value": bad}])
		network.status_ol08_00_040280 == "Open" with input as inp
		network.status_ol08_00_040240 == "Open" with input as inp
		not network.compliant with input as inp
	}
	absent := json.patch(ipv6_disabled_fixture, [{"op": "remove", "path": "/ipv6_disabled"}])
	network.status_ol08_00_040280 == "Open" with input as absent
	network.status_ol08_00_040240 == "Open" with input as absent
	not network.compliant with input as absent
	d := network.detail_ol08_00_040280 with input as absent
	d == "OL08-00-040280: evidence missing — kernel_params.net.ipv6.conf.all.accept_redirects not collected"
}
