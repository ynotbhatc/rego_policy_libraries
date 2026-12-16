package cis_nginx_1_20_bad_input_test

import rego.v1

import data.cis_nginx_1_20 as b

# Bad-input backlog (issue #301): a port and a status code are numbers and a server block's yes/no facts are
# booleans. A value of another type is a finding under the recommendation that reads it, never a pass.

green := data.cis_nginx_1_20_test.green

set(ptr, v) := json.patch(green, [{"op": "replace", "path": ptr, "value": v}])

test_green_is_compliant if {
	b.compliant with input as green
}

test_listen_port_must_be_a_number if {
	vs := b.violations with input as set("/nginx/listen_ports/0", "80")
	"2.4.1: evidence invalid — nginx.listen_ports[0] is not a number (got string)" in vs
	"2.4.1: checked condition — NGINX only listens for network connections on authorized ports" in vs
	every v in ["443", true, null] {
		not b.compliant with input as set("/nginx/listen_ports/1", v)
	}
}

test_authorized_ports_are_numbers if {
	inp := json.patch(green, [{"op": "add", "path": "/nginx/authorized_ports", "value": ["80", "443"]}])
	"2.4.1: checked condition — NGINX only listens for network connections on authorized ports" in b.violations with input as inp
	ok := json.patch(green, [{"op": "add", "path": "/nginx/authorized_ports", "value": [80, 443]}])
	b.compliant with input as ok
}

test_default_server_return_code_must_be_a_number if {
	vs := b.violations with input as set("/nginx/default_server/return_code", "444")
	"2.4.2: evidence invalid — nginx.default_server.return_code is not a number (got string)" in vs
	not b.compliant with input as set("/nginx/default_server/return_code", true)
	not b.compliant with input as set("/nginx/default_server/return_code", null)
	not b.compliant with input as json.patch(green, [{"op": "remove", "path": "/nginx/default_server/return_code"}])
}

# 4.1.1 is met by ssl or by a redirect to HTTPS; the fixture's second server redirects. A badly typed flag is
# reported even when the other one decides.
test_server_flags_must_be_booleans if {
	every v in ["true", "false", "no", 1] {
		vs := b.violations with input as set("/nginx/servers/1/ssl", v)
		sprintf("4.1.1: evidence invalid — nginx.servers[1].ssl is not a boolean (got %s)", [type_name(v)]) in vs
	}
	"4.1.1: evidence invalid — nginx.servers[1].redirects_to_https is not a boolean (got string)" in b.violations with input as set("/nginx/servers/1/redirects_to_https", "true")
	"4.1.1: evidence invalid — nginx.servers[0].ssl is not a boolean (got string)" in b.violations with input as set("/nginx/servers/0/ssl", "true")
	"4.1.1: evidence invalid — nginx.servers[0] is not an object (got string)" in b.violations with input as set("/nginx/servers/0", "x")

	# either flag as the boolean true still passes, with the other absent
	b.compliant with input as json.patch(green, [{"op": "remove", "path": "/nginx/servers/1/ssl"}])
}
