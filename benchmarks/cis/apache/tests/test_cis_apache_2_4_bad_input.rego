package cis.apache_2_4_bad_input_test

import rego.v1

import data.cis.apache_2_4 as b

# Bad-input backlog (issue #301): the <VirtualHost> list is evidence (a list, empty when there are none), and
# is_root, is_docroot and ssl are booleans. A value of another type is a finding, never a pass.

green := data.cis.apache_2_4_test.green

set(ptr, v) := json.patch(green, [{"op": "replace", "path": ptr, "value": v}])

test_green_is_compliant if {
	b.compliant with input as green
}

test_vhosts_must_be_a_collected_list if {
	"5.9: evidence missing — apache.vhosts not collected" in b.violations with input as set("/apache/vhosts", null)
	gone := b.violations with input as json.patch(green, [{"op": "remove", "path": "/apache/vhosts"}])
	"5.9: evidence missing — apache.vhosts not collected" in gone
	"5.9: Old HTTP Protocol Versions must be Disallowed" in gone
	"5.9: evidence invalid — apache.vhosts is not a list (got string)" in b.violations with input as set("/apache/vhosts", "true")

	# a server without virtual hosts sends an empty list
	b.compliant with input as set("/apache/vhosts", [])
}

test_directory_and_vhost_flags_must_be_booleans if {
	every v in ["true", "false", "no", 1] {
		sprintf("4.1: evidence invalid — apache.directories[0].is_root is not a boolean (got %s)", [type_name(v)]) in b.violations with input as set("/apache/directories/0/is_root", v)
		sprintf("7.11: evidence invalid — apache.vhosts[0].ssl is not a boolean (got %s)", [type_name(v)]) in b.violations with input as set("/apache/vhosts/0/ssl", v)
	}
	inp := json.patch(green, [{"op": "add", "path": "/apache/directories/0/is_docroot", "value": "false"}])
	"5.2: evidence invalid — apache.directories[0].is_docroot is not a boolean (got string)" in b.violations with input as inp

	# the root block is also known by its path
	b.compliant with input as json.patch(green, [{"op": "remove", "path": "/apache/directories/0/is_root"}])
}
