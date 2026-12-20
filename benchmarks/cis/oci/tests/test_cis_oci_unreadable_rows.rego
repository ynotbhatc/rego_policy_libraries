# METADATA
# title: "Test - CIS OCI: a user's credential lists, text in place of rows, and protocol spellings"
# custom:
#   class: test
package cis_oci.main_unreadable_rows_test

import rego.v1

import data.cis_oci.main
import data.cis_oci.main_test.green

_report(op, path, value) := r if {
	r := main.compliance_report with input as json.patch(green, [{"op": op, "path": path, "value": value}])
}

_cites(r, id) if {
	some v in r.violations
	startswith(v, sprintf("%s: ", [id]))
}

# regrade H6: a user whose credential lists were not collected passed 1.8 to 1.11 (and 1.12 and 1.17)
test_credential_lists_must_be_collected if {
	ids := {"api_keys": {"1.8", "1.12", "1.17"}, "customer_secret_keys": {"1.9"}, "auth_tokens": {"1.10"}, "db_passwords": {"1.11"}}
	every field, want in ids {
		path := ["oci", "iam", "users", 0, field]
		every r in [_report("remove", path, null), _report("replace", path, null), _report("replace", path, "none")] {
			not r.compliant
			every id in want {
				_cites(r, id)
			}
		}
	}
}

test_user_with_empty_credential_lists_is_valid if {
	r := _report("replace", ["oci", "iam", "users", 0, "api_keys"], [])
	r.compliant
}

# a text where a row of a list belongs has no fields to judge
test_text_row_is_a_finding if {
	paths := [
		["iam", "users"], ["iam", "policies"], ["iam", "dynamic_groups"], ["iam", "compartments"],
		["network", "security_lists"], ["network", "security_groups"], ["network", "subnets"], ["integration_instances"],
		["analytics_instances"], ["autonomous_databases"], ["compute", "instances"], ["kms", "keys"],
	]
	every path in paths {
		not _report("replace", array.concat(array.concat(["oci"], path), [0]), "unreadable").compliant
	}
}

test_blank_policy_statement_is_a_finding if {
	_cites(_report("replace", ["oci", "iam", "policies", 0, "statements", 0], " "), "1.2")
}

# a finding that names a user must not disappear with the name
test_finding_survives_a_missing_user_name if {
	user := object.union(json.remove(green.oci.iam.users[0], ["name"]), {"mfa_enabled": false})
	_cites(_report("replace", ["oci", "iam", "users", 0], user), "1.7")
}

# regrade L13: protocol ALL and Tcp opened the port unseen
test_protocol_spellings if {
	rule := {"source": "0.0.0.0/0", "port_min": 22, "port_max": 22}
	every protocol in ["all", "ALL", "6", "tcp", "Tcp"] {
		_cites(_report("add", ["oci", "network", "security_lists", 1, "ingress", 0], object.union(rule, {"protocol": protocol})), "2.1")
		_cites(_report("add", ["oci", "network", "security_groups", 0, "ingress", 0], object.union(rule, {"protocol": protocol})), "2.3")
	}
	every protocol in ["1", "17", "47", "UDP", "icmp"] {
		_report("add", ["oci", "network", "security_lists", 1, "ingress", 0], object.union(rule, {"protocol": protocol})).compliant
	}
	every protocol in ["", "999", "any protocol", 6, null] {
		_cites(_report("add", ["oci", "network", "security_lists", 1, "ingress", 0], object.union(rule, {"protocol": protocol})), "2.1")
	}
}

test_unknown_network_access_is_a_finding if {
	every list, id in {"integration_instances": "2.6", "analytics_instances": "2.7", "autonomous_databases": "2.8"} {
		_cites(_report("replace", ["oci", list, 0, "network_access"], "Public"), id)
	}
}

test_key_id_must_be_text if {
	_cites(_report("replace", ["oci", "block_storage", "volumes", 0, "kms_key_id"], true), "5.2.1")
}

test_sources_that_are_the_internet_together if {
	rule := {"protocol": "6", "port_min": 22, "port_max": 22}
	every sources in [["0.0.0.0/0"], ["0.0.0.0/00"], ["0.0.0.0/1", "128.0.0.0/1"], ["10.0.0.0/8", "0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/1"], ["::/0"], ["::/1", "8000::/1"], ["::ffff:0:0/96"]] {
		rules := [object.union(rule, {"source": s}) | some s in sources]
		_cites(_report("replace", ["oci", "network", "security_lists", 1, "ingress"], rules), "2.1")
		_cites(_report("replace", ["oci", "network", "security_groups", 0, "ingress"], rules), "2.3")
	}
}

_ssh_from(sources) := [{"protocol": "6", "port_min": 22, "port_max": 22, "source": s} | some s in sources]

# an open rule is found among valid rules of every kind, before and after them
test_open_rule_among_good_rules if {
	good := [
		{"source": "::/1", "protocol": "6", "port_min": 22, "port_max": 22}, {"source": "10.0.0.0/8", "protocol": "all"},
		{"source": "all-phx-services-in-oracle-services-network", "protocol": "6", "port_min": 22, "port_max": 22},
		{"source": "ocid1.networksecuritygroup.oc1.phx.aaaa", "protocol": "all"}, {"source": "0.0.0.0/0", "protocol": "1"},
		{"source": "0.0.0.0/0", "protocol": "6", "port_min": 443, "port_max": 443},
	]
	every open in [["0.0.0.0/0"], ["0.0.0.0/1", "128.0.0.0/1"], ["::/0"]] {
		_cites(_report("replace", ["oci", "network", "security_lists", 1, "ingress"], array.concat(_ssh_from(open), good)), "2.1")
		_cites(_report("replace", ["oci", "network", "security_groups", 0, "ingress"], array.concat(good, _ssh_from(open))), "2.3")
	}
	_report("replace", ["oci", "network", "security_lists", 1, "ingress"], good).compliant
}

test_source_that_is_not_a_source if {
	every source in ["any", "Internet", "0.0.0.0", " 0.0.0.0/0 ", "0.0.0.0/00", "*", "all"] {
		_cites(_report("replace", ["oci", "network", "security_lists", 1, "ingress"], _ssh_from([source])), "2.1")
	}
}
