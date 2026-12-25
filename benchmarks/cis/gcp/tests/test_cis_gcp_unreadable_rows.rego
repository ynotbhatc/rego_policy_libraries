# METADATA
# title: "Test - CIS GCP: rows and nested lists that cannot be read are findings"
# custom:
#   class: test
package cis_gcp.unreadable_rows_test

import rego.v1

_green := data.cis_gcp_foundations_test.good

_report := data.cis_gcp.main.compliance_report

_cites(r, id) if {
	some v in r.violations
	startswith(v, sprintf("CIS GCP %s: evidence ", [id]))
}

_replace(path, value) := json.patch(_green, [{"op": "replace", "path": path, "value": value}])

# [path, values that cannot be read there, a recommendation that reads it]
_cases := [
	["iam_policy/bindings/0/role", [null, ""], "1.6"],
	["iam_policy/bindings/1/members", [null, "user:a@example.com", [null], [""]], "1.9"],
	["iam_policy/bindings/0", [null, "x", {}], "1.12"],
	["firewall_rules/0/allowed", [null, "tcp", {}, [null], ["tcp"], [{}]], "3.6"],
	["firewall_rules/0/allowed/0/ports", [null, "22", {"from": 22}, [null], ["ssh"]], "3.7"],
	["dns_managed_zones/0/dnssecConfig", [null, "on", [{"state": "off"}]], "3.3"],
	["dns_managed_zones/0/dnssecConfig/state", [null, ""], "3.3"],
	["compute_instances/0/networkInterfaces", [null, "nic0", {}, [null]], "4.9"],
	["sql_instances/0/databaseVersion", [null, "", "unreadable"], "6.1.2"],
]

# read at the evidence rules (the report carries them, see the next test): one report per value would be slow
_not_evidence(id) if {
	some found in data.cis_gcp_foundations._unread
	found[0] == id
}

_not_evidence(id) if {
	some found in data.cis_gcp_foundations.missing_evidence
	found[0] == id
}

test_unreadable_fields_are_findings if {
	every c in _cases {
		every bad in c[1] {
			_not_evidence(c[2]) with input as _replace(c[0], bad)
		}
	}
}

test_the_report_carries_the_evidence_findings if {
	r := _report with input as json.patch(_green, [{"op": "replace", "path": c[0], "value": c[1][0]} |
		some c in _cases
		c[0] in {"iam_policy/bindings/0/role", "iam_policy/bindings/1/members", "firewall_rules/0/allowed", "dns_managed_zones/0/dnssecConfig", "compute_instances/0/networkInterfaces", "sql_instances/0/databaseVersion"}
	])
	every id in ["1.6", "1.9", "3.6", "3.3", "4.9", "6.1.2"] {
		_cites(r, id)
	}
}

# every inventory but enabled_services lists resource objects: a text has no field to judge
test_text_row_is_a_finding if {
	lists := {
		"service_accounts": "1.5", "kms_keys": "1.10", "vpc_networks": "3.1", "backend_services": "2.17",
		"dns_managed_zones": "3.4", "firewall_rules": "3.6", "subnetworks": "3.10", "compute_instances": "4.1",
		"compute_disks": "4.7", "sql_instances": "6.5", "bigquery_datasets": "7.1", "bigquery_tables": "7.2",
		"dataproc_clusters": "8.1",
	}
	every list, id in lists {
		_not_evidence(id) with input as _replace(sprintf("%s/0", [list]), "unreadable")
	}
	r := _report with input as object.union(_green, {"api_keys": ["unreadable"]})
	_cites(r, "1.13")
}

test_fields_the_api_always_returns_are_required if {
	fields := {
		"iam_policy/bindings/0/role": "1.6", "iam_policy/bindings/1/members": "1.7", "firewall_rules/0/allowed": "3.6",
		"compute_instances/0/networkInterfaces": "4.9", "sql_instances/0/databaseVersion": "6.3.1",
	}
	every path, id in fields {
		_not_evidence(id) with input as json.patch(_green, [{"op": "remove", "path": path}])
	}
}

_rule(allowed) := object.union(_green, {"firewall_rules": [{"name": "r", "direction": "INGRESS", "sourceRanges": ["0.0.0.0/0"], "allowed": allowed}]})

_open(r) if {
	some v in r.violations
	startswith(v, "CIS GCP 3.6: firewall rule r allows SSH")
}

# the API sends a protocol by name or by number, and leaves ports out for every port
test_firewall_protocol_number_and_absent_ports if {
	every entry in [{"IPProtocol": "6", "ports": ["22"]}, {"IPProtocol": "tcp"}, {"IPProtocol": "all"}] {
		r := _report with input as _rule([entry])
		_open(r)
	}
	closed := _report with input as _rule([{"IPProtocol": "17"}, {"IPProtocol": "tcp", "ports": ["443", "8000-9000"]}])
	closed.compliant
}

# valid shapes the API documents: a deny rule has no allowed list, a sink without a filter exports every entry
test_documented_absent_fields_still_pass if {
	every doc in [
		object.union(_green, {"firewall_rules": [{"name": "d", "denied": [{"IPProtocol": "all"}]}]}),
		json.patch(_green, [{"op": "remove", "path": "log_sinks/0/filter"}]),
		object.union(_green, {"kms_keys": [object.union(_green.kms_keys[0], {"iam_policy": {"etag": "ACAB"}})]}),
	] {
		r := _report with input as doc
		r.compliant
	}
}

test_flag_sent_without_a_value_is_not_an_unset_flag if {
	instance := {"name": "pg", "databaseVersion": "POSTGRES_16", "settings": {"databaseFlags": [{"name": "log_error_verbosity"}]}}
	r := _report with input as object.union(_green, {"sql_instances": [instance]})
	some v in r.violations
	startswith(v, "CIS GCP 6.2.1: instance pg: flag")
}

test_ingress_rule_without_a_source_is_a_finding if {
	r := _report with input as object.union(_green, {"firewall_rules": [{"name": "r", "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}]}]})
	_cites(r, "3.6")
	tagged := _report with input as object.union(_green, {"firewall_rules": [{"name": "r", "sourceTags": ["web"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}]})
	tagged.compliant
}

test_signed_zone_without_key_specs_is_a_finding if {
	zone := {"name": "z", "visibility": "public", "dnssecConfig": {"state": "on"}}
	r := _report with input as object.union(_green, {"dns_managed_zones": [zone]})
	_cites(r, "3.4")
	_cites(r, "3.5")
}

test_ranges_that_are_the_internet_together if {
	every ranges in [["0.0.0.0/0"], ["0.0.0.0/00"], ["0.0.0.0/1", "128.0.0.0/1"], ["10.0.0.0/8", "0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/1"], ["::/0"], ["::/1", "8000::/1"], ["::ffff:0:0/96"]] {
		data.cis_gcp_foundations.open_to_internet({"name": "r", "sourceRanges": ranges, "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}, 22)
	}
	networks := [{"value": "0.0.0.0/1"}, {"value": "128.0.0.0/1"}]
	sql := _report with input as json.patch(_green, [{"op": "add", "path": "sql_instances/0/settings/ipConfiguration/authorizedNetworks", "value": networks}])
	some v in sql.violations
	startswith(v, "CIS GCP 6.5: ")
}

_metadata(key, value) := json.patch(_green, [{"op": "add", "path": "compute_instances/0/metadata/items/-", "value": {"key": key, "value": value}}])

_switch_findings := count([1 | some [id, _] in data.cis_gcp_foundations.findings; id in {"4.4", "4.5"}])

# the guest agent and the serial console read more spellings than true and false
test_metadata_switches_in_every_spelling if {
	every key, values in {"serial-port-enable": ["TRUE", "1", "yes", "Y", "t", "on", ""], "enable-oslogin": ["FALSE", "0", "no", "F", "off", ""]} {
		every value in values {
			_switch_findings > 0 with input as _metadata(key, value)
		}
	}
	every key, values in {"serial-port-enable": ["FALSE", "0", "No"], "enable-oslogin": ["TRUE", "1"]} {
		every value in values {
			_switch_findings == 0 with input as _metadata(key, value)
		}
	}
}

# an unknown word in a field that decides scope does not take the resource out of the check
test_unknown_words_stay_in_scope if {
	cases := [
		["kms_keys/0", {"name": "k", "purpose": "false", "iam_policy": {}}, "1.11"],
		["subnetworks/0", {"name": "s", "purpose": "false"}, "3.10"],
		["backend_services/0", {"name": "b", "protocol": "false"}, "2.17"],
		["service_accounts/0", {"email": "a@p.iam.gserviceaccount.com", "keys": [{"name": "k", "keyType": "false"}]}, "1.8"],
		["bigquery_tables/0", {"id": "t", "encryptionConfiguration": {"kmsKeyName": "false"}}, "7.2"],
	]
	doc := json.patch(_green, [{"op": "replace", "path": c[0], "value": c[1]} | some c in cases])
	found := {f[0] | some f in data.cis_gcp_foundations.findings} with input as doc
	unread := {f[0] | some f in data.cis_gcp_foundations._unread} with input as doc
	every c in cases {
		c[2] in (found | unread)
	}
}

test_closed_vocabularies if {
	unreadable := {
		"role": ["false", "", null], "members": [["false"], "user:a@example.com"], "email": ["false", null],
		"DNS key type": ["false"], "DNS algorithm": ["false"], "IP type": ["false"],
	}
	every type, values in unreadable {
		every v in values {
			not data.cis_gcp_foundations._readable(type, v)
		}
	}
	every role in ["roles/owner", "projects/p/roles/custom", "organizations/1/roles/custom"] {
		data.cis_gcp_foundations._readable("role", role)
	}
	data.cis_gcp_foundations._readable("members", ["allUsers", "user:a@example.com", "principalSet://iam.googleapis.com/x", "deleted:user:a@example.com?uid=1"])
}

_open_ranges := [["0.0.0.0/0"], ["0.0.0.0/1", "128.0.0.0/1"], ["::/0"], ["::/1", "8000::/1"], ["::ffff:0:0/96"]]

_companions := [["192.0.2.0/24"], ["2001:db8::/32"], ["::/1"], ["8000::/1"], ["::/3", "2000::/3"], ["::/64"], ["2000::/3", "10.0.0.0/8"], ["0.0.0.0/1"], ["::ffff:0:0/97"]]

# an open range stays open beside any other entry, before it and after it (the two families are merged apart)
test_open_range_beside_every_companion if {
	every ranges in _open_ranges {
		every other in _companions {
			data.cis_gcp_foundations._whole_space(array.concat(ranges, other))
			data.cis_gcp_foundations._whole_space(array.concat(other, ranges))
		}
	}
	not data.cis_gcp_foundations._whole_space(["0.0.0.0/1", "8000::/1"])
	not data.cis_gcp_foundations._whole_space(["128.0.0.0/1", "::/1", "2000::/3"])
	networks := [{"value": "0.0.0.0/0"}, {"value": "::/1"}]
	r := _report with input as json.patch(_green, [
		{"op": "add", "path": "firewall_rules/0/sourceRanges", "value": ["0.0.0.0/0", "::/1"]},
		{"op": "add", "path": "firewall_rules/0/allowed", "value": [{"IPProtocol": "icmp"}, {"IPProtocol": "tcp", "ports": ["22"]}]},
		{"op": "add", "path": "sql_instances/0/settings/ipConfiguration/authorizedNetworks", "value": networks},
	])
	every id in ["3.6", "6.5"] {
		some v in r.violations
		startswith(v, sprintf("CIS GCP %s: ", [id]))
	}
}

_half(name, range, network) := {"name": name, "network": network, "sourceRanges": [range, "::/1"], "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}

test_firewall_rules_add_up_on_the_same_targets if {
	same := data.cis_gcp_foundations.findings with input as {"firewall_rules": [_half("a", "0.0.0.0/1", "n"), _half("b", "128.0.0.0/1", "n"), _half("c", "10.0.0.0/8", "n")]}
	["3.6", "firewall rules a, b, c together allow tcp/22 from the internet"] in same
	apart := data.cis_gcp_foundations.findings with input as {"firewall_rules": [_half("a", "0.0.0.0/1", "n"), _half("b", "128.0.0.0/1", "m")]}
	count([1 | some f in apart; f[0] == "3.6"]) == 0
}

# a rule without targets reaches the instances of every tag
test_firewall_rule_without_targets_adds_up_with_a_tagged_one if {
	web := object.union(_half("web", "128.0.0.0/1", "n"), {"targetTags": ["web"]})
	db := object.union(_half("db", "0.0.0.0/1", "n"), {"targetTags": ["db"]})
	open := data.cis_gcp_foundations.findings with input as {"firewall_rules": [_half("all", "0.0.0.0/1", "n"), web]}
	["3.6", "firewall rules all, web together allow tcp/22 from the internet"] in open
	apart := data.cis_gcp_foundations.findings with input as {"firewall_rules": [db, web]}
	count([1 | some f in apart; f[0] == "3.6"]) == 0
}

test_words_the_api_does_not_know if {
	every type, words in {
		"protocol": ["TCP/IP", "ssh", "", 300], "key purpose": ["false", "encrypt"], "subnet purpose": ["private"], "backend protocol": ["false"],
		"special group": ["All Users"], "member": ["everyone"], "subnet mode": ["x"],
	} {
		every word in words {
			not data.cis_gcp_foundations._readable(type, word)
		}
	}
	every type, words in {"protocol": ["tcp", "TCP", "6", "58", 6, "all"], "key purpose": ["AES_WRAPPING", "MAC"], "subnet purpose": ["AGGREGATE", "PRIVATE_NAT"]} {
		every word in words {
			data.cis_gcp_foundations._readable(type, word)
		}
	}
}

test_other_purposes_are_not_rotated if {
	every purpose in ["AES_WRAPPING", "ASYMMETRIC_SIGN", "MAC"] {
		r := _report with input as json.patch(_green, [{"op": "replace", "path": "kms_keys/0", "value": {"name": "k", "purpose": purpose, "iam_policy": {"etag": "x"}}}])
		r.compliant
	}
}

test_contact_without_an_address_and_external_ipv6 if {
	every email in [false, null, "", "nobody"] {
		not data.cis_gcp_foundations._contacts_ok with input as {"essential_contacts": [{"email": email, "notificationCategorySubscriptions": ["ALL"]}]}
	}
	data.cis_gcp_foundations._contacts_ok with input as {"essential_contacts": [{"email": false}, {"email": "a@example.com", "notificationCategorySubscriptions": ["ALL"]}]}
	found := data.cis_gcp_foundations.findings with input as {"compute_instances": [{"name": "vm", "networkInterfaces": [{"name": "nic0"}, {"name": "nic1", "ipv6AccessConfigs": [{"type": "DIRECT_IPV6"}]}]}]}
	["4.9", "instance vm has an external IP address"] in found
}
