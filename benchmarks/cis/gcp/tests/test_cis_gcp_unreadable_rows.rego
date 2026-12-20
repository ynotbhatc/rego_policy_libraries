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

test_unreadable_fields_are_findings if {
	every c in _cases {
		every bad in c[1] {
			r := _report with input as _replace(c[0], bad)
			not r.compliant
			_cites(r, c[2])
		}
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
		r := _report with input as _replace(sprintf("%s/0", [list]), "unreadable")
		_cites(r, id)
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
		r := _report with input as json.patch(_green, [{"op": "remove", "path": path}])
		_cites(r, id)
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
		r := _report with input as object.union(_green, {"firewall_rules": [{"name": "r", "sourceRanges": ranges, "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}]}]})
		_open(r)
	}
	networks := [{"value": "0.0.0.0/1"}, {"value": "128.0.0.0/1"}]
	sql := _report with input as json.patch(_green, [{"op": "add", "path": "sql_instances/0/settings/ipConfiguration/authorizedNetworks", "value": networks}])
	some v in sql.violations
	startswith(v, "CIS GCP 6.5: ")
}

_metadata(key, value) := json.patch(_green, [{"op": "add", "path": "compute_instances/0/metadata/items/-", "value": {"key": key, "value": value}}])

# the guest agent and the serial console read more spellings than true and false
test_metadata_switches_in_every_spelling if {
	every key, values in {"serial-port-enable": ["TRUE", "1", "yes", "Y", "t", "on", ""], "enable-oslogin": ["FALSE", "0", "no", "F", "off", ""]} {
		every value in values {
			r := _report with input as _metadata(key, value)
			not r.compliant
		}
	}
	every key, values in {"serial-port-enable": ["FALSE", "0", "No"], "enable-oslogin": ["TRUE", "1"]} {
		every value in values {
			r := _report with input as _metadata(key, value)
			r.compliant
		}
	}
}
