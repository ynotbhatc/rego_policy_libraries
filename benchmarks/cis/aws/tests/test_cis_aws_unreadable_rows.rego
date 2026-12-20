# METADATA
# title: "Test - CIS AWS: rows, nested entries and IAM documents that cannot be read are findings"
# custom:
#   class: test
package cis_aws.unreadable_rows_test

import rego.v1

import data.cis_aws as b
import data.cis_aws.v7_controls_test.green

_statement := {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}

_trust := {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"Service": "ec2.amazonaws.com"}}

# type of evidence: values that cannot be read as it
_unreadable := {
	"record": [null, "x", {}, [], {"RegionName": null}],
	"text": [null, "", " ", 1, {}],
	"flag": [null, "yes", 1],
	"identity policy": [
		{}, {"Statement": null}, {"Statement": "x"}, {"Statement": []}, {"Statement": [null]}, {"Statement": ["x"]}, {"Statement": [{}]},
		{"Statement": object.union(_statement, {"Action": null})}, {"Statement": object.union(_statement, {"Action": "unreadable"})},
		{"Statement": object.union(_statement, {"Action": [""]})}, {"Statement": object.union(_statement, {"Effect": "x"})},
		{"Statement": json.remove(_statement, ["Action"])}, {"Statement": object.union(_statement, {"Resource": [null]})},
	],
	"trust policy": [
		{"Statement": object.union(_trust, {"Principal": null})}, {"Statement": object.union(_trust, {"Principal": "x"})},
		{"Statement": json.remove(_trust, ["Principal"])}, {"Statement": object.union(_trust, {"Principal": [{"Service": "x"}]})},
		{"Statement": object.union(json.remove(_trust, ["Principal"]), {"Principal": {}})},
		{"Statement": object.union(_trust, {"Principal": {"Service": null}})},
	],
	"routes": [null, "x", {}, [], [null], [{}], [{"GatewayId": "igw-1"}], [{"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": null}]],
	"advanced selectors": [null, [null], [{"FieldSelectors": [null]}], [{"FieldSelectors": [{"Field": ""}]}]],
	"IPv4 ranges": [null, "0.0.0.0/0", ["0.0.0.0/0"], [null]],
	"IPv6 ranges": [null, "::/0", ["::/0"], [null]],
	"address range": [null, "anywhere"],
	"allow or deny": [null, "permit"],
	"protocol": [null, "", "ssh", 6],
}

test_unreadable_values if {
	every type, values in _unreadable {
		every v in values {
			not b.readable(type, v)
		}
	}
}

# valid shapes of the AWS documentation: one statement as an object, one action or principal as a text, "*",
# NotAction, a document as JSON text
test_documented_values_are_readable if {
	b.readable("identity policy", {"Statement": _statement})
	b.readable("identity policy", json.marshal({"Statement": [_statement]}))
	b.readable("identity policy", {"Statement": [{"Effect": "Deny", "NotAction": ["iam:*"], "NotResource": ["arn:aws:s3:::x"]}]})
	b.readable("identity policy", {"Statement": [{"Effect": "Allow", "Action": ["*"], "Resource": "*"}]})
	b.readable("trust policy", {"Statement": object.union(_trust, {"Principal": "*"})})
	b.readable("trust policy", {"Statement": object.union(_trust, {"Principal": {"AWS": ["arn:aws:iam::1:root"]}})})
	b.readable("routes", [{"DestinationPrefixListId": "pl-1", "GatewayId": "vpce-1", "State": "active"}])
	b.readable("IPv4 ranges", [])
}

# one damaged account: every entry of the table is reported under its recommendation, by its path
_damage := [
	["regions/0", null, "2.18", "regions[0]"],
	["credential_report/0/mfa_active", null, "2.10", "credential_report[0].mfa_active"],
	["iam_policies/0/DefaultVersionDocument/Statement/0/Action", [""], "2.14", "iam_policies[0].DefaultVersionDocument"],
	["iam_roles/0", "x", "7.1.5", "iam_roles[0]"],
	["iam_roles/1/AssumeRolePolicyDocument/Statement/0/Principal", null, "7.1.5", "iam_roles[1].AssumeRolePolicyDocument"],
	["bedrock_resource_types_in_use/0", "", "7.4.1", "bedrock_resource_types_in_use[0]"],
	["bedrock_modalities_in_use/0", {}, "7.4.2", "bedrock_modalities_in_use[0]"],
	["security_groups/0/IpPermissions/0/IpRanges", null, "6.3", "security_groups[0].IpPermissions[0].IpRanges"],
	["security_groups/0/IpPermissions/0/Ipv6Ranges", null, "6.4", "security_groups[0].IpPermissions[0].Ipv6Ranges"],
	["network_acls/0/Entries/0/CidrBlock", null, "6.2", "network_acls[0].Entries[0].CidrBlock"],
	["network_acls/0/Entries/0/PortRange", null, "6.2", "network_acls[0].Entries[0].PortRange"],
	["route_tables/0/Routes/0", null, "7.5.2", "route_tables[0].Routes"],
	["bedrock_endpoint_requirements/0", null, "7.5.1", "bedrock_endpoint_requirements[0]"],
	["ec2_instances/0", "x", "6.7", "ec2_instances[0]"],
	["iam_server_certificates/0", "x", "2.17", "iam_server_certificates[0]"],
	["rds_instances/0", null, "3.2.1", "rds_instances[0]"],
	["efs_file_systems/0", null, "3.3.1", "efs_file_systems[0]"],
	["cloudtrail_trails/0/event_selectors/AdvancedEventSelectors/0/FieldSelectors/1", null, "4.8", "cloudtrail_trails[0].event_selectors.AdvancedEventSelectors"],
]

_names(vs, id, label) if {
	some v in vs
	startswith(v, sprintf("%s: ", [id]))
	contains(v, "evidence")
	contains(v, sprintf("input.%s ", [label]))
}

test_every_damaged_path_is_reported if {
	vs := b.violations with input as json.patch(green, [{"op": "replace", "path": d[0], "value": d[1]} | some d in _damage])
	every d in _damage {
		_names(vs, d[2], d[3])
	}
}

test_fields_the_api_always_sends_are_required if {
	absent := {
		"credential_report/0/mfa_active": ["2.10", "credential_report[0].mfa_active"],
		"network_acls/0/Entries/0/CidrBlock": ["6.2", "network_acls[0].Entries[0].CidrBlock"],
		"network_acls/0/Entries/0/PortRange": ["6.2", "network_acls[0].Entries[0].PortRange"],
		"route_tables/0/Routes": ["7.5.2", "route_tables[0].Routes"],
	}
	vs := b.violations with input as json.patch(green, [{"op": "remove", "path": p} | some p, _ in absent])
	every _, want in absent {
		_names(vs, want[0], want[1])
	}
}

# an IPv6 entry has no CidrBlock and a protocol -1 entry no PortRange
test_ipv6_acl_entry_is_readable if {
	entry := {"RuleNumber": 101, "Protocol": "-1", "RuleAction": "deny", "Egress": false, "Ipv6CidrBlock": "::/0"}
	vs := b.violations with input as json.patch(green, [{"op": "add", "path": "network_acls/0/Entries/-", "value": entry}])
	count([v | some v in vs; startswith(v, "6.2:")]) == 0
}

# regrade M4: [""] passed as a role, and a text as a list
test_lists_that_name_nothing if {
	every roles in [null, "x", [""], [null], {"RoleName": "x"}, [{"RoleName": ""}]] {
		not b.names_a_role(roles)
	}
	every subnets in [null, "subnet-1", [], [""], {"a": "subnet-1"}] {
		not b.job_vpc_ok({"vpcConfig": {"subnetIds": subnets, "securityGroupIds": ["sg-1"]}})
		not b.model_vpc_ok({"VpcConfig": {"Subnets": ["subnet-1"], "SecurityGroupIds": subnets}})
	}
	vs := b.violations with input as json.patch(green, [{"op": "replace", "path": "support_policy_entities/PolicyRoles", "value": [""]}])
	some v in vs
	startswith(v, "2.15:")
}

# "open to the world" is judged on the parsed ranges, and on all of them together
test_whole_address_space if {
	every ranges in [["0.0.0.0/0"], ["0.0.0.0/00"], ["0.0.0.0/1", "128.0.0.0/1"], ["10.0.0.0/8", "0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/1"], ["::/0"], ["::/1", "8000::/1"], ["::ffff:0:0/96"]] {
		b.whole_space(ranges)
	}
	every ranges in [[], ["10.0.0.0/8", "172.16.0.0/12"], ["0.0.0.0/1"], ["2000::/3"], ["::1/128"], ["x", null], "0.0.0.0/0"] {
		not b.whole_space(ranges)
	}
}

_halves(field) := [{field: "0.0.0.0/1"}, {field: "128.0.0.0/1"}]

test_two_halves_are_the_internet if {
	entry := {"Protocol": "6", "RuleAction": "allow", "Egress": false, "PortRange": {"From": 22, "To": 22}}
	vs := b.violations with input as json.patch(green, [
		{"op": "add", "path": "security_groups/0/IpPermissions/-", "value": {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": _halves("CidrIp"), "Ipv6Ranges": [{"CidrIpv6": "::/00"}]}},
		{"op": "add", "path": "network_acls/0/Entries/-", "value": object.union(entry, {"RuleNumber": 10, "CidrBlock": "0.0.0.0/1"})},
		{"op": "add", "path": "network_acls/0/Entries/-", "value": object.union(entry, {"RuleNumber": 11, "CidrBlock": "128.0.0.0/1"})},
		{"op": "add", "path": "route_tables/0/Routes/-", "value": {"DestinationCidrBlock": "0.0.0.0/1", "GatewayId": "igw-1"}},
		{"op": "add", "path": "route_tables/0/Routes/-", "value": {"DestinationCidrBlock": "128.0.0.0/1", "NatGatewayId": "nat-1"}},
	])
	"6.2: No network ACL opens administration ports to the internet — network ACL acl-1 allows 0.0.0.0/0 to port 22 (rules [10, 11, 100])" in vs
	every id in ["6.3", "6.4", "7.5.2"] {
		some v in vs
		startswith(v, sprintf("%s: ", [id]))
	}
}

_open_ranges := [["0.0.0.0/0"], ["0.0.0.0/1", "128.0.0.0/1"], ["::/0"], ["::/1", "8000::/1"], ["::ffff:0:0/96"]]

_companions := [["192.0.2.0/24"], ["2001:db8::/32"], ["::/1"], ["8000::/1"], ["::/3", "2000::/3"], ["::/64"], ["2000::/3", "10.0.0.0/8"], ["0.0.0.0/1"], ["::ffff:0:0/97"]]

# an open range stays open beside any other entry, before it and after it (the two families are merged apart)
test_open_range_beside_every_companion if {
	every ranges in _open_ranges {
		every other in _companions {
			b.whole_space(array.concat(ranges, other))
			b.whole_space(array.concat(other, ranges))
		}
	}
	not b.whole_space(["0.0.0.0/1", "8000::/1"])
}

_acl(entries) := {"Entries": [object.union({"Egress": false, "Protocol": "6", "PortRange": {"From": 0, "To": 65535}}, e) | some e in entries]}

test_network_acl_judges_what_the_denies_leave if {
	halves := [{"RuleNumber": 20, "RuleAction": "allow", "CidrBlock": "0.0.0.0/1"}, {"RuleNumber": 21, "RuleAction": "allow", "CidrBlock": "128.0.0.0/1"}]
	b.nacl_exposed(_acl(halves), 22) == {20, 21}
	b.nacl_exposed(_acl(array.concat([{"RuleNumber": 10, "RuleAction": "deny", "CidrBlock": "128.0.0.0/1"}], halves)), 22) == set()
	b.nacl_exposed(_acl(array.concat([{"RuleNumber": 30, "RuleAction": "deny", "CidrBlock": "128.0.0.0/1"}], halves)), 22) == {20, 21}
	b.nacl_exposed(_acl(array.concat([{"RuleNumber": 10, "RuleAction": "deny", "CidrBlock": "10.0.0.0/8"}], halves)), 22) == {20, 21}
	whole := [{"RuleNumber": 20, "RuleAction": "allow", "CidrBlock": "0.0.0.0/0"}]
	denies := [{"RuleNumber": 1, "RuleAction": "deny", "CidrBlock": "0.0.0.0/1"}, {"RuleNumber": 2, "RuleAction": "deny", "CidrBlock": "128.0.0.0/1"}]
	b.nacl_exposed(_acl(array.concat(denies, whole)), 22) == set()
	b.nacl_exposed(_acl(array.concat([denies[0]], whole)), 22) == {20}
}

_perm(range, v6, from) := {"IpProtocol": "tcp", "FromPort": from, "ToPort": 22, "IpRanges": [{"CidrIp": range}], "Ipv6Ranges": v6}

# two permissions with different port ranges, each half of the address space
test_permissions_of_a_group_add_up if {
	group := {"GroupId": "sg-9", "GroupName": "g", "IpPermissionsEgress": [], "IpPermissions": [_perm("0.0.0.0/1", [{"CidrIpv6": "::/1"}], 22), _perm("128.0.0.0/1", [{"CidrIpv6": "8000::/1"}], 20)]}
	vs := b.violations with input as json.patch(green, [{"op": "add", "path": "security_groups/-", "value": group}])
	"6.3: No security group opens administration ports to IPv4 internet — security group sg-9: its rules together allow every IPv4 address to port 22" in vs
	"6.4: No security group opens administration ports to IPv6 internet — security group sg-9: its rules together allow every IPv6 address to port 22" in vs
	not b.sg_open_together(json.remove(group, ["IpPermissions/1"]), 22, "IpRanges", "CidrIp")
}

test_words_aws_does_not_use if {
	b.admin_statement({"Effect": "Allow", "Action": ["s3:GetObject", "*:*"], "Resource": ["*"]})
	every v in ["x", "", "low "] {
		not b.strength_on(v)
	}
	every v in ["SYMMETRIC", "x"] {
		not b.readable("key spec", v)
	}
	every v in ["SYMMETRIC_DEFAULT", "RSA_4096", "ECC_NIST_P256", "HMAC_256", "ML_DSA_65"] {
		b.readable("key spec", v)
	}
	vs := b.violations with input as json.patch(green, [{"op": "replace", "path": "credential_report/1/access_key_2_active", "value": "yes"}])
	every id in ["2.11", "2.12"] {
		some v in vs
		startswith(v, sprintf("%s: ", [id]))
		contains(v, "input.credential_report[1].access_key_2_active")
	}
}
