# METADATA
# title: "Test - CIS Azure: rows, nested entries and WAF overrides that cannot be read are findings"
# custom:
#   class: test
package cis_azure.unreadable_rows_test

import rego.v1

import data.cis_azure as b
import data.cis_azure.v7_controls_test.green

_unreadable := {
	"record": [null, "x", {}, [], {"name": null}],
	"records": [null, "x", {}, [null], ["x"], [{}]],
	"identified": [null, "x", [null], [{"name": "x"}], [{"id": ""}]],
	"names": [null, "x", [null], [""]],
	"managed rules": [
		null, {}, {"managedRuleSets": null}, {"managedRuleSets": [null]}, {"managedRuleSets": [{"ruleSetType": "OWASP", "ruleGroupOverrides": "x"}]},
		{"managedRuleSets": [{"ruleSetType": "OWASP", "ruleGroupOverrides": [null]}]},
		{"managedRuleSets": [{"ruleSetType": "OWASP", "ruleGroupOverrides": [{"ruleGroupName": "KnownBadBots", "rules": [null]}]}]},
	],
}

test_unreadable_values if {
	every type, values in _unreadable {
		every v in values {
			not b.readable(type, v)
		}
	}
}

# one damaged subscription: every path is reported under its recommendation
_damage := [
	["users/0", "x", "5.1.3", "users[0]"],
	["role_assigned_service_principals/0/servicePrincipalType", null, "5.11", "role_assigned_service_principals[0].servicePrincipalType"],
	["application_gateways/0/sslProfiles", [null], "7.2.2", "application_gateways[0].sslProfiles"],
	["application_gateway_waf_policies/0/managedRules/managedRuleSets/0", null, "7.2.4", "application_gateway_waf_policies[0].managedRules"],
	["virtual_network_gateways/0/vpnClientConfiguration", "x", "7.7", "virtual_network_gateways[0].vpnClientConfiguration"],
	["front_door_profiles/0/endpoints/0", null, "7.10", "front_door_profiles[0].endpoints"],
	["front_door_profiles/0/custom_domains/0", "x", "7.10", "front_door_profiles[0].custom_domains"],
	["virtual_networks/0/subnets/0/delegations", "x", "7.11", "virtual_networks[0].subnets[0].delegations"],
	["key_vaults/0/keys/0", "", "8.3.7", "key_vaults[0].keys"],
	["key_vaults/0/secrets/0/attributes", "x", "8.3.4", "key_vaults[0].secrets[0].attributes"],
]

test_every_damaged_path_is_reported if {
	vs := b.violations with input as json.patch(green, [{"op": "replace", "path": d[0], "value": d[1]} | some d in _damage])
	every d in _damage {
		some v in vs
		startswith(v, sprintf("%s: ", [d[2]]))
		contains(v, sprintf("input.%s ", [d[3]]))
	}
}

test_gateway_without_ssl_profiles_is_not_collected if {
	vs := b.violations with input as json.patch(green, [{"op": "remove", "path": "application_gateways/0/sslProfiles"}])
	"7.2.2: evidence missing — input.application_gateways[0].sslProfiles not collected" in vs
	none := b.violations with input as json.patch(green, [{"op": "replace", "path": "application_gateways/0/sslProfiles", "value": []}])
	count(none) == 0
}

# regrade M4 and its siblings: a list that holds nothing readable is not an endpoint, an action group or a delegation
test_lists_that_hold_nothing if {
	every v in [null, "x", {}, [], [null], [""], [{}]] {
		not b.has_private_endpoint({"privateEndpointConnections": v})
		not b.alert_has_action_group({"actions": {"actionGroups": v}})
		not b._delegated({"delegations": v})
	}
	b.alert_has_action_group({"actions": {"actionGroups": [{"actionGroupId": "/x"}]}})
}

test_key_with_unreadable_attributes_stays_in_scope if {
	every attributes in [null, "x", {}, {"enabled": null}, {"enabled": true}] {
		b.item_in_scope({"attributes": attributes})
	}
	b.item_in_scope({})
	not b.item_in_scope({"attributes": {"enabled": false}})
}

_bot(overrides) := {"managedRules": {"managedRuleSets": [{"ruleSetType": "Microsoft_BotManagerRuleSet", "ruleGroupOverrides": overrides}]}}

# the API: a rule's state "Defaults to Disabled if not specified", an override without rules disables the group
test_bot_override_defaults_to_disabled if {
	every rules in [[{"ruleId": "Bot100100"}], [{"ruleId": "Bot100100", "state": "Disabled"}], [], null] {
		not b.bot_protection_on(_bot([{"ruleGroupName": "KnownBadBots", "rules": rules}]))
	}
	not b.bot_protection_on(_bot([{"ruleGroupName": "KnownBadBots"}]))
	b.bot_protection_on(_bot([{"ruleGroupName": "KnownBadBots", "rules": [{"ruleId": "Bot100100", "state": "Enabled", "action": "Block"}]}]))
	b.bot_protection_on(_bot([{"ruleGroupName": "UnknownBots"}]))
	b.bot_protection_on(_bot(null))
}

test_root_assignment_with_an_unreadable_scope_is_at_root if {
	every scope in [null, "", "/", 1] {
		b.root_scope({"scope": scope})
	}
	b.root_scope({})
	not b.root_scope({"scope": "/subscriptions/x"})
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

test_rule_sources_that_are_everywhere if {
	every sources in [["0.0.0.0/1", "128.0.0.0/1"], ["::/00"], ["10.0.0.0/8", "Internet"]] {
		b.rule_open({"sourceAddressPrefixes": sources})
	}
	not b.rule_open({"sourceAddressPrefixes": ["10.0.0.0/8", "VirtualNetwork"]})
}

test_two_names_of_one_setting_must_agree if {
	every sa in [{"enableHttpsTrafficOnly": true, "supportsHttpsTrafficOnly": false}, {"enableHttpsTrafficOnly": false, "supportsHttpsTrafficOnly": true}, {}] {
		not b.https_only(sa)
	}
	every sa in [{"enableHttpsTrafficOnly": true}, {"properties": {"supportsHttpsTrafficOnly": true}}] {
		b.https_only(sa)
	}
	every sa in [{"networkRuleSet": {"defaultAction": "Deny"}, "networkAcls": {"defaultAction": "Allow"}}, {"networkRuleSet": {}, "networkAcls": {"defaultAction": "Deny"}}] {
		not b.storage_default_deny(sa)
	}
	b.storage_default_deny({"networkAcls": {"defaultAction": "Deny"}})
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
	every other in [["10.0.0.0/8"], ["VirtualNetwork"], ["::/1"], ["192.0.2.7"]] {
		b.rule_open({"sourceAddressPrefixes": array.concat(other, ["0.0.0.0/0"])})
		b.rule_open({"sourceAddressPrefixes": array.concat(["Internet"], other)})
	}
}

_allow(source, port) := {"access": "Allow", "direction": "Inbound", "protocol": "Tcp", "sourceAddressPrefix": source, "destinationPortRange": port}

# "Allowed", "In", "TCP/IP" and "ssh" match no check: the rule is reported instead of passing
test_rule_words_arm_does_not_use if {
	rule := _allow("10.0.0.0/8", "22")
	b.rule_complete(rule)
	every field, words in {
		"access": ["Allowed", ""], "direction": ["In", "both"], "protocol": ["TCP/IP", "6"], "destinationPortRange": ["ssh", "22-"],
		"sourceAddressPrefix": ["0.0.0.0", "0.0.0.0-255.255.255.255", "10.0.0.0/08", "any where"],
	} {
		every word in words {
			not b.rule_complete(object.union(rule, {field: word}))
		}
	}
	every source in ["*", "VirtualNetwork", "AzureCloud.WestEurope", "10.1.2.3", "2001:db8::/32"] {
		b.rule_complete(object.union(rule, {"sourceAddressPrefix": source}))
	}
}

test_rules_of_a_group_add_up if {
	tcp := {"tcp", "*", "any"}
	b.nsg_open_together({"securityRules": [_allow("0.0.0.0/1", "22"), _allow("128.0.0.0/1", "20-25"), _allow("::/1", "22")]}, tcp, [22])
	not b.nsg_open_together({"securityRules": [_allow("0.0.0.0/1", "22"), _allow("128.0.0.0/1", "443")]}, tcp, [22])
	not b.nsg_open_together({"securityRules": [_allow("0.0.0.0/1", "22"), object.union(_allow("128.0.0.0/1", "22"), {"protocol": "Udp"})]}, tcp, [22])
}

_to(rule, where) := object.union(rule, where)

# halves open a host only when both reach it; a rule for every destination reaches each of them
test_rules_add_up_per_destination if {
	tcp := {"tcp", "*", "any"}
	low := _allow("0.0.0.0/1", "22")
	high := _allow("128.0.0.0/1", "22")
	one := {"destinationAddressPrefix": "10.0.0.4"}
	two := {"destinationAddressPrefix": "10.0.0.5"}
	every_host := {"destinationAddressPrefix": "*"}
	b.nsg_open_together({"securityRules": [_to(low, one), _to(high, one)]}, tcp, [22])
	b.nsg_open_together({"securityRules": [_to(low, every_host), _to(high, one)]}, tcp, [22])
	not b.nsg_open_together({"securityRules": [_to(low, one), _to(high, two)]}, tcp, [22])
}

test_every_service_principal_type_of_graph_is_known if {
	every type in ["Application", "ManagedIdentity", "ServiceIdentity", "Legacy", "SocialIdp"] {
		b.readable("principal type", type)
	}
	not b.readable("principal type", "Robot")
}

test_closed_words if {
	every v in [{"policyName": "x"}, {"minProtocolVersion": "TLS1_0"}, "x"] {
		not b.readable("SSL policy", v)
	}
	b.readable("SSL policy", {"policyType": "Predefined", "policyName": "AppGwSslPolicy20220101S", "minProtocolVersion": null})
	not b.readable("principal type", "App")
	b.readable("principal type", "ManagedIdentity")
}
