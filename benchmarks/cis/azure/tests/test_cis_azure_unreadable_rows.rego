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
