package cis_fortinet_fortigate_unreadable_evidence_test

import rego.v1

# Evidence that cannot be read, or that holds a form the product's grammar does not have, is a finding of the named
# recommendation. Each case is [recommendation, JSON patch on the passing fixture].
_bad := [
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/srcintf", "value": ""}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/srcintf", "value": []}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/srcintf", "value": null}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/srcintf", "value": [""]}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ""}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": []}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": null}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": [""]}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ["any"]}, {"op": "add", "path": "/fortigate_config/firewall/policy/0/ips_sensor", "value": "other"}]],
	["4.3.3", [{"op": "remove", "path": "/fortigate_config/firewall/policy/0/dnsfilter_profile"}, {"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ["outside"]}, {"op": "add", "path": "/fortigate_config/system/zone/-", "value": {"name": "outside", "intrazone": "deny", "interface": ["wan1"]}}]],
	["4.3.3", [{"op": "remove", "path": "/fortigate_config/firewall/policy/0/dnsfilter_profile"}, {"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ["virtual-wan-link"]}, {"op": "add", "path": "/fortigate_config/system/sdwan", "value": {"members": [{"interface": "wan1"}]}}]],
	["4.3.3", [{"op": "remove", "path": "/fortigate_config/firewall/policy/0/dnsfilter_profile"}, {"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ["sdw"]}, {"op": "add", "path": "/fortigate_config/system/sdwan", "value": {"zone": [{"name": "sdw"}], "members": [{"interface": "wan1", "zone": "sdw"}]}}]],
	["4.3.3", [{"op": "remove", "path": "/fortigate_config/firewall/policy/0/dnsfilter_profile"}, {"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ["any"]}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ["unknown-zone"]}]],
	["4.3.3", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ["wan1", "unknown-zone"]}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ["DMZ"]}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ["virtual-wan-link"]}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ["outside"]}, {"op": "add", "path": "/fortigate_config/system/zone/-", "value": {"name": "outside", "intrazone": "deny", "interface": ["port99"]}}]],
	["3.2", [{"op": "remove", "path": "/fortigate_config/firewall/policy/0/service"}]],
	["3.2", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/service", "value": null}]],
	["3.2", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/service", "value": {"0": "HTTPS"}}]],
	["3.2", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/service/0", "value": ""}]],
	["2.3.2", [{"op": "replace", "path": "/fortigate_config/system/snmp/user/0/notify_hosts/0", "value": {}}]],
	["2.4.5", [{"op": "replace", "path": "/fortigate_config/system/interface/0/allowaccess", "value": null}]],
	["2.4.2", [{"op": "replace", "path": "/fortigate_config/system/admin/0/trusthosts", "value": {"0": "10.0.0.0 255.255.255.0"}}]],
	["2.5.3", [{"op": "replace", "path": "/fortigate_config/system/ha/ha_mgmt_interfaces", "value": "unreadable"}]],
	["2.5.3", [{"op": "replace", "path": "/fortigate_config/system/ha/ha_mgmt_interfaces", "value": {"interface": "port8"}}]],
	["4.2.3", [{"op": "remove", "path": "/fortigate_config/antivirus/profile/0/http"}]],
	["4.2.3", [{"op": "remove", "path": "/fortigate_config/antivirus/profile/0/ftp"}]],
	["4.2.3", [{"op": "remove", "path": "/fortigate_config/antivirus/profile/0/ssh"}]],
	["4.2.3", [{"op": "replace", "path": "/fortigate_config/antivirus/profile/0/cifs", "value": {}}]],
	["4.5.1", [{"op": "remove", "path": "/fortigate_config/application/list/0/entries/0/action"}]],
	["4.5.1", [{"op": "replace", "path": "/fortigate_config/application/list/0/entries/0/action", "value": null}]],
	["4.3.3", [{"op": "remove", "path": "/fortigate_config/firewall/policy/0/dnsfilter_profile"}, {"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ["outside"]}, {"op": "add", "path": "/fortigate_config/system/zone/-", "value": {"name": "outside", "intrazone": "deny", "interface": [{"interface-name": "wan1"}]}}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ["outside"]}, {"op": "add", "path": "/fortigate_config/system/zone/-", "value": {"name": "outside", "intrazone": "deny", "interface": [{"interface-name": "wan1", "interface_name": "port99"}]}}]],
	["4.1.1", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ["outside"]}, {"op": "add", "path": "/fortigate_config/system/zone/-", "value": {"name": "outside", "intrazone": "deny", "interface": [{"name": "wan1"}]}}]],
]

# valid forms that must keep passing: [what it is, JSON patch]
_good := [
	["a zone with a WAN member, judged and met", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ["outside"]}, {"op": "add", "path": "/fortigate_config/system/zone/-", "value": {"name": "outside", "intrazone": "deny", "interface": ["wan1"]}}]],
	["a zone in the REST API's shape, judged and met", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ["outside"]}, {"op": "add", "path": "/fortigate_config/system/zone/-", "value": {"name": "outside", "intrazone": "deny", "interface": [{"interface-name": "wan1"}]}}]],
	["a zone in the flattened shape, judged and met", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ["outside"]}, {"op": "add", "path": "/fortigate_config/system/zone/-", "value": {"name": "outside", "intrazone": "deny", "interface": [{"interface_name": "wan1"}]}}]],
	["an SD-WAN zone, judged and met", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/dstintf", "value": ["sdw"]}, {"op": "add", "path": "/fortigate_config/system/sdwan", "value": {"zone": [{"name": "sdw"}], "members": [{"interface": "wan1", "zone": "sdw"}]}}]],
	["a zone without a WAN member needs no WAN profile", [{"op": "add", "path": "/fortigate_config/system/zone/-", "value": {"name": "inside", "intrazone": "deny", "interface": ["mgmt"]}}, {"op": "add", "path": "/fortigate_config/firewall/policy/-", "value": {"policyid": 90, "srcintf": ["mgmt"], "dstintf": ["inside"], "action": "accept", "service": ["HTTPS"], "logtraffic": "all", "av_profile": "av-default", "ips_sensor": "other", "application_list": "app-default"}}]],
	["services as one text", [{"op": "replace", "path": "/fortigate_config/firewall/policy/0/service", "value": "HTTPS DNS"}]],
	["access left at its default", [{"op": "remove", "path": "/fortigate_config/system/interface/0/allowaccess"}]],
]

_violations(patch) := vs if {
	vs := data.cis_fortinet_fortigate.violations with input as json.patch(data.cis_fortinet_fortigate_test.green, patch)
}

_survivors := [c |
	some c in _bad
	vs := _violations(c[1])
	count([v | some v in vs; startswith(v, sprintf("%s: ", [c[0]]))]) == 0
]

test_unreadable_evidence_is_a_finding if _survivors == []

_refused := [c[0] | some c in _good; count(_violations(c[1])) > 0]

test_valid_forms_still_pass if _refused == []
