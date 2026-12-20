package stig.cisco_nx_os_switch_l2s_unreadable_evidence_test

import rego.v1

# Written by tools/stig_generators/evidence_guard.py: one value that cannot be read per place the guard covers, on an
# input where the rule passed before the guard. Each case: the test input, the damage and the rule that must be Open.

_core_base := {"config": {"lines": ["hostname example", "interface Ethernet1/2", "  dot1x pae authenticator", "  dot1x port-control auto", "  dot1x host-mode single-host", "  spanning-tree guard root", "  spanning-tree bpduguard enable", "  switchport block unicast", "  storm-control broadcast level 40.00", "  switchport access vlan 10", "feature dot1x", "aaa authentication dot1x default group RADIUS_SERVERS", "radius-server host 192.0.2.10 key 7 \"testkey\" authentication accounting", "radius-server host 192.0.2.11 key 7 \"testkey\" authentication accounting", "aaa group server radius RADIUS_SERVERS", "  server 192.0.2.10", "  server 192.0.2.11", "monitor session 1", "  source interface Ethernet1/66 both", "  destination interface Ethernet1/68", "  no shut", "interface Ethernet1/4", "  spanning-tree guard root", "  spanning-tree bpduguard enable", "  switchport block unicast", "  ip verify source dhcp-snooping-vlan", "  switchport access vlan 11", "  switchport", "spanning-tree loopguard default", "feature dhcp", "ip dhcp snooping", "ip dhcp snooping vlan 10-11", "ip arp inspection vlan 10-11", "feature udld", "interface Ethernet1/5", "  shutdown", "  switchport access vlan 999", "interface Ethernet1/1", "  switchport", "  switchport mode trunk", "  switchport trunk native vlan 44", "  switchport trunk allowed vlan 2-998,1000-4094", "interface Vlan44", "  description Management VLAN", "  ip address 192.0.2.1/24"], "sections": {"aaa group server radius RADIUS_SERVERS": ["server 192.0.2.10", "server 192.0.2.11"], "interface Ethernet1/1": ["switchport", "switchport mode trunk", "switchport trunk native vlan 44", "switchport trunk allowed vlan 2-998,1000-4094"], "interface Ethernet1/2": ["dot1x pae authenticator", "dot1x port-control auto", "dot1x host-mode single-host", "spanning-tree guard root", "spanning-tree bpduguard enable", "switchport block unicast", "storm-control broadcast level 40.00", "switchport access vlan 10"], "interface Ethernet1/4": ["spanning-tree guard root", "spanning-tree bpduguard enable", "switchport block unicast", "ip verify source dhcp-snooping-vlan", "switchport access vlan 11", "switchport"], "interface Ethernet1/5": ["shutdown", "switchport access vlan 999"], "interface Vlan44": ["description Management VLAN", "ip address 192.0.2.1/24"], "monitor session 1": ["source interface Ethernet1/66 both", "destination interface Ethernet1/68", "no shut"]}}, "declared": {"access_interfaces": ["Ethernet1/2", "Ethernet1/4"], "access_layer_interfaces": ["Ethernet1/2", "Ethernet1/4"], "fiber_neighbor_interfaces": ["Ethernet1/1"], "host_facing_interfaces": ["Ethernet1/2"], "inactive_vlan": 999, "trunks_requiring_default_vlan": [], "untrusted_access_interfaces": ["Ethernet1/2", "Ethernet1/4"], "unused_interfaces": ["Ethernet1/5"], "user_vlans": [10, 11]}}

_core_cases := [
	{"at": "config.lines[]", "damage": "blank", "rule": "CISC-L2-000020", "patch": [{"op": "add", "path": "/config/lines/-", "value": ""}]},
	{"at": "config.sections[\"interface Vlan1\"][]", "damage": "blank", "rule": "CISC-L2-000240", "patch": [{"op": "add", "path": "/config/lines/-", "value": "interface Vlan1"}, {"op": "add", "path": "/config/lines/-", "value": "  ip address 192.0.2.2/24"}, {"op": "add", "path": "/config/sections/interface Vlan1", "value": [""]}]},
	{"at": "config.sections[][]", "damage": "blank", "rule": "CISC-L2-000020", "patch": [{"op": "add", "path": "/config/sections/aaa group server radius RADIUS_SERVERS/-", "value": ""}]},
	{"at": "declared.trunks_requiring_default_vlan[]", "damage": "blank", "rule": "CISC-L2-000230", "patch": [{"op": "add", "path": "/declared/trunks_requiring_default_vlan/-", "value": ""}]},
]

test_core_unreadable_evidence_is_open_1 if {
	every c in array.slice(_core_cases, 0, 15) {
		fs := data.stig.cisco_nx_os_switch_l2s.core.findings with input as json.patch(_core_base, c.patch)
		{x.status | some x in fs; x.stig_id == c.rule} == {"Open"}
	}
}
