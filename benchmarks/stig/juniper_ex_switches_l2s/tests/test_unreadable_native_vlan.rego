package stig.juniper_ex_switches_l2s_test

import data.stig.juniper_ex_switches_l2s
import rego.v1

# a native-vlan-id that is not a string or a number is an unreadable value, not an absent one: neither "no native VLAN"
# nor "every native VLAN checks out" holds
_with_native(v) := json.patch(green_fixture, [{"op": "replace", "path": "/config/interfaces/interface", "value": [x |
	some i in green_fixture.config.interfaces.interface
	x := _nat(i, v)
]}])

_nat(i, v) := object.union(i, {"native-vlan-id": v}) if i.name == "ae0"

_nat(i, _) := i if i.name != "ae0"

test_boolean_native_vlan_id_is_not_absent if {
	inp := _with_native(true)
	juniper_ex_switches_l2s.core.status_r_juex_l2_000240 != "Not_a_Finding" with input as inp
	juniper_ex_switches_l2s.core.status_r_juex_l2_000250 != "Not_a_Finding" with input as inp
}

test_null_native_vlan_id_is_not_absent if {
	inp := _with_native(null)
	juniper_ex_switches_l2s.core.status_r_juex_l2_000240 != "Not_a_Finding" with input as inp
	juniper_ex_switches_l2s.core.status_r_juex_l2_000250 != "Not_a_Finding" with input as inp
}
