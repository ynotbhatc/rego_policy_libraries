package stig.juniper_srx_sg_ndm_test

import rego.v1

import data.stig.juniper_srx_sg_ndm

# 2026-12-25 decision 9: Not_Applicable only when the collected configuration shows SNMP absent or deactivated;
# an snmp stanza that is there but empty, null or without its users is read and is Open.

_d9(id, inp) := s if {
	some f in juniper_srx_sg_ndm.core.findings with input as inp
	f.stig_id == id
	s := f.status
}

_d9_snmp(v) := object.union(json.remove(green_fixture, ["config/snmp"]), {"config": {"snmp": v}})

test_d9_jusx_dm_000146_snmp_absent_is_not_applicable if {
	_d9("JUSX-DM-000146", json.remove(green_fixture, ["config/snmp"])) == "Not_Applicable"
}

test_d9_jusx_dm_000146_snmp_deactivated_is_not_applicable if {
	_d9("JUSX-DM-000146", object.union(green_fixture, {"config": {"snmp": {"@": {"inactive": true}}}})) == "Not_Applicable"
}

test_d9_jusx_dm_000146_snmp_empty_is_open if {
	_d9("JUSX-DM-000146", _d9_snmp({})) == "Open"
}

test_d9_jusx_dm_000146_snmp_null_is_open if {
	_d9("JUSX-DM-000146", _d9_snmp(null)) == "Open"
}

test_d9_jusx_dm_000146_snmp_without_v3_users_is_open if {
	_d9("JUSX-DM-000146", json.remove(green_fixture, ["config/snmp/v3/usm/local-engine/user"])) == "Open"
}

test_d9_jusx_dm_000146_snmp_absent_on_a_partial_collection_is_open if {
	inp := object.union(json.remove(green_fixture, ["config/snmp"]), {"collection_status": {"config": "partial"}})
	_d9("JUSX-DM-000146", inp) == "Open"
}

test_d9_jusx_dm_000149_snmp_absent_is_not_applicable if {
	_d9("JUSX-DM-000149", json.remove(green_fixture, ["config/snmp"])) == "Not_Applicable"
}

test_d9_jusx_dm_000149_snmp_deactivated_is_not_applicable if {
	_d9("JUSX-DM-000149", object.union(green_fixture, {"config": {"snmp": {"@": {"inactive": true}}}})) == "Not_Applicable"
}

test_d9_jusx_dm_000149_snmp_empty_is_open if {
	_d9("JUSX-DM-000149", _d9_snmp({})) == "Open"
}

test_d9_jusx_dm_000149_snmp_null_is_open if {
	_d9("JUSX-DM-000149", _d9_snmp(null)) == "Open"
}

test_d9_jusx_dm_000149_snmp_without_v3_users_is_open if {
	_d9("JUSX-DM-000149", json.remove(green_fixture, ["config/snmp/v3/usm/local-engine/user"])) == "Open"
}

test_d9_jusx_dm_000149_snmp_absent_on_a_partial_collection_is_open if {
	inp := object.union(json.remove(green_fixture, ["config/snmp"]), {"collection_status": {"config": "partial"}})
	_d9("JUSX-DM-000149", inp) == "Open"
}

# lo0 (JUSX-DM-000084): Not_Applicable only on a readable interface list without lo0
test_d9_jusx_dm_000084_interfaces_without_lo0_is_not_applicable if {
	ifs := [i | some i in green_fixture.config.interfaces.interface; i.name != "lo0"]
	_d9("JUSX-DM-000084", object.union(green_fixture, {"config": {"interfaces": {"interface": ifs}}})) == "Not_Applicable"
}

test_d9_jusx_dm_000084_no_interfaces_is_open if {
	_d9("JUSX-DM-000084", json.remove(green_fixture, ["config/interfaces"])) == "Open"
}

test_d9_jusx_dm_000084_empty_interface_list_is_open if {
	_d9("JUSX-DM-000084", object.union(green_fixture, {"config": {"interfaces": {"interface": []}}})) == "Open"
}
