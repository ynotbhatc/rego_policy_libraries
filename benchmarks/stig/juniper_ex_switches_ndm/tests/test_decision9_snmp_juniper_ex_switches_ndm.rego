package stig.juniper_ex_switches_ndm_test

import rego.v1

import data.stig.juniper_ex_switches_ndm

# 2026-12-25 decision 9: Not_Applicable only when the collected configuration shows SNMP absent or deactivated;
# an snmp stanza that is there but empty, null or without its users is read and is Open.

_d9(id, inp) := s if {
	some f in juniper_ex_switches_ndm.core.findings with input as inp
	f.stig_id == id
	s := f.status
}

_d9_snmp(v) := object.union(json.remove(green_fixture, ["config/snmp"]), {"config": {"snmp": v}})

test_d9_juex_nm_000480_snmp_absent_is_not_applicable if {
	_d9("JUEX-NM-000480", json.remove(green_fixture, ["config/snmp"])) == "Not_Applicable"
}

test_d9_juex_nm_000480_snmp_deactivated_is_not_applicable if {
	_d9("JUEX-NM-000480", object.union(green_fixture, {"config": {"snmp": {"@": {"inactive": true}}}})) == "Not_Applicable"
}

test_d9_juex_nm_000480_snmp_empty_is_open if {
	_d9("JUEX-NM-000480", _d9_snmp({})) == "Open"
}

test_d9_juex_nm_000480_snmp_null_is_open if {
	_d9("JUEX-NM-000480", _d9_snmp(null)) == "Open"
}

test_d9_juex_nm_000480_snmp_without_v3_users_is_open if {
	_d9("JUEX-NM-000480", json.remove(green_fixture, ["config/snmp/v3/usm/local-engine/user"])) == "Open"
}

test_d9_juex_nm_000480_snmp_absent_on_a_partial_collection_is_open if {
	inp := object.union(json.remove(green_fixture, ["config/snmp"]), {"collection_status": {"config": "partial"}})
	_d9("JUEX-NM-000480", inp) == "Open"
}
