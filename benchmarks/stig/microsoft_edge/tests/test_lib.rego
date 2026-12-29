# Return values of the registry helpers the Microsoft Edge STIG rules read through, for good and bad input. A helper that
# read a malformed, duplicated or wrongly typed record as evidence would let a rule pass on it.
package stig.microsoft_edge.lib_test

import data.stig.microsoft_edge.lib
import data.stig.microsoft_edge.rules
import data.stig.microsoft_edge.main
import rego.v1

_key := `HKLM\SOFTWARE\Policies\Example`

_reg(values) := {_key: {"exists": true, "values": values}}

_absent := {_key: {"exists": false}}

test_entry_reads_one_well_formed_record_in_any_case if {
	lib.entry(_reg({"A": 1}), lower(_key)) == {"exists": true, "values": {"A": 1}}
	lib.entry(_absent, _key) == {"exists": false}
}

test_entry_rejects_bad_records if {
	not lib.entry({}, _key)
	not lib.entry(null, _key)
	not lib.entry({_key: {"exists": true}}, _key)
	not lib.entry({_key: {"exists": "false"}}, _key)
	not lib.entry(object.union(_reg({}), {lower(_key): {"exists": false}}), _key)
}

test_typed_reads if {
	lib.dword(_reg({"Name": 1}), _key, "name") == 1
	lib.sz(_reg({"Name": "x"}), _key, "NAME") == "x"
	lib.values(_reg({"Name": 1}), _key, "name") == [1]
	lib.values(_absent, _key, "name") == []
}

test_typed_reads_reject_wrong_types_and_duplicates if {
	not lib.sz(_reg({"Name": 1}), _key, "Name")
	not lib.dword(_reg({"Name": 1, "name": 1}), _key, "Name")
	every bad in ["1", null, true, -1, 1.5, 4294967296] {
		not lib.is_dword(bad)
		not lib.dword(_reg({"Name": bad}), _key, "Name")
	}
}

test_absence_needs_a_collected_key if {
	lib.value_absent(_absent, _key, "Name")
	lib.value_absent(_reg({"Other": 1}), _key, "Name")
	lib.key_absent(_absent, _key)
	not lib.value_absent({}, _key, "Name")
	not lib.value_absent(_reg({"Name": 1}), _key, "Name")
	not lib.key_absent({}, _key)
}

test_list_policy_entries if {
	lib.list_entries(_reg({"1": "a", "2": "b", "note": "c"}), _key) == ["a", "b"]
	lib.list_unconfigured(_absent, _key)
	not lib.list_unconfigured(_reg({"1": "a"}), _key)
	not lib.list_unconfigured({}, _key)
}

test_read_problems_are_named if {
	lib.read_problems(_reg({"Name": 1}), _key, "Name", "dword") == []
	lib.read_problems(_reg({"Name": "1"}), _key, "Name", "dword") == [sprintf(`%s\Name is not a REG_DWORD whole number (got 1)`, [_key])]
	lib.read_problems(_reg({"Name": 7}), _key, "Name", "sz") == [sprintf(`%s\Name is not a REG_SZ string (got 7)`, [_key])]
	lib.read_problems(_reg({"Name": 1, "NAME": 1}), _key, "Name", "dword") == [sprintf(`%s\Name reported 2 times (value names are case-insensitive)`, [_key])]
	lib.key_problems({_key: {"exists": true}}, _key) == [sprintf("%s is not a {exists, values} record", [_key])]
	lib.key_problems(object.union(_absent, {lower(_key): {"exists": false}}), _key) == [sprintf("%s reported 2 times (key paths are case-insensitive)", [_key])]
}

test_missing_hklm_keys_are_listed if {
	lib.missing_hklm([_key]) == ["registry"] with input as {"registry": null}
	lib.missing_hklm([_key]) == [sprintf("registry[%s]", [_key])] with input as {"registry": {}}
	lib.missing_hklm([_key]) == [] with input as {"registry": _absent}
}

test_missing_user_hive_keys_are_listed if {
	lib.missing_hkcu([_key]) == ["user_hives"] with input as {}
	lib.missing_hkcu([_key]) == ["user_hives"] with input as {"user_hives": []}
	lib.missing_hkcu([_key]) == ["user_hives[0] (sid and registry)"] with input as {"user_hives": [{"sid": "", "registry": {}}]}
	lib.missing_hkcu([_key]) == [sprintf("user_hives[0].registry[%s]", [_key])] with input as {"user_hives": [{"sid": "S-1-5-21-1", "registry": {}}]}
	lib.missing_hkcu([_key]) == [] with input as {"user_hives": [{"sid": "S-1-5-21-1", "registry": _absent}]}
}

test_scalar_helpers if {
	lib.absent_path(["a", "b"]) with input as {"a": {"b": null}}
	not lib.absent_path(["a"]) with input as {"a": false}
	lib.nonempty_string("x")
	not lib.nonempty_string("  ")
	not lib.nonempty_string(1)
}

test_versions_compare_as_numbers if {
	lib.version_parts("130") == [130, 0, 0, 0]
	lib.version_at_least("100.0", "99.9")
	lib.version_at_least("131.0.6778.86", "131")
	not lib.version_at_least("99.9", "100.0")
	not lib.version_at_least("latest", "1")
	not lib.version_at_least(131, "1")
}

test_input_without_registry_is_missing_evidence if {
	lib.missing_hklm([_key]) == ["registry"] with input as {}
	lib.missing_hklm([_key]) == ["registry"] with input as {"attest": {}}
	rules.detail_edge_00_000001 == "EDGE-00-000001: evidence missing — registry not collected" with input as {}
	rules.status_edge_00_000001 == "Open" with input as {}
}

test_wrong_registry_value_is_a_failed_check if {
	facts := {"registry": {`HKLM\software\policies\microsoft\edge`: {"exists": true, "values": {"ProxySettings": "{}"}}}}
	rules.status_edge_00_000001 == "Open" with input as facts
	startswith(rules.detail_edge_00_000001, "EDGE-00-000001: check failed") with input as facts
}

test_without_registry_the_control_result_is_evidence_missing if {
	r := main.compliance_report with input as {"attest": {"x": true}}
	some c in r.control_results
	c.id == "EDGE-00-000001"
	c.status == "evidence_missing"
}
