package golden.windows_server_2022.registry_keys_test

# Every check that reads the registry, in every control. A key that is not in the facts was not read, and the check has no
# answer whatever it asks of the value. A key sent as {} was looked up and holds no value: a required value is not set and
# the check fails, and a value that must be absent is absent.

import data.golden.windows_server_2022.ac_11
import data.golden.windows_server_2022.ac_12
import data.golden.windows_server_2022.ac_17
import data.golden.windows_server_2022.ac_7
import data.golden.windows_server_2022.ac_8
import data.golden.windows_server_2022.au_12
import data.golden.windows_server_2022.cm_7
import data.golden.windows_server_2022.fixtures_test as fixtures
import data.golden.windows_server_2022.ia_5
import data.golden.windows_server_2022.sc_13
import data.golden.windows_server_2022.sc_8
import rego.v1

checks := object.union_n([ac_7.CHECKS, ac_8.CHECKS, ac_11.CHECKS, ac_12.CHECKS, ac_17.CHECKS, au_12.CHECKS, cm_7.CHECKS, ia_5.CHECKS, sc_8.CHECKS, sc_13.CHECKS])

rows(field) := {id: c[field] | some id, c in checks; object.get(c, field, null) != null}

status := {r.id: r.status |
	some results in [ac_7.control_results, ac_8.control_results, ac_11.control_results, ac_12.control_results, ac_17.control_results, au_12.control_results, cm_7.control_results, ia_5.control_results, sc_8.control_results, sc_13.control_results]
	some r in results
}

hosts := [fixtures.host_member, fixtures.host_dc]

without(host, field) := object.remove(host, {field})

# {check: status} of the checks of a field that apply to the host and are not in `want`
wrong(field, statuses, want) := {id: statuses[id] |
	some id, settings in rows(field)
	statuses[id] != "not_applicable"
	statuses[id] != _want(want, settings)
}

_want("evidence_missing", _) := "evidence_missing"

_want("not set", settings) := "pass" if {
	every s in settings { s[2] == "absent" }
} else := "fail"

test_the_registry_checks_are_found if {
	count(rows("registry")) > 100
	count(rows("user_registry")) > 5
}

test_a_key_that_is_not_in_the_facts_is_missing_evidence if {
	every host in hosts {
		statuses := status with input as object.union(without(host, "registry"), {"registry": {"HKLM\\SOFTWARE\\Other": {"Value": 1}}})
		found := wrong("registry", statuses, "evidence_missing")
		print("wrong:", found)
		count(found) == 0
	}
}

test_a_key_sent_empty_is_a_value_that_is_not_set if {
	every host in hosts {
		statuses := status with input as object.union(without(host, "registry"), {"registry": {key: {} | some key, _ in host.registry}})
		found := wrong("registry", statuses, "not set")
		print("wrong:", found)
		count(found) == 0
	}
}

test_a_profile_without_the_key_is_missing_evidence if {
	every host in hosts {
		some sid, _ in host.registry_users
		users := object.union(object.remove(host.registry_users, {sid}), {sid: {"Software\\Other": {}}})
		statuses := status with input as object.union(without(host, "registry_users"), {"registry_users": users})
		found := wrong("user_registry", statuses, "evidence_missing")
		print("wrong:", found)
		count(found) == 0
	}
}

test_a_profile_with_the_key_sent_empty_does_not_set_the_value if {
	every host in hosts {
		users := {sid: {key: {} | some key, _ in hive} | some sid, hive in host.registry_users}
		statuses := status with input as object.union(without(host, "registry_users"), {"registry_users": users})
		found := wrong("user_registry", statuses, "not set")
		print("wrong:", found)
		count(found) == 0
	}
}

# hives below HKEY_USERS that belong to no user
not_users := {
	".DEFAULT", "S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-80-1-2-3-4-5", "S-1-5-82-1-2-3-4-5",
	"S-1-5-21-1-2-3-1001_Classes", "S-1-12-1-1-2-3-4_Classes",
}

test_hives_that_belong_to_no_user_are_not_judged if {
	every host in hosts {
		beside := status with input as object.union(host, {"registry_users": {sid: {} | some sid in not_users}})
		count({id | some id, _ in rows("user_registry"); beside[id] != "pass"}) == 0
		alone := status with input as object.union(without(host, "registry_users"), {"registry_users": {sid: hive | some sid in not_users; some hive in [_a_profile(host)]}})
		count(wrong("user_registry", alone, "evidence_missing")) == 0
	}
}

_a_profile(host) := [hive | some hive in host.registry_users][0]

# a Microsoft Entra ID account has an S-1-12-1 SID, and a SID of a form nobody listed is checked too
test_a_profile_of_any_kind_of_account_is_judged if {
	every host in hosts {
		every sid in ["S-1-12-1-1-2-3-4", "S-1-99-1-1001"] {
			empty := {key: {} | some key, _ in _a_profile(host)}
			statuses := status with input as object.union(host, {"registry_users": {sid: empty}})
			count(wrong("user_registry", statuses, "not set")) == 0
		}
	}
}
