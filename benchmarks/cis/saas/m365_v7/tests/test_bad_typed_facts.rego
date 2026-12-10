# Hand-written for the evidence rule (CIS Microsoft 365 Foundations v7.0.0): a boolean or number fact that arrives
# as another type, as null, or not at all never leaves the report without a failed control. Data-driven over every
# boolean and number leaf of the compliant fixture of test_control_results.rego, one test per input section so no
# single test is long. Settings that Graph returns as strings (the directory settings under entra.lockout,
# entra.group_creation and entra.password_protection) are strings in the fixture and are read as such.
package cis_m365_v7.bad_typed_facts_test

import data.cis_m365_v7.control_results_test.fixture_compliant as F
import rego.v1

_failed(inp) := n if {
	r := data.cis_m365_v7.main.compliance_report with input as inp
	n := r.failed_controls
}

_leaves(section) := [[path, v] |
	walk(F[section], [rel, v])
	_typed(v)
	path := array.concat([section], rel)
]

# the string form of the value (true -> "true", 10 -> "10") and null; two per leaf keeps each test short
_typed(v) if is_boolean(v)

_typed(v) if is_number(v)

_wrong(v) := [sprintf("%v", [v]), null]

# Fixture leaves whose absence is read as the stricter case:
#   verified_domains[0].is_initial     absent means a custom domain, which is the one that gets checked
#   attestations[].observed            read through the ledger; covered by test_control_results.rego
# (is_app_and_services_trial_enabled used to be listed as unread; 1.3.4 reads it now.)
_unread := set()

_may_be_absent := {["exchange", "verified_domains", 0, "is_initial"]}

# (Slice counts raised 2026-12-07: the fixture carries more facts since the value corrections, about two
# leaves per slice now.)
# Each section's leaves are swept in slices (leaf index modulo the section's slice count), one test per slice, so that
# no test runs long enough to meet the suite's per-test timeout on the oldest supported OPA. Every leaf is in exactly
# one slice; test_the_slices_cover_every_leaf checks it.
_slices := {"admin_center": 6, "defender": 24, "entra": 37, "exchange": 12, "fabric": 7, "intune": 4, "purview": 1, "purview_ps": 2, "sharepoint": 5, "teams": 9}

_slice(xs, i, n) := [x | some j, x in xs; j % n == i]

_survivors(section) := _survivors_in(section, 0, 1)

_survivors_in(section, i, n) := {[path, json.marshal(nv)] |
	some [path, v] in _slice(_leaves(section), i, n)
	not path in _unread
	some nv in _wrong(v)
	_failed(json.patch(F, [{"op": "replace", "path": path, "value": nv}])) == 0
} | {[path, "removed"] |
	some [path, _] in _slice(_leaves(section), i, n)
	not path in _unread
	not path in _may_be_absent
	_failed(json.patch(F, [{"op": "remove", "path": path}])) == 0
}

test_fixture_is_compliant_and_sections_are_covered if {
	_failed(F) == 0
	covered := {"admin_center", "defender", "entra", "exchange", "fabric", "intune", "purview", "purview_ps", "sharepoint", "teams"}
	object.keys(F) - covered == {"attestations"}
	count([1 | some s in covered; some _ in _leaves(s)]) > 100
}

# every section's slices are exactly its leaves
test_the_slices_cover_every_leaf if {
	every section, n in _slices {
		sum([count(_slice(_leaves(section), i, n)) | some i in numbers.range(0, n - 1)]) == count(_leaves(section))
		every j, leaf in _leaves(section) {
			leaf in _slice(_leaves(section), j % n, n)
		}
	}
	count(_slices) == 10
}

test_admin_center_facts_slice_0 if count(_survivors_in("admin_center", 0, 6)) == 0

test_admin_center_facts_slice_1 if count(_survivors_in("admin_center", 1, 6)) == 0

test_admin_center_facts_slice_2 if count(_survivors_in("admin_center", 2, 6)) == 0

test_admin_center_facts_slice_3 if count(_survivors_in("admin_center", 3, 6)) == 0

test_admin_center_facts_slice_4 if count(_survivors_in("admin_center", 4, 6)) == 0

test_admin_center_facts_slice_5 if count(_survivors_in("admin_center", 5, 6)) == 0

test_defender_facts_slice_0 if count(_survivors_in("defender", 0, 24)) == 0

test_defender_facts_slice_1 if count(_survivors_in("defender", 1, 24)) == 0

test_defender_facts_slice_2 if count(_survivors_in("defender", 2, 24)) == 0

test_defender_facts_slice_3 if count(_survivors_in("defender", 3, 24)) == 0

test_defender_facts_slice_4 if count(_survivors_in("defender", 4, 24)) == 0

test_defender_facts_slice_5 if count(_survivors_in("defender", 5, 24)) == 0

test_defender_facts_slice_6 if count(_survivors_in("defender", 6, 24)) == 0

test_defender_facts_slice_7 if count(_survivors_in("defender", 7, 24)) == 0

test_defender_facts_slice_8 if count(_survivors_in("defender", 8, 24)) == 0

test_defender_facts_slice_9 if count(_survivors_in("defender", 9, 24)) == 0

test_defender_facts_slice_10 if count(_survivors_in("defender", 10, 24)) == 0

test_defender_facts_slice_11 if count(_survivors_in("defender", 11, 24)) == 0

test_defender_facts_slice_12 if count(_survivors_in("defender", 12, 24)) == 0

test_defender_facts_slice_13 if count(_survivors_in("defender", 13, 24)) == 0

test_defender_facts_slice_14 if count(_survivors_in("defender", 14, 24)) == 0

test_defender_facts_slice_15 if count(_survivors_in("defender", 15, 24)) == 0

test_defender_facts_slice_16 if count(_survivors_in("defender", 16, 24)) == 0

test_defender_facts_slice_17 if count(_survivors_in("defender", 17, 24)) == 0

test_defender_facts_slice_18 if count(_survivors_in("defender", 18, 24)) == 0

test_defender_facts_slice_19 if count(_survivors_in("defender", 19, 24)) == 0

test_defender_facts_slice_20 if count(_survivors_in("defender", 20, 24)) == 0

test_defender_facts_slice_21 if count(_survivors_in("defender", 21, 24)) == 0

test_defender_facts_slice_22 if count(_survivors_in("defender", 22, 24)) == 0

test_defender_facts_slice_23 if count(_survivors_in("defender", 23, 24)) == 0

test_entra_facts_slice_0 if count(_survivors_in("entra", 0, 37)) == 0

test_entra_facts_slice_1 if count(_survivors_in("entra", 1, 37)) == 0

test_entra_facts_slice_2 if count(_survivors_in("entra", 2, 37)) == 0

test_entra_facts_slice_3 if count(_survivors_in("entra", 3, 37)) == 0

test_entra_facts_slice_4 if count(_survivors_in("entra", 4, 37)) == 0

test_entra_facts_slice_5 if count(_survivors_in("entra", 5, 37)) == 0

test_entra_facts_slice_6 if count(_survivors_in("entra", 6, 37)) == 0

test_entra_facts_slice_7 if count(_survivors_in("entra", 7, 37)) == 0

test_entra_facts_slice_8 if count(_survivors_in("entra", 8, 37)) == 0

test_entra_facts_slice_9 if count(_survivors_in("entra", 9, 37)) == 0

test_entra_facts_slice_10 if count(_survivors_in("entra", 10, 37)) == 0

test_entra_facts_slice_11 if count(_survivors_in("entra", 11, 37)) == 0

test_entra_facts_slice_12 if count(_survivors_in("entra", 12, 37)) == 0

test_entra_facts_slice_13 if count(_survivors_in("entra", 13, 37)) == 0

test_entra_facts_slice_14 if count(_survivors_in("entra", 14, 37)) == 0

test_entra_facts_slice_15 if count(_survivors_in("entra", 15, 37)) == 0

test_entra_facts_slice_16 if count(_survivors_in("entra", 16, 37)) == 0

test_entra_facts_slice_17 if count(_survivors_in("entra", 17, 37)) == 0

test_entra_facts_slice_18 if count(_survivors_in("entra", 18, 37)) == 0

test_entra_facts_slice_19 if count(_survivors_in("entra", 19, 37)) == 0

test_entra_facts_slice_20 if count(_survivors_in("entra", 20, 37)) == 0

test_entra_facts_slice_21 if count(_survivors_in("entra", 21, 37)) == 0

test_entra_facts_slice_22 if count(_survivors_in("entra", 22, 37)) == 0

test_entra_facts_slice_23 if count(_survivors_in("entra", 23, 37)) == 0

test_entra_facts_slice_24 if count(_survivors_in("entra", 24, 37)) == 0

test_entra_facts_slice_25 if count(_survivors_in("entra", 25, 37)) == 0

test_entra_facts_slice_26 if count(_survivors_in("entra", 26, 37)) == 0

test_entra_facts_slice_27 if count(_survivors_in("entra", 27, 37)) == 0

test_entra_facts_slice_28 if count(_survivors_in("entra", 28, 37)) == 0

test_entra_facts_slice_29 if count(_survivors_in("entra", 29, 37)) == 0

test_entra_facts_slice_30 if count(_survivors_in("entra", 30, 37)) == 0

test_entra_facts_slice_31 if count(_survivors_in("entra", 31, 37)) == 0

test_entra_facts_slice_32 if count(_survivors_in("entra", 32, 37)) == 0

test_entra_facts_slice_33 if count(_survivors_in("entra", 33, 37)) == 0

test_entra_facts_slice_34 if count(_survivors_in("entra", 34, 37)) == 0

test_entra_facts_slice_35 if count(_survivors_in("entra", 35, 37)) == 0

test_entra_facts_slice_36 if count(_survivors_in("entra", 36, 37)) == 0

test_exchange_facts_slice_0 if count(_survivors_in("exchange", 0, 12)) == 0

test_exchange_facts_slice_1 if count(_survivors_in("exchange", 1, 12)) == 0

test_exchange_facts_slice_2 if count(_survivors_in("exchange", 2, 12)) == 0

test_exchange_facts_slice_3 if count(_survivors_in("exchange", 3, 12)) == 0

test_exchange_facts_slice_4 if count(_survivors_in("exchange", 4, 12)) == 0

test_exchange_facts_slice_5 if count(_survivors_in("exchange", 5, 12)) == 0

test_exchange_facts_slice_6 if count(_survivors_in("exchange", 6, 12)) == 0

test_exchange_facts_slice_7 if count(_survivors_in("exchange", 7, 12)) == 0

test_exchange_facts_slice_8 if count(_survivors_in("exchange", 8, 12)) == 0

test_exchange_facts_slice_9 if count(_survivors_in("exchange", 9, 12)) == 0

test_exchange_facts_slice_10 if count(_survivors_in("exchange", 10, 12)) == 0

test_exchange_facts_slice_11 if count(_survivors_in("exchange", 11, 12)) == 0

test_fabric_facts_slice_0 if count(_survivors_in("fabric", 0, 7)) == 0

test_fabric_facts_slice_1 if count(_survivors_in("fabric", 1, 7)) == 0

test_fabric_facts_slice_2 if count(_survivors_in("fabric", 2, 7)) == 0

test_fabric_facts_slice_3 if count(_survivors_in("fabric", 3, 7)) == 0

test_fabric_facts_slice_4 if count(_survivors_in("fabric", 4, 7)) == 0

test_fabric_facts_slice_5 if count(_survivors_in("fabric", 5, 7)) == 0

test_fabric_facts_slice_6 if count(_survivors_in("fabric", 6, 7)) == 0

test_intune_facts_slice_0 if count(_survivors_in("intune", 0, 4)) == 0

test_intune_facts_slice_1 if count(_survivors_in("intune", 1, 4)) == 0

test_intune_facts_slice_2 if count(_survivors_in("intune", 2, 4)) == 0

test_intune_facts_slice_3 if count(_survivors_in("intune", 3, 4)) == 0

test_purview_facts if count(_survivors("purview")) == 0

test_purview_ps_facts_slice_0 if count(_survivors_in("purview_ps", 0, 2)) == 0

test_purview_ps_facts_slice_1 if count(_survivors_in("purview_ps", 1, 2)) == 0

test_sharepoint_facts_slice_0 if count(_survivors_in("sharepoint", 0, 5)) == 0

test_sharepoint_facts_slice_1 if count(_survivors_in("sharepoint", 1, 5)) == 0

test_sharepoint_facts_slice_2 if count(_survivors_in("sharepoint", 2, 5)) == 0

test_sharepoint_facts_slice_3 if count(_survivors_in("sharepoint", 3, 5)) == 0

test_sharepoint_facts_slice_4 if count(_survivors_in("sharepoint", 4, 5)) == 0

test_teams_facts_slice_0 if count(_survivors_in("teams", 0, 9)) == 0

test_teams_facts_slice_1 if count(_survivors_in("teams", 1, 9)) == 0

test_teams_facts_slice_2 if count(_survivors_in("teams", 2, 9)) == 0

test_teams_facts_slice_3 if count(_survivors_in("teams", 3, 9)) == 0

test_teams_facts_slice_4 if count(_survivors_in("teams", 4, 9)) == 0

test_teams_facts_slice_5 if count(_survivors_in("teams", 5, 9)) == 0

test_teams_facts_slice_6 if count(_survivors_in("teams", 6, 9)) == 0

test_teams_facts_slice_7 if count(_survivors_in("teams", 7, 9)) == 0

test_teams_facts_slice_8 if count(_survivors_in("teams", 8, 9)) == 0

# attestations: an observation that is not the boolean true is not an attestation
# the attestations are checked in 8 slices (index modulo 8; 6 until 2026-12-07): three evaluations per attestation
_attestation_slice(k) := [i | some i, _ in F.attestations; i % 8 == k]

test_the_attestation_slices_cover_every_attestation if {
	sum([count(_attestation_slice(k)) | some k in numbers.range(0, 7)]) == count(F.attestations)
	every i, _ in F.attestations {
		i in _attestation_slice(i % 8)
	}
}

test_attestation_observed_must_be_boolean_true_slice_0 if {
	every i in _attestation_slice(0) {
		every nv in ["true", 1, null] {
			_failed(json.patch(F, [{"op": "replace", "path": ["attestations", i, "observed"], "value": nv}])) > 0
		}
	}
}

test_attestation_observed_must_be_boolean_true_slice_1 if {
	every i in _attestation_slice(1) {
		every nv in ["true", 1, null] {
			_failed(json.patch(F, [{"op": "replace", "path": ["attestations", i, "observed"], "value": nv}])) > 0
		}
	}
}

test_attestation_observed_must_be_boolean_true_slice_2 if {
	every i in _attestation_slice(2) {
		every nv in ["true", 1, null] {
			_failed(json.patch(F, [{"op": "replace", "path": ["attestations", i, "observed"], "value": nv}])) > 0
		}
	}
}

test_attestation_observed_must_be_boolean_true_slice_3 if {
	every i in _attestation_slice(3) {
		every nv in ["true", 1, null] {
			_failed(json.patch(F, [{"op": "replace", "path": ["attestations", i, "observed"], "value": nv}])) > 0
		}
	}
}

test_attestation_observed_must_be_boolean_true_slice_4 if {
	every i in _attestation_slice(4) {
		every nv in ["true", 1, null] {
			_failed(json.patch(F, [{"op": "replace", "path": ["attestations", i, "observed"], "value": nv}])) > 0
		}
	}
}

test_attestation_observed_must_be_boolean_true_slice_5 if {
	every i in _attestation_slice(5) {
		every nv in ["true", 1, null] {
			_failed(json.patch(F, [{"op": "replace", "path": ["attestations", i, "observed"], "value": nv}])) > 0
		}
	}
}

test_attestation_observed_must_be_boolean_true_slice_6 if {
	every i in _attestation_slice(6) {
		every nv in ["true", 1, null] {
			_failed(json.patch(F, [{"op": "replace", "path": ["attestations", i, "observed"], "value": nv}])) > 0
		}
	}
}

test_attestation_observed_must_be_boolean_true_slice_7 if {
	every i in _attestation_slice(7) {
		every nv in ["true", 1, null] {
			_failed(json.patch(F, [{"op": "replace", "path": ["attestations", i, "observed"], "value": nv}])) > 0
		}
	}
}

# Graph directory settings are strings; the numeric form of the same value reads the same
test_directory_settings_read_as_strings_or_numbers if {
	_failed(json.patch(F, [{"op": "replace", "path": "/entra/lockout", "value": {"settings_present": true, "threshold": 10, "duration_seconds": 60}}])) == 0
	_failed(json.patch(F, [{"op": "replace", "path": "/entra/lockout", "value": {"settings_present": true, "threshold": "10", "duration_seconds": "60"}}])) == 0
	_failed(json.patch(F, [{"op": "replace", "path": "/entra/lockout/threshold", "value": "ten"}])) == 1
	_failed(json.patch(F, [{"op": "replace", "path": "/entra/lockout/threshold", "value": "50"}])) == 1
}

# userDeviceQuota is an Int32 in Graph: a string, numeric or not, is not evidence
test_device_quota_must_be_a_number if {
	_failed(json.patch(F, [{"op": "replace", "path": "/entra/device_registration/user_device_quota", "value": "10"}])) == 1
	vs := data.cis_m365_v7.entra.violation with input as json.patch(F, [{"op": "replace", "path": "/entra/device_registration/user_device_quota", "value": "10"}])
	"CIS 5.1.4.2: evidence missing -- entra.device_registration.user_device_quota not collected or not of the expected type (this is not a pass)" in vs
}
