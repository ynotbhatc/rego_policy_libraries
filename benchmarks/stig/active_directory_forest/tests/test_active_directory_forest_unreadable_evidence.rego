package stig.active_directory_forest_unreadable_evidence_test

import rego.v1

# Written by tools/stig_generators/evidence_guard.py: one value that cannot be read per place the guard covers, on an
# input where the rule passed before the guard. Each case: the test input, the damage and the rule that must be Open.

_core_base := {"ad_forest": {"approved_time_sources": ["tick.example.mil", "tock.example.mil"], "directory_service": {"distinguishedName": "CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,DC=example,DC=com", "dsHeuristics": "0000000001"}, "host_is_root_pdc_emulator": true, "schema_acl": [{"access_type": "Allow", "identity": "NT AUTHORITY\\Authenticated Users", "rights": "GenericRead"}, {"access_type": "Allow", "identity": "NT AUTHORITY\\SYSTEM", "rights": "GenericAll"}, {"access_type": "Allow", "identity": "EXAMPLE\\Enterprise Read-only Domain Controllers", "object_type": "Replicating Directory Changes", "rights": "ExtendedRight"}, {"access_type": "Allow", "identity": "EXAMPLE\\Schema Admins", "rights": "CreateChild, Self, WriteProperty, GenericRead, WriteDacl, WriteOwner, ExtendedRight"}, {"access_type": "Allow", "identity": "BUILTIN\\Administrators", "object_type": "1131f6ac-9c07-11d1-f79f-00c04fc2dcd2", "rights": "ExtendedRight"}, {"access_type": "Allow", "identity": "EXAMPLE\\Enterprise Domain Controllers", "object_type": "Replication Synchronization", "rights": "ExtendedRight"}], "schema_admins": []}, "adcs": {"installed": true, "templates": [{"enrollee_supplies_subject": true, "manual_approval_required": true, "name": "WebServerManual"}, {"enrollee_supplies_subject": false, "name": "User"}]}, "attest": {"adcs_managed_from_tier0_paw": true, "schema_changes_configuration_managed": true}, "collection_status": {"adcs_templates": "ok"}, "w32time": {"ntp_server": "tick.example.mil,0x9 tock.example.mil,0x9", "type": "NTP"}}

_core_cases := [
	{"at": "ad_forest.approved_time_sources[]", "damage": "blank", "rule": "AD.0295", "finding": "finding_r_ad_0295", "patch": [{"op": "add", "path": "/ad_forest/approved_time_sources/-", "value": ""}]},
	{"at": "ad_forest.approved_time_sources[]", "damage": "number", "rule": "AD.0295", "finding": "finding_r_ad_0295", "patch": [{"op": "add", "path": "/ad_forest/approved_time_sources/-", "value": 7}]},
	{"at": "ad_forest.approved_time_sources[]", "damage": "object", "rule": "AD.0295", "finding": "finding_r_ad_0295", "patch": [{"op": "add", "path": "/ad_forest/approved_time_sources/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "ad_forest.directory_service.dsHeuristics", "damage": "null", "rule": "AD.0230", "finding": "finding_r_ad_0230", "patch": [{"op": "replace", "path": "/ad_forest/directory_service/dsHeuristics", "value": null}]},
	{"at": "ad_forest.schema_acl[].rights", "damage": "unknown", "rule": "DS00.3140_AD", "finding": "finding_r_ds00_3140_ad", "patch": [{"op": "replace", "path": "/ad_forest/schema_acl", "value": [{"access_type": "Allow", "identity": "NT AUTHORITY\\Authenticated Users", "rights": "GenericRead"}, {"access_type": "Allow", "identity": "NT AUTHORITY\\SYSTEM", "rights": "GenericAll"}, {"access_type": "Allow", "identity": "EXAMPLE\\Enterprise Read-only Domain Controllers", "object_type": "Replicating Directory Changes", "rights": "ExtendedRight"}, {"access_type": "Allow", "identity": "EXAMPLE\\Schema Admins", "rights": "banana"}]}]},
]

test_core_unreadable_evidence_is_open_1 if {
	every c in array.slice(_core_cases, 0, 15) {
		f := data.stig.active_directory_forest.core._judged(data.stig.active_directory_forest.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}
