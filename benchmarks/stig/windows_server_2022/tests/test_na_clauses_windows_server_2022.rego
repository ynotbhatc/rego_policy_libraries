package stig.windows_server_2022_na_test

import rego.v1

# 2026-12-25 validation (finding 44): the check text's Not Applicable clauses, each tested both ways on the
# green fixture with one registry value broken (so the registry logic alone would be Open).

_status(id, inp) := s if {
	some f in data.stig.windows_server_2022.stig_assessment.findings with input as inp
	f.stig_id == id
	s := f.status
}

# WN22-MS-000140: NA for Exchange servers
test_na_wn22_ms_000140_0_fact_says_na if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"exchange_server": true}})
	_status("WN22-MS-000140", inp) == "Not_Applicable"
}

test_na_wn22_ms_000140_0_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"exchange_server": false}})
	_status("WN22-MS-000140", inp) != "Not_Applicable"
}

# WN22-SO-000380: NA for Server Core (and Nano Server) installations
test_na_wn22_so_000380_1_fact_says_na if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"installation_type": "Server Core"}})
	_status("WN22-SO-000380", inp) == "Not_Applicable"
}

test_na_wn22_so_000380_1_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"installation_type": "Server with Desktop Experience"}})
	_status("WN22-SO-000380", inp) != "Not_Applicable"
}

# WN22-SO-000360: NA for SharePoint hosts
test_na_wn22_so_000360_2_fact_says_na if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"sharepoint_server": true}})
	_status("WN22-SO-000360", inp) == "Not_Applicable"
}

test_na_wn22_so_000360_2_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"sharepoint_server": false}})
	_status("WN22-SO-000360", inp) != "Not_Applicable"
}

# WN22-CC-000140: NA for domain controllers
test_na_wn22_cc_000140_3_fact_says_na if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"domain_role": "domain_controller"}})
	_status("WN22-CC-000140", inp) == "Not_Applicable"
}

test_na_wn22_cc_000140_3_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"domain_role": "member"}})
	_status("WN22-CC-000140", inp) != "Not_Applicable"
}

# WN22-MS-000020: NA for domain controllers and standalone or nondomain-joined systems
test_na_wn22_ms_000020_4_fact_says_na if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"domain_role": "domain_controller"}})
	_status("WN22-MS-000020", inp) == "Not_Applicable"
}

test_na_wn22_ms_000020_4_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"domain_role": "member"}})
	_status("WN22-MS-000020", inp) != "Not_Applicable"
}

# WN22-CC-000080: NA for standalone or nondomain-joined systems
test_na_wn22_cc_000080_5_fact_says_na if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"domain_role": "standalone"}})
	_status("WN22-CC-000080", inp) == "Not_Applicable"
}

test_na_wn22_cc_000080_5_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"domain_role": "member"}})
	_status("WN22-CC-000080", inp) != "Not_Applicable"
}

# WN22-DC-000320: NA for systems that are not domain controllers
test_na_wn22_dc_000320_6_fact_says_na if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"domain_role": "member"}})
	_status("WN22-DC-000320", inp) == "Not_Applicable"
}

test_na_wn22_dc_000320_6_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"domain_role": "domain_controller"}})
	_status("WN22-DC-000320", inp) != "Not_Applicable"
}

# WN22-CC-000300: NA for classified systems
test_na_wn22_cc_000300_7_fact_says_na if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"classification": "secret"}})
	_status("WN22-CC-000300", inp) == "Not_Applicable"
}

test_na_wn22_cc_000300_7_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"classification": "unclassified"}})
	_status("WN22-CC-000300", inp) != "Not_Applicable"
}

# WN22-CC-000270: NA for systems that write events directly to an audit server
test_na_wn22_cc_000270_8_fact_says_na if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"events_written_to_audit_server": true}})
	_status("WN22-CC-000270", inp) == "Not_Applicable"
}

test_na_wn22_cc_000270_8_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"events_written_to_audit_server": false}})
	_status("WN22-CC-000270", inp) != "Not_Applicable"
}

# WN22-00-000390: NA for systems where the SMBv1 feature is removed (the SMBv1 feature rule is configured)
test_na_wn22_00_000390_9_fact_says_na if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"smb1_feature_removed": true}})
	_status("WN22-00-000390", inp) == "Not_Applicable"
}

test_na_wn22_00_000390_9_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"smb1_feature_removed": false}})
	_status("WN22-00-000390", inp) != "Not_Applicable"
}

test_na_without_system_info_nothing_is_not_applicable if {
	inp := object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}})
	fs := data.stig.windows_server_2022.stig_assessment.findings with input as inp
	count([f | some f in fs; f.status == "Not_Applicable"]) == 0
}

# every rule of the release has a check, so a host with nothing open is compliant; one open rule outside the registry is enough
test_na_whole_standard_is_assessed if {
	r := data.stig.windows_server_2022.main.compliance_report with input as data.stig.windows_server_2022_test.green_fixture
	r.assessed_controls == r.standard_total
	r.compliant == true
	one := json.remove(data.stig.windows_server_2022_test.green_fixture, ["/attest/wn22_00_000010_met"])
	s := data.stig.windows_server_2022.main.compliance_report with input as one
	s.compliant == false
	{f.stig_id | some f in s.open_findings} == {"WN22-00-000010"}
}

# 2026-12-25 security review: Not_Applicable only for a classified level on the allowlist
test_na_classification_allowlist if {
	every c in ["secret", " SECRET ", "Top Secret", "confidential"] {
		_status("WN22-CC-000300", object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"classification": c}})) == "Not_Applicable"
	}
}

test_na_classification_other_words_are_evaluated if {
	every c in ["", "unknown", "unclassified ", "UNCLASSIFIED", "cui"] {
		_status("WN22-CC-000300", object.union(data.stig.windows_server_2022_test.green_fixture, {"registry": {}, "system_info": {"classification": c}})) != "Not_Applicable"
	}
}
