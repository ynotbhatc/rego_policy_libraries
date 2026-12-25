package stig.windows_server_2019_na_test

import data.stig.windows_server_2019
import rego.v1

# 2026-12-25 validation (finding 44): the check text's Not Applicable clauses, each tested both ways on the
# green fixture with one registry value broken (so the registry logic alone would be Open).

_status(id, inp) := s if {
	some f in data.stig.windows_server_2019.stig_assessment.findings with input as inp
	f.stig_id == id
	s := f.status
}

# WN19-SO-000380: NA for Server Core (and Nano Server) installations
test_na_wn19_so_000380_0_fact_says_na if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"installation_type": "Server Core"}})
	_status("WN19-SO-000380", inp) == "Not_Applicable"
}

test_na_wn19_so_000380_0_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"installation_type": "Server with Desktop Experience"}})
	_status("WN19-SO-000380", inp) != "Not_Applicable"
}

# WN19-SO-000360: NA for SharePoint hosts
test_na_wn19_so_000360_1_fact_says_na if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"sharepoint_server": true}})
	_status("WN19-SO-000360", inp) == "Not_Applicable"
}

test_na_wn19_so_000360_1_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"sharepoint_server": false}})
	_status("WN19-SO-000360", inp) != "Not_Applicable"
}

# WN19-CC-000140: NA for domain controllers
test_na_wn19_cc_000140_2_fact_says_na if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"domain_role": "domain_controller"}})
	_status("WN19-CC-000140", inp) == "Not_Applicable"
}

test_na_wn19_cc_000140_2_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"domain_role": "member"}})
	_status("WN19-CC-000140", inp) != "Not_Applicable"
}

# WN19-MS-000020: NA for domain controllers and standalone or nondomain-joined systems
test_na_wn19_ms_000020_3_fact_says_na if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"domain_role": "domain_controller"}})
	_status("WN19-MS-000020", inp) == "Not_Applicable"
}

test_na_wn19_ms_000020_3_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"domain_role": "member"}})
	_status("WN19-MS-000020", inp) != "Not_Applicable"
}

# WN19-CC-000080: NA for standalone or nondomain-joined systems
test_na_wn19_cc_000080_4_fact_says_na if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"domain_role": "standalone"}})
	_status("WN19-CC-000080", inp) == "Not_Applicable"
}

test_na_wn19_cc_000080_4_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"domain_role": "member"}})
	_status("WN19-CC-000080", inp) != "Not_Applicable"
}

# WN19-DC-000320: NA for systems that are not domain controllers
test_na_wn19_dc_000320_5_fact_says_na if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"domain_role": "member"}})
	_status("WN19-DC-000320", inp) == "Not_Applicable"
}

test_na_wn19_dc_000320_5_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"domain_role": "domain_controller"}})
	_status("WN19-DC-000320", inp) != "Not_Applicable"
}

# WN19-CC-000300: NA for classified systems
test_na_wn19_cc_000300_6_fact_says_na if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"classification": "secret"}})
	_status("WN19-CC-000300", inp) == "Not_Applicable"
}

test_na_wn19_cc_000300_6_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"classification": "unclassified"}})
	_status("WN19-CC-000300", inp) != "Not_Applicable"
}

# WN19-CC-000270: NA for systems that write events directly to an audit server
test_na_wn19_cc_000270_7_fact_says_na if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"events_written_to_audit_server": true}})
	_status("WN19-CC-000270", inp) == "Not_Applicable"
}

test_na_wn19_cc_000270_7_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"events_written_to_audit_server": false}})
	_status("WN19-CC-000270", inp) != "Not_Applicable"
}

# WN19-00-000390: NA for systems where the SMBv1 feature is removed (the SMBv1 feature rule is configured)
test_na_wn19_00_000390_8_fact_says_na if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"smb1_feature_removed": true}})
	_status("WN19-00-000390", inp) == "Not_Applicable"
}

test_na_wn19_00_000390_8_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"smb1_feature_removed": false}})
	_status("WN19-00-000390", inp) != "Not_Applicable"
}

test_na_without_system_info_nothing_is_not_applicable if {
	inp := object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}})
	fs := data.stig.windows_server_2019.stig_assessment.findings with input as inp
	count([f | some f in fs; f.status == "Not_Applicable"]) == 0
}

# decision 1: the registry subset passing is not a STIG pass
test_na_subset_pass_is_not_compliant if {
	r := data.stig.windows_server_2019.main.compliance_report with input as data.stig.windows_server_2019_test.green_fixture
	r.failed_controls == 0
	r.assessed_controls < r.standard_total
	r.compliant == false
}

# 2026-12-25 security review: Not_Applicable only for a classified level on the allowlist
test_na_classification_allowlist if {
	every c in ["secret", " SECRET ", "Top Secret", "confidential"] {
		_status("WN19-CC-000300", object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"classification": c}})) == "Not_Applicable"
	}
}

test_na_classification_other_words_are_evaluated if {
	every c in ["", "unknown", "unclassified ", "UNCLASSIFIED", "cui"] {
		_status("WN19-CC-000300", object.union(data.stig.windows_server_2019_test.green_fixture, {"registry": {}, "system_info": {"classification": c}})) != "Not_Applicable"
	}
}
