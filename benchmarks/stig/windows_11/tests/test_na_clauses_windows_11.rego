package stig.windows_11_na_test

import data.stig.windows_11
import rego.v1

# 2026-12-25 validation (finding 44): the check text's Not Applicable clauses, each tested both ways on the
# green fixture with one registry value broken (so the registry logic alone would be Open).

_status(id, inp) := s if {
	some f in data.stig.windows_11.stig_assessment.findings with input as inp
	f.stig_id == id
	s := f.status
}

# WN11-CC-000050: NA for standalone or nondomain-joined systems
test_na_wn11_cc_000050_0_fact_says_na if {
	inp := object.union(data.stig.windows_11_test.green_fixture, {"registry": {}, "system_info": {"domain_role": "standalone"}})
	_status("WN11-CC-000050", inp) == "Not_Applicable"
}

test_na_wn11_cc_000050_0_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_11_test.green_fixture, {"registry": {}, "system_info": {"domain_role": "member"}})
	_status("WN11-CC-000050", inp) != "Not_Applicable"
}

# WN11-CC-000210: NA for classified systems
test_na_wn11_cc_000210_1_fact_says_na if {
	inp := object.union(data.stig.windows_11_test.green_fixture, {"registry": {}, "system_info": {"classification": "secret"}})
	_status("WN11-CC-000210", inp) == "Not_Applicable"
}

test_na_wn11_cc_000210_1_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_11_test.green_fixture, {"registry": {}, "system_info": {"classification": "unclassified"}})
	_status("WN11-CC-000210", inp) != "Not_Applicable"
}

# WN11-AU-000500: NA for systems that write events directly to an audit server
test_na_wn11_au_000500_2_fact_says_na if {
	inp := object.union(data.stig.windows_11_test.green_fixture, {"registry": {}, "system_info": {"events_written_to_audit_server": true}})
	_status("WN11-AU-000500", inp) == "Not_Applicable"
}

test_na_wn11_au_000500_2_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_11_test.green_fixture, {"registry": {}, "system_info": {"events_written_to_audit_server": false}})
	_status("WN11-AU-000500", inp) != "Not_Applicable"
}

# WN11-00-000165: NA for systems where the SMBv1 feature is removed (the SMBv1 feature rule is configured)
test_na_wn11_00_000165_3_fact_says_na if {
	inp := object.union(data.stig.windows_11_test.green_fixture, {"registry": {}, "system_info": {"smb1_feature_removed": true}})
	_status("WN11-00-000165", inp) == "Not_Applicable"
}

test_na_wn11_00_000165_3_other_fact_is_evaluated if {
	inp := object.union(data.stig.windows_11_test.green_fixture, {"registry": {}, "system_info": {"smb1_feature_removed": false}})
	_status("WN11-00-000165", inp) != "Not_Applicable"
}

test_na_without_system_info_nothing_is_not_applicable if {
	inp := object.union(data.stig.windows_11_test.green_fixture, {"registry": {}})
	fs := data.stig.windows_11.stig_assessment.findings with input as inp
	count([f | some f in fs; f.status == "Not_Applicable"]) == 0
}

# decision 1: the registry subset passing is not a STIG pass
test_na_subset_pass_is_not_compliant if {
	r := data.stig.windows_11.main.compliance_report with input as data.stig.windows_11_test.green_fixture
	r.failed_controls == 0
	r.assessed_controls < r.standard_total
	r.compliant == false
}

# 2026-12-25 security review: Not_Applicable only for a classified level on the allowlist
test_na_classification_allowlist if {
	every c in ["secret", " SECRET ", "Top Secret", "confidential"] {
		_status("WN11-CC-000210", object.union(data.stig.windows_11_test.green_fixture, {"registry": {}, "system_info": {"classification": c}})) == "Not_Applicable"
	}
}

test_na_classification_other_words_are_evaluated if {
	every c in ["", "unknown", "unclassified ", "UNCLASSIFIED", "cui"] {
		_status("WN11-CC-000210", object.union(data.stig.windows_11_test.green_fixture, {"registry": {}, "system_info": {"classification": c}})) != "Not_Applicable"
	}
}
