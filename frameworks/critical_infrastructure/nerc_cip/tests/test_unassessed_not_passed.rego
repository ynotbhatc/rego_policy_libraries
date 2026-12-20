package nerc_cip.unassessed_test

import rego.v1

# A control nobody could assess is not a passed control (scripts/check_bad_input_fails.py, unassessed-pass). A row
# that states no impact categorization, criticality or access scope is not "out of scope": the checks that scope on
# it judge it or fail, so none of these documents passes a control.
_system := {"system_id": null, "impact_categorization": null}

_docs := {
	"cip_002": {"bes_cyber_systems": [_system], "attachment1": {}},
	"cip_004": {"personnel": [{"person_id": null, "access_level": null, "employment_status": null}]},
	"cip_005": {"bes_cyber_systems": [_system]},
	"cip_006": {"bes_cyber_systems": [_system], "personnel": [{"access_level": null}], "standalone_bes_cyber_assets": [{"impact_categorization": null}]},
	"cip_007": {"bes_cyber_systems": [_system]},
	"cip_009": {"bes_cyber_systems": [_system]},
	"cip_010": {"bes_cyber_systems": [_system]},
	"cip_013": {"vendors": [{"vendor_id": null, "criticality_level": null}]},
}

test_null_scope_rows_pass_nothing if {
	every name, doc in _docs {
		r := data.nerc_cip[name].compliance_report with input as doc
		r.passed_controls == 0
		r.failed_controls == r.total_controls
		r.compliant == false
	}
}

# A roster whose rows state no readable scope is unassessed; one row that states it (here "active", no access) is
# the evidence the termination checks need.
test_roster_without_readable_scope_fails_termination_checks if {
	r := data.nerc_cip.cip_004.report with input as {"personnel": [{"access_level": "false", "employment_status": "no"}]}
	not r.requirements.R5_1_revocation_timely
	not r.requirements.R5_4_shared_accounts_managed
}

test_no_input_document_passes_nothing if {
	every name, _ in _docs {
		r := data.nerc_cip[name].compliance_report
		r.passed_controls == 0
	}
}
