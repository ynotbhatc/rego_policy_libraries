package governance.geisa.bad_input_test

import rego.v1

import data.governance.geisa.adm
import data.governance.geisa.api
import data.governance.geisa.compliance
import data.governance.geisa.lee
import data.governance.geisa.vee

# Bad input never passes (issue #301): the pillar reports are defined and not compliant with no input document,
# ADM needs the manifest's applicationId, and VEE takes "not required" only from the boolean false.

# --- no input document at all (no `with input`): every report is defined and not compliant -------------------

test_reports_defined_without_input_document if {
	adm.compliance_report.compliant == false
	api.compliance_report.compliant == false
	lee.compliance_report.compliant == false
	vee.compliance_report.compliant == false
	compliance.compliance_report.compliant == false
}

# --- ADM: manifest.applicationId ----------------------------------------------------------------------------

adm_pass := {
	"manifest": {"applicationId": "app.demo"},
	"lwm2m": {
		"registered": true,
		"version": "1.1",
		"registered_objects": ["/9/0"],
		"object9": {"pkg_name": "app.demo", "update_state": 4, "update_result": 1, "activation_state": 1},
	},
}

test_adm_pass_fixture if {
	adm.compliant with input as adm_pass
	count(adm.violations) == 0 with input as adm_pass
}

_adm_missing := "ADM: evidence missing - manifest.applicationId not collected; Object9 pkg_name cannot be matched to the manifest"

test_adm_manifest_absent if {
	inp := json.patch(adm_pass, [{"op": "remove", "path": "/manifest"}])
	not adm.compliant with input as inp
	adm.violations[_adm_missing] with input as inp
}

test_adm_manifest_null if {
	inp := json.patch(adm_pass, [{"op": "replace", "path": "/manifest", "value": null}])
	not adm.compliant with input as inp
	adm.violations[_adm_missing] with input as inp
}

test_adm_application_id_absent if {
	inp := json.patch(adm_pass, [{"op": "remove", "path": "/manifest/applicationId"}])
	not adm.compliant with input as inp
	adm.violations[_adm_missing] with input as inp
}

test_adm_application_id_not_a_string if {
	inp := json.patch(adm_pass, [{"op": "replace", "path": "/manifest/applicationId", "value": 7}])
	not adm.compliant with input as inp
	adm.violations["ADM: evidence invalid - manifest.applicationId is not a string (got number)"] with input as inp
}

test_adm_application_id_mismatch_still_reported if {
	inp := json.patch(adm_pass, [{"op": "replace", "path": "/manifest/applicationId", "value": "other.app"}])
	not adm.compliant with input as inp
	adm.violations["ADM: Object9 pkg_name 'app.demo' does not match manifest applicationId 'other.app'"] with input as inp
}

# --- VEE: discovery_response.pillars.vee --------------------------------------------------------------------

vee_not_required := {"discovery_response": {"pillars": {"vee": false}}, "container": {"runtime": "crun"}}

vee_required := {"discovery_response": {"pillars": {"vee": true}}, "container": {"runtime": "kata"}}

test_vee_false_is_not_required if {
	r := vee.compliance_report with input as vee_not_required
	r.compliant == true
	r.vee_status == "not_required"
	r.violation_count == 0
}

test_vee_true_with_capable_runtime if {
	r := vee.compliance_report with input as vee_required
	r.compliant == true
	r.vee_status == "required_and_compliant"
}

test_vee_true_with_other_runtime_fails if {
	inp := json.patch(vee_required, [{"op": "replace", "path": "/container/runtime", "value": "crun"}])
	not vee.compliant with input as inp
}

test_vee_flag_absent if {
	inp := json.patch(vee_not_required, [{"op": "remove", "path": "/discovery_response/pillars/vee"}])
	r := vee.compliance_report with input as inp
	r.compliant == false
	r.vee_status == "not_determined"
	r.violations["VEE: evidence missing - discovery_response.pillars.vee not collected"]
}

test_vee_flag_null if {
	inp := json.patch(vee_not_required, [{"op": "replace", "path": "/discovery_response/pillars/vee", "value": null}])
	not vee.compliant with input as inp
	vee.violations["VEE: evidence missing - discovery_response.pillars.vee not collected"] with input as inp
}

test_vee_discovery_response_null if {
	inp := json.patch(vee_not_required, [{"op": "replace", "path": "/discovery_response", "value": null}])
	not vee.compliant with input as inp
	vee.violations["VEE: evidence missing - discovery_response.pillars.vee not collected"] with input as inp
}

test_vee_flag_strings_and_numbers_are_invalid if {
	every bad in ["false", "true", "no"] {
		inp := json.patch(vee_not_required, [{"op": "replace", "path": "/discovery_response/pillars/vee", "value": bad}])
		not vee.compliant with input as inp
		vee.violations["VEE: evidence invalid - discovery_response.pillars.vee is not a boolean (got string)"] with input as inp
	}
	inp1 := json.patch(vee_not_required, [{"op": "replace", "path": "/discovery_response/pillars/vee", "value": 1}])
	not vee.compliant with input as inp1
	vee.violations["VEE: evidence invalid - discovery_response.pillars.vee is not a boolean (got number)"] with input as inp1
}
