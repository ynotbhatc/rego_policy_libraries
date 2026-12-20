package digital_sovereignty.unassessed_test

import rego.v1

import data.digital_sovereignty.all_pass_test
import data.digital_sovereignty.evidence
import data.digital_sovereignty.main

# A control nobody could assess is not a passed control (scripts/check_bad_input_fails.py, unassessed-pass).
# total_controls is the number of controls the eleven domains evaluate (their report.controls), failed_controls the
# number not met, passed_controls the rest.
test_no_evidence_passes_no_control if {
	every inp in [{}, {"network_infrastructure": null, "cloud_resources": null, "personnel": null}, {"network_infrastructure": {}}] {
		r := main.compliance_report with input as inp
		r.total_controls == 142
		r.passed_controls == 0
		r.failed_controls == r.total_controls
		r.compliant == false
	}
}

test_no_input_document_passes_no_control if {
	r := main.compliance_report
	r.passed_controls == 0
	r.failed_controls == r.total_controls
}

test_all_pass_counts_agree if {
	r := main.compliance_report with input as all_pass_test.digital_sovereignty_all_pass
	r.total_controls == 142
	r.failed_controls == 0
	r.passed_controls == 142
}

# Without network_infrastructure nothing says there is no CDN (IS-016); with it and no cdn, that is the answer.
test_no_cdn_needs_network_infrastructure_evidence if {
	inp := json.remove(all_pass_test.digital_sovereignty_all_pass, ["network_infrastructure"])
	r := main.compliance_report with input as inp
	"IS-016" in {v.control | some v in r.violations}
}

test_no_cdn_with_network_infrastructure_passes if {
	inp := json.remove(all_pass_test.digital_sovereignty_all_pass, ["network_infrastructure/cdn"])
	r := main.compliance_report with input as inp
	not "IS-016" in {v.control | some v in r.violations}
}

# Removing one list section the controls read drops the passed count by at least the controls that read it.
test_removed_section_fails_every_control_that_reads_it if {
	every _, specs in evidence._lists {
		every spec in specs {
			path := split(spec[0], ".")
			inp := json.remove(all_pass_test.digital_sovereignty_all_pass, [concat("/", path)])
			r := main.compliance_report with input as inp
			r.failed_controls >= count(spec[1])
			r.passed_controls == r.total_controls - r.failed_controls
		}
	}
}

# Rows of nulls, and null in the approved list, are not a jurisdiction, a resource id or a country: DR-003, DR-004
# and DR-012 did not pass on them (null was an approved jurisdiction and a known resource id).
test_null_rows_and_null_jurisdictions_pass_no_control if {
	inp := {
		"approved_jurisdictions": [null],
		"approved_cloud_regions": [null],
		"cloud_resources": [{"resource_id": null, "country": null, "region": null, "stores_regulated_data": null}],
		"backup_configurations": [{"resource_id": null, "backup_country": null, "offsite_country": null}],
		"dr_configurations": [{"resource_id": null, "dr_country": null}],
	}
	r := main.compliance_report with input as inp
	every c in ["DR-003", "DR-004", "DR-012"] {
		some v in r.violations
		v.control == c
	}
}

# [null] is no approved jurisdiction in any domain (it made a row with a null country count as inside): the fixture
# with its list replaced by [null] fails every control that compares a country with the list.
test_null_approved_jurisdictions_is_not_a_jurisdiction if {
	inp := object.union(all_pass_test.digital_sovereignty_all_pass, {"approved_jurisdictions": [null, true, ""]})
	r := main.compliance_report with input as inp
	r.compliant == false
	r.failed_controls > 20
}
