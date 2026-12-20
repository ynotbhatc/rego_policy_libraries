# Control counts of the report contract for batch D: passed + failed (+ not applicable) = total, failed 0 when
# compliant, passed 0 and failed = total (minus not applicable) on empty input, a missing fact moves controls from passed to failed.
package report_counts_d_test

import rego.v1

_first_id(obj) := sort([k | some k, _ in obj])[0]

# ---- Essential Eight ----
_e8_all := {"essential_eight": {s: {"requirements": {id: true | some id, _ in reqs}} |
	some s, reqs in {
		"application_control": data.essential_eight.application_control.requirements,
		"patch_applications": data.essential_eight.patch_applications.requirements,
		"office_macros": data.essential_eight.office_macros.requirements,
		"user_application_hardening": data.essential_eight.user_application_hardening.requirements,
		"restrict_admin_privileges": data.essential_eight.restrict_admin_privileges.requirements,
		"patch_operating_systems": data.essential_eight.patch_operating_systems.requirements,
		"multi_factor_authentication": data.essential_eight.multi_factor_authentication.requirements,
		"regular_backups": data.essential_eight.regular_backups.requirements,
	}
}}

test_essential_eight_counts if {
	g := data.essential_eight.main.compliance_report with input as _e8_all
	g.compliant == true
	g.failed_controls == 0
	g.passed_controls == g.total_controls
	g.total_controls > 0

	ids := sort([id | some id, _ in data.essential_eight.application_control.requirements])
	part := object.union(_e8_all, {"essential_eight": {"application_control": {"requirements": {ids[0]: false, ids[1]: false}}}})
	p := data.essential_eight.main.compliance_report with input as part
	p.compliant == false
	p.failed_controls == 2
	p.passed_controls == p.total_controls - 2

	e := data.essential_eight.main.compliance_report with input as {}
	e.compliant == false
	e.passed_controls == 0
	e.failed_controls == e.total_controls
}

# ---- Zero Trust ----
test_zero_trust_counts if {
	good := data.zero_trust.main_test.all_true
	g := data.zero_trust.main.compliance_report with input as good
	g.compliant == true
	g.failed_controls == 0
	g.passed_controls == g.total_controls

	part := json.remove(good, ["zero_trust/identity/criteria/ID-1"])
	p := data.zero_trust.main.compliance_report with input as part
	p.compliant == false
	p.failed_controls == 1
	p.passed_controls == p.total_controls - 1

	e := data.zero_trust.main.compliance_report with input as {}
	e.compliant == false
	e.passed_controls == 0
	e.failed_controls == e.total_controls
}

# ---- IRS 1075 ----
test_irs_1075_counts if {
	good := data.irs_1075.main_test.all_true
	g := data.irs_1075.main.compliance_report with input as good
	g.compliant == true
	g.failed_controls == 0
	g.passed_controls == g.total_controls

	part := json.remove(good, ["irs_1075/recordkeeping/requirements/RK-1", "irs_1075/computer_security/requirements/CS-1"])
	p := data.irs_1075.main.compliance_report with input as part
	p.compliant == false
	p.failed_controls == 2
	p.passed_controls == p.total_controls - 2

	e := data.irs_1075.main.compliance_report with input as {}
	e.compliant == false
	e.passed_controls == 0
	e.failed_controls == e.total_controls
}

# ---- NIST SSDF (one task can have two findings: PS.1.1) ----
test_nist_ssdf_counts if {
	good := data.nist_ssdf.main_test.compliant_input
	g := data.nist_ssdf.main.compliance_report with input as good
	g.compliant == true
	g.failed_controls == 0
	g.passed_controls == g.total_controls
	g.failing_controls == 0

	part := json.remove(good, ["organization/roles_defined", "toolchain/specified"])
	p := data.nist_ssdf.main.compliance_report with input as part
	p.compliant == false
	p.failed_controls == 2
	p.passed_controls == p.total_controls - 2

	e := data.nist_ssdf.main.compliance_report with input as {}
	e.compliant == false
	e.passed_controls == 0
	e.failed_controls == e.total_controls
	e.total_controls == 42
}

# ---- Maritime 33 CFR 101 Subpart F ----
test_maritime_counts if {
	good := data.maritime_33cfr101f.main_test.all_pass_input
	g := data.maritime_33cfr101f.main.compliance_report with input as good
	g.compliant == true
	g.failed_controls == 0
	g.passed_controls == g.total_controls
	g.total_controls == 105

	id := _first_id(good.maritime_33cfr101f.obligations)
	part := json.remove(good, [concat("/", ["maritime_33cfr101f", "obligations", id])])
	p := data.maritime_33cfr101f.main.compliance_report with input as part
	p.compliant == false
	p.failed_controls == 1
	p.passed_controls == 104

	unk := json.patch(good, [{"op": "add", "path": "/maritime_33cfr101f/obligations/not-an-id", "value": true}])
	u := data.maritime_33cfr101f.main.compliance_report with input as unk
	u.compliant == false
	u.failed_controls == 1
	u.passed_controls == 105
	u.total_controls == 106

	e := data.maritime_33cfr101f.main.compliance_report with input as {}
	e.compliant == false
	e.passed_controls == 0
	e.failed_controls == e.total_controls
}

# ---- NISPOM (rows gated on declared flags) ----
test_nispom_counts if {
	good := data.nispom.main_test.all_pass_input
	g := data.nispom.main.compliance_report with input as good
	g.compliant == true
	g.failed_controls == 0
	g.not_applicable_controls == 0
	g.passed_controls == g.total_controls

	# a flag declared false: its rows are not applicable, not passed; everything else still passes
	na := json.patch(good, [{"op": "replace", "path": "/nispom/handles_nnpi", "value": false}])
	n := data.nispom.main.compliance_report with input as na
	n.compliant == true
	n.not_applicable_controls > 0
	n.failed_controls == 0
	n.passed_controls + n.not_applicable_controls == n.total_controls

	# a flag left undeclared is a violation and its rows are failed, not skipped
	un := json.remove(good, ["nispom/handles_nnpi"])
	u := data.nispom.main.compliance_report with input as un
	u.compliant == false
	u.not_applicable_controls == 0
	u.failed_controls == n.not_applicable_controls
	u.passed_controls == u.total_controls - u.failed_controls

	e := data.nispom.main.compliance_report with input as {}
	e.compliant == false
	e.passed_controls == 0
	e.not_applicable_controls == 0
	e.failed_controls == e.total_controls
}

# ---- NRC 10 CFR 73.54 ----
test_nrc_73_54_counts if {
	good := data.nrc_73_54.main_test.all_pass_input
	g := data.nrc_73_54.main.compliance_report with input as good
	g.compliant == true
	g.failed_controls == 0
	g.passed_controls == g.total_controls

	id := _first_id(good.nrc_73_54.paragraphs)
	part := json.patch(good, [{"op": "replace", "path": concat("/", ["/nrc_73_54/paragraphs", id]), "value": false}])
	p := data.nrc_73_54.main.compliance_report with input as part
	p.compliant == false
	p.failed_controls == 1
	p.passed_controls == p.total_controls - 1

	e := data.nrc_73_54.main.compliance_report with input as {}
	e.compliant == false
	e.passed_controls == 0
	e.failed_controls == e.total_controls
}

# ---- UK DPA 2018 ----
test_uk_dpa_2018_counts if {
	good := data.uk_dpa_2018.main_test.all_pass_input
	g := data.uk_dpa_2018.main.compliance_report with input as good
	g.compliant == true
	g.failed_controls == 0
	g.not_applicable_controls == 0
	g.passed_controls == g.total_controls

	na := json.patch(good, [{"op": "replace", "path": "/uk_dpa_2018/scope/exam_data", "value": false}])
	n := data.uk_dpa_2018.main.compliance_report with input as na
	n.compliant == true
	n.not_applicable_controls > 0
	n.failed_controls == 0
	n.passed_controls + n.not_applicable_controls == n.total_controls

	un := json.remove(good, ["uk_dpa_2018/scope/exam_data"])
	u := data.uk_dpa_2018.main.compliance_report with input as un
	u.compliant == false
	u.failed_controls == n.not_applicable_controls
	u.passed_controls == u.total_controls - u.failed_controls

	e := data.uk_dpa_2018.main.compliance_report with input as {}
	e.compliant == false
	e.passed_controls == 0
	e.not_applicable_controls == 0
	e.failed_controls == e.total_controls
}
