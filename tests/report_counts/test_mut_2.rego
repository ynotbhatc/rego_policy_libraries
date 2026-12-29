# Mutation tests of the control counts (batch: bsi_c5 ... nist_ssdf). A passing input is damaged one fact at a time: the fact
# deleted, null, the string "true", a number, an unknown id added, a whole section removed. For every damaged input
#   passed + failed + not applicable == total, no number is negative,
#   compliant is false exactly when failed >= 1, and compliant is false exactly when there is a violation;
# for a deleted or damaged control fact at least one control is failed and the passed count is below the total.
# A failed control is never dropped because the finding about it names an unknown or another id form.
package report_counts_mut_2_test

import rego.v1

_tic_groups := ["data_protection", "dns", "email", "enterprise", "files", "identity", "intrusion_detection", "networking", "resiliency", "services", "ucc", "web"]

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

_na(r) := object.get(r, "not_applicable_controls", 0)

# the invariants every report holds, whatever the input
_ok(r) if {
	r.passed_controls >= 0
	r.failed_controls >= 0
	_na(r) >= 0
	(r.passed_controls + r.failed_controls) + _na(r) == r.total_controls
	r.compliant == (r.failed_controls == 0)
	r.compliant == (count(r.violations) == 0)
}

# damaged: not compliant, at least one control failed, not everything passed
_damaged(r) if {
	_ok(r)
	r.compliant == false
	r.failed_controls >= 1
	r.passed_controls < r.total_controls
}

_rm(good, path) := json.remove(good, [trim_prefix(path, "/")])

_put(good, path, v) := json.patch(good, [{"op": "add", "path": path, "value": v}])

# ---- bsi_c5 ----
_good_bsi_c5 := {"bsi_c5": {"criteria": {id: true | some id, _ in data.bsi_c5.main.criteria}}}

_r_bsi_c5(inp) := r if {
	r := data.bsi_c5.main.compliance_report with input as inp
}

test_mut_bsi_c5_leaf if {
	g := _r_bsi_c5(_good_bsi_c5)
	_ok(g)
	g.compliant == true
	g.failed_controls == 0
	every inp in [
		_rm(_good_bsi_c5, "/bsi_c5/criteria/OPS-06"),
		_put(_good_bsi_c5, "/bsi_c5/criteria/OPS-06", null),
		_put(_good_bsi_c5, "/bsi_c5/criteria/OPS-06", "x"),
		_put(_good_bsi_c5, "/bsi_c5/criteria/OPS-06", "true"),
		_put(_good_bsi_c5, "/bsi_c5/criteria/OPS-06", 0),
		_put(_good_bsi_c5, "/bsi_c5/criteria/OPS-06", -1),
		_put(_good_bsi_c5, "/bsi_c5/criteria/OPS-06", []),
		_put(_good_bsi_c5, "/bsi_c5/criteria/OPS-06", {}),
		_put(_good_bsi_c5, "/bsi_c5/criteria/OPS-06", false),
	] {
		_damaged(_r_bsi_c5(inp))
	}
}

test_mut_bsi_c5_one_control_counts_once if {
	r := _r_bsi_c5(_rm(_good_bsi_c5, "/bsi_c5/criteria/OPS-06"))
	_damaged(r)
	r.failed_controls == 1
	r.passed_controls == (r.total_controls - 1) - _na(r)
}

test_mut_bsi_c5_unknown_and_section if {
	# an unknown id under the attested container is a failed control, not dropped and not passed
	u := _r_bsi_c5(_put(_good_bsi_c5, concat("/", ["/bsi_c5/criteria", "__unknown_id__"]), true))
	_damaged(u)
	v := _r_bsi_c5(_put(_good_bsi_c5, concat("/", ["/bsi_c5/criteria", "__unknown_id__"]), "x"))
	_damaged(v)

	# a whole section removed
	s := _r_bsi_c5(_rm(_good_bsi_c5, "/bsi_c5/criteria"))
	_damaged(s)
	s.failed_controls >= 1
}

# ---- cert_rmm ----
_good_cert_rmm := {"cert_rmm": {"practices": {r.id: true | some r in data.cert_rmm.main.practice_rows}}}

_r_cert_rmm(inp) := r if {
	r := data.cert_rmm.main.compliance_report with input as inp
}

test_mut_cert_rmm_leaf if {
	g := _r_cert_rmm(_good_cert_rmm)
	_ok(g)
	g.compliant == true
	g.failed_controls == 0
	every inp in [
		_rm(_good_cert_rmm, "/cert_rmm/practices/ADM:SG1.SP1"),
		_put(_good_cert_rmm, "/cert_rmm/practices/ADM:SG1.SP1", null),
		_put(_good_cert_rmm, "/cert_rmm/practices/ADM:SG1.SP1", "x"),
		_put(_good_cert_rmm, "/cert_rmm/practices/ADM:SG1.SP1", "true"),
		_put(_good_cert_rmm, "/cert_rmm/practices/ADM:SG1.SP1", 0),
		_put(_good_cert_rmm, "/cert_rmm/practices/ADM:SG1.SP1", -1),
		_put(_good_cert_rmm, "/cert_rmm/practices/ADM:SG1.SP1", []),
		_put(_good_cert_rmm, "/cert_rmm/practices/ADM:SG1.SP1", {}),
		_put(_good_cert_rmm, "/cert_rmm/practices/ADM:SG1.SP1", false),
	] {
		_damaged(_r_cert_rmm(inp))
	}
}

test_mut_cert_rmm_one_control_counts_once if {
	r := _r_cert_rmm(_rm(_good_cert_rmm, "/cert_rmm/practices/ADM:SG1.SP1"))
	_damaged(r)
	r.failed_controls == 1
	r.passed_controls == (r.total_controls - 1) - _na(r)
}

test_mut_cert_rmm_unknown_and_section if {
	# an unknown id under the attested container is a failed control, not dropped and not passed
	u := _r_cert_rmm(_put(_good_cert_rmm, concat("/", ["/cert_rmm/practices", "__unknown_id__"]), true))
	_damaged(u)
	v := _r_cert_rmm(_put(_good_cert_rmm, concat("/", ["/cert_rmm/practices", "__unknown_id__"]), "x"))
	_damaged(v)

	# a whole section removed
	s := _r_cert_rmm(_rm(_good_cert_rmm, "/cert_rmm/practices"))
	_damaged(s)
	s.failed_controls >= 1
}

# ---- cis_controls_v8 ----
_good_cis_controls_v8 := {"cis_controls": {"safeguards": {id: true | some id, _ in data.cis_controls_v8.main.all_safeguards}}}

_r_cis_controls_v8(inp) := r if {
	r := data.cis_controls_v8.main.compliance_report with input as inp
}

test_mut_cis_controls_v8_leaf if {
	g := _r_cis_controls_v8(_good_cis_controls_v8)
	_ok(g)
	g.compliant == true
	g.failed_controls == 0
	every inp in [
		_rm(_good_cis_controls_v8, "/cis_controls/safeguards/2.3"),
		_put(_good_cis_controls_v8, "/cis_controls/safeguards/2.3", null),
		_put(_good_cis_controls_v8, "/cis_controls/safeguards/2.3", "x"),
		_put(_good_cis_controls_v8, "/cis_controls/safeguards/2.3", "true"),
		_put(_good_cis_controls_v8, "/cis_controls/safeguards/2.3", 0),
		_put(_good_cis_controls_v8, "/cis_controls/safeguards/2.3", -1),
		_put(_good_cis_controls_v8, "/cis_controls/safeguards/2.3", []),
		_put(_good_cis_controls_v8, "/cis_controls/safeguards/2.3", {}),
		_put(_good_cis_controls_v8, "/cis_controls/safeguards/2.3", false),
	] {
		_damaged(_r_cis_controls_v8(inp))
	}
}

test_mut_cis_controls_v8_one_control_counts_once if {
	r := _r_cis_controls_v8(_rm(_good_cis_controls_v8, "/cis_controls/safeguards/2.3"))
	_damaged(r)
	r.failed_controls == 1
	r.passed_controls == (r.total_controls - 1) - _na(r)
}

test_mut_cis_controls_v8_unknown_and_section if {
	# an unknown id is ignored by this module (no finding), and the counts stay consistent
	u := _r_cis_controls_v8(_put(_good_cis_controls_v8, concat("/", ["/cis_controls/safeguards", "__unknown_id__"]), true))
	_ok(u)
	v := _r_cis_controls_v8(_put(_good_cis_controls_v8, concat("/", ["/cis_controls/safeguards", "__unknown_id__"]), "x"))
	_ok(v)

	# a whole section removed
	s := _r_cis_controls_v8(_rm(_good_cis_controls_v8, "/cis_controls/safeguards"))
	_damaged(s)
	s.failed_controls >= 1
}

# ---- cisa_tic3 ----
_good_cisa_tic3 := {"cisa_tic3": {"pep_groups_in_scope": _tic_groups, "capabilities": {id: true | some id, _ in data.cisa_tic3.main.capabilities}}}

_r_cisa_tic3(inp) := r if {
	r := data.cisa_tic3.main.compliance_report with input as inp
}

test_mut_cisa_tic3_leaf if {
	g := _r_cisa_tic3(_good_cisa_tic3)
	_ok(g)
	g.compliant == true
	g.failed_controls == 0
	every inp in [
		_rm(_good_cisa_tic3, "/cisa_tic3/capabilities/3.UNI.BRECO"),
		_put(_good_cisa_tic3, "/cisa_tic3/capabilities/3.UNI.BRECO", null),
		_put(_good_cisa_tic3, "/cisa_tic3/capabilities/3.UNI.BRECO", "x"),
		_put(_good_cisa_tic3, "/cisa_tic3/capabilities/3.UNI.BRECO", "true"),
		_put(_good_cisa_tic3, "/cisa_tic3/capabilities/3.UNI.BRECO", 0),
		_put(_good_cisa_tic3, "/cisa_tic3/capabilities/3.UNI.BRECO", -1),
		_put(_good_cisa_tic3, "/cisa_tic3/capabilities/3.UNI.BRECO", []),
		_put(_good_cisa_tic3, "/cisa_tic3/capabilities/3.UNI.BRECO", {}),
		_put(_good_cisa_tic3, "/cisa_tic3/capabilities/3.UNI.BRECO", false),
	] {
		_damaged(_r_cisa_tic3(inp))
	}
}

test_mut_cisa_tic3_one_control_counts_once if {
	r := _r_cisa_tic3(_rm(_good_cisa_tic3, "/cisa_tic3/capabilities/3.UNI.BRECO"))
	_damaged(r)
	r.failed_controls == 1
	r.passed_controls == (r.total_controls - 1) - _na(r)
}

test_mut_cisa_tic3_unknown_and_section if {
	# an unknown id under the attested container is a failed control, not dropped and not passed
	u := _r_cisa_tic3(_put(_good_cisa_tic3, concat("/", ["/cisa_tic3/capabilities", "__unknown_id__"]), true))
	_damaged(u)
	v := _r_cisa_tic3(_put(_good_cisa_tic3, concat("/", ["/cisa_tic3/capabilities", "__unknown_id__"]), "x"))
	_damaged(v)

	# a whole section removed
	s := _r_cisa_tic3(_rm(_good_cisa_tic3, "/cisa_tic3/capabilities"))
	_damaged(s)
	s.failed_controls >= 1
}

# ---- cjis ----
_good_cjis := {"cjis": {s.key: {"controls": {id: true | some id, _ in s.req}} | some s in data.cjis.main._specs}}

_r_cjis(inp) := r if {
	r := data.cjis.main.compliance_report with input as inp
}

# v6.1 is assessed in part (77 of 314 units): nothing failed, and still not compliant with the policy
_cjis_clean(r) if {
	r.failed_controls == 0
	r.passed_controls == r.total_controls
	count(r.violations) == 0
	r.assessed_checks_compliant == true
	r.assessed_controls < r.standard_total
	r.compliant == false
}

test_mut_cjis_leaf if {
	g := _r_cjis(_good_cjis)
	_cjis_clean(g)
	every inp in [
		_rm(_good_cjis, "/cjis/systems_communications_protection/controls/SC-13"),
		_put(_good_cjis, "/cjis/systems_communications_protection/controls/SC-13", null),
		_put(_good_cjis, "/cjis/systems_communications_protection/controls/SC-13", "x"),
		_put(_good_cjis, "/cjis/systems_communications_protection/controls/SC-13", "true"),
		_put(_good_cjis, "/cjis/systems_communications_protection/controls/SC-13", 0),
		_put(_good_cjis, "/cjis/systems_communications_protection/controls/SC-13", -1),
		_put(_good_cjis, "/cjis/systems_communications_protection/controls/SC-13", []),
		_put(_good_cjis, "/cjis/systems_communications_protection/controls/SC-13", {}),
		_put(_good_cjis, "/cjis/systems_communications_protection/controls/SC-13", false),
	] {
		_damaged(_r_cjis(inp))
	}
}

test_mut_cjis_one_control_counts_once if {
	r := _r_cjis(_rm(_good_cjis, "/cjis/systems_communications_protection/controls/SC-13"))
	_damaged(r)
	r.failed_controls == 1
	r.passed_controls == (r.total_controls - 1) - _na(r)
}

test_mut_cjis_unknown_and_section if {
	# an unknown id is ignored by this module (no finding), and the counts stay consistent
	u := _r_cjis(_put(_good_cjis, concat("/", ["/cjis/systems_communications_protection/controls", "__unknown_id__"]), true))
	_cjis_clean(u)
	v := _r_cjis(_put(_good_cjis, concat("/", ["/cjis/systems_communications_protection/controls", "__unknown_id__"]), "x"))
	_cjis_clean(v)

	# a whole section removed
	s := _r_cjis(_rm(_good_cjis, "/cjis/systems_communications_protection"))
	_damaged(s)
	s.failed_controls >= 1
}

# ---- cms_mars_e ----
_good_cms_mars_e := {"cms_mars_e": {"controls": {r.id: true | some r in data.cms_mars_e.main.control_rows}}}

_r_cms_mars_e(inp) := r if {
	r := data.cms_mars_e.main.compliance_report with input as inp
}

test_mut_cms_mars_e_leaf if {
	g := _r_cms_mars_e(_good_cms_mars_e)
	_ok(g)
	g.compliant == true
	g.failed_controls == 0
	every inp in [
		_rm(_good_cms_mars_e, "/cms_mars_e/controls/AC-2"),
		_put(_good_cms_mars_e, "/cms_mars_e/controls/AC-2", null),
		_put(_good_cms_mars_e, "/cms_mars_e/controls/AC-2", "x"),
		_put(_good_cms_mars_e, "/cms_mars_e/controls/AC-2", "true"),
		_put(_good_cms_mars_e, "/cms_mars_e/controls/AC-2", 0),
		_put(_good_cms_mars_e, "/cms_mars_e/controls/AC-2", -1),
		_put(_good_cms_mars_e, "/cms_mars_e/controls/AC-2", []),
		_put(_good_cms_mars_e, "/cms_mars_e/controls/AC-2", {}),
		_put(_good_cms_mars_e, "/cms_mars_e/controls/AC-2", false),
	] {
		_damaged(_r_cms_mars_e(inp))
	}
}

test_mut_cms_mars_e_one_control_counts_once if {
	r := _r_cms_mars_e(_rm(_good_cms_mars_e, "/cms_mars_e/controls/AC-2"))
	_damaged(r)
	r.failed_controls == 1
	r.passed_controls == (r.total_controls - 1) - _na(r)
}

test_mut_cms_mars_e_unknown_and_section if {
	# an unknown id under the attested container is a failed control, not dropped and not passed
	u := _r_cms_mars_e(_put(_good_cms_mars_e, concat("/", ["/cms_mars_e/controls", "__unknown_id__"]), true))
	_damaged(u)
	v := _r_cms_mars_e(_put(_good_cms_mars_e, concat("/", ["/cms_mars_e/controls", "__unknown_id__"]), "x"))
	_damaged(v)

	# a whole section removed
	s := _r_cms_mars_e(_rm(_good_cms_mars_e, "/cms_mars_e/controls"))
	_damaged(s)
	s.failed_controls >= 1
}

# ---- cyber_essentials ----
_good_cyber_essentials := {"cyber_essentials": {s.key: {"requirements": {id: true | some id, _ in s.req}} | some s in data.cyber_essentials.main._specs}}

_r_cyber_essentials(inp) := r if {
	r := data.cyber_essentials.main.compliance_report with input as inp
}

test_mut_cyber_essentials_leaf if {
	g := _r_cyber_essentials(_good_cyber_essentials)
	_ok(g)
	g.compliant == true
	g.failed_controls == 0
	every inp in [
		_rm(_good_cyber_essentials, "/cyber_essentials/firewalls/requirements/FW-1"),
		_put(_good_cyber_essentials, "/cyber_essentials/firewalls/requirements/FW-1", null),
		_put(_good_cyber_essentials, "/cyber_essentials/firewalls/requirements/FW-1", "x"),
		_put(_good_cyber_essentials, "/cyber_essentials/firewalls/requirements/FW-1", "true"),
		_put(_good_cyber_essentials, "/cyber_essentials/firewalls/requirements/FW-1", 0),
		_put(_good_cyber_essentials, "/cyber_essentials/firewalls/requirements/FW-1", -1),
		_put(_good_cyber_essentials, "/cyber_essentials/firewalls/requirements/FW-1", []),
		_put(_good_cyber_essentials, "/cyber_essentials/firewalls/requirements/FW-1", {}),
		_put(_good_cyber_essentials, "/cyber_essentials/firewalls/requirements/FW-1", false),
	] {
		_damaged(_r_cyber_essentials(inp))
	}
}

test_mut_cyber_essentials_one_control_counts_once if {
	r := _r_cyber_essentials(_rm(_good_cyber_essentials, "/cyber_essentials/firewalls/requirements/FW-1"))
	_damaged(r)
	r.failed_controls == 1
	r.passed_controls == (r.total_controls - 1) - _na(r)
}

test_mut_cyber_essentials_unknown_and_section if {
	# an unknown id is ignored by this module (no finding), and the counts stay consistent
	u := _r_cyber_essentials(_put(_good_cyber_essentials, concat("/", ["/cyber_essentials/firewalls/requirements", "__unknown_id__"]), true))
	_ok(u)
	v := _r_cyber_essentials(_put(_good_cyber_essentials, concat("/", ["/cyber_essentials/firewalls/requirements", "__unknown_id__"]), "x"))
	_ok(v)

	# a whole section removed
	s := _r_cyber_essentials(_rm(_good_cyber_essentials, "/cyber_essentials/firewalls"))
	_damaged(s)
	s.failed_controls >= 1
}

# ---- essential_eight ----
_good_essential_eight := _e8_all

_r_essential_eight(inp) := r if {
	r := data.essential_eight.main.compliance_report with input as inp
}

test_mut_essential_eight_leaf if {
	g := _r_essential_eight(_good_essential_eight)
	_ok(g)
	g.compliant == true
	g.failed_controls == 0
	every inp in [
		_rm(_good_essential_eight, "/essential_eight/application_control/requirements/AC-ML1-1"),
		_put(_good_essential_eight, "/essential_eight/application_control/requirements/AC-ML1-1", null),
		_put(_good_essential_eight, "/essential_eight/application_control/requirements/AC-ML1-1", "x"),
		_put(_good_essential_eight, "/essential_eight/application_control/requirements/AC-ML1-1", "true"),
		_put(_good_essential_eight, "/essential_eight/application_control/requirements/AC-ML1-1", 0),
		_put(_good_essential_eight, "/essential_eight/application_control/requirements/AC-ML1-1", -1),
		_put(_good_essential_eight, "/essential_eight/application_control/requirements/AC-ML1-1", []),
		_put(_good_essential_eight, "/essential_eight/application_control/requirements/AC-ML1-1", {}),
		_put(_good_essential_eight, "/essential_eight/application_control/requirements/AC-ML1-1", false),
	] {
		_damaged(_r_essential_eight(inp))
	}
}

test_mut_essential_eight_one_control_counts_once if {
	r := _r_essential_eight(_rm(_good_essential_eight, "/essential_eight/application_control/requirements/AC-ML1-1"))
	_damaged(r)
	r.failed_controls == 1
	r.passed_controls == (r.total_controls - 1) - _na(r)
}

test_mut_essential_eight_unknown_and_section if {
	# an unknown id is ignored by this module (no finding), and the counts stay consistent
	u := _r_essential_eight(_put(_good_essential_eight, concat("/", ["/essential_eight/application_control/requirements", "__unknown_id__"]), true))
	_ok(u)
	v := _r_essential_eight(_put(_good_essential_eight, concat("/", ["/essential_eight/application_control/requirements", "__unknown_id__"]), "x"))
	_ok(v)

	# a whole section removed
	s := _r_essential_eight(_rm(_good_essential_eight, "/essential_eight/application_control"))
	_damaged(s)
	s.failed_controls >= 1
}

# ---- irs_1075 ----
_good_irs_1075 := data.irs_1075.main_test.all_true

_r_irs_1075(inp) := r if {
	r := data.irs_1075.main.compliance_report with input as inp
}

test_mut_irs_1075_leaf if {
	g := _r_irs_1075(_good_irs_1075)
	_ok(g)
	g.compliant == true
	g.failed_controls == 0
	every inp in [
		_rm(_good_irs_1075, "/irs_1075/recordkeeping/requirements/RK-1"),
		_put(_good_irs_1075, "/irs_1075/recordkeeping/requirements/RK-1", null),
		_put(_good_irs_1075, "/irs_1075/recordkeeping/requirements/RK-1", "x"),
		_put(_good_irs_1075, "/irs_1075/recordkeeping/requirements/RK-1", "true"),
		_put(_good_irs_1075, "/irs_1075/recordkeeping/requirements/RK-1", 0),
		_put(_good_irs_1075, "/irs_1075/recordkeeping/requirements/RK-1", -1),
		_put(_good_irs_1075, "/irs_1075/recordkeeping/requirements/RK-1", []),
		_put(_good_irs_1075, "/irs_1075/recordkeeping/requirements/RK-1", {}),
		_put(_good_irs_1075, "/irs_1075/recordkeeping/requirements/RK-1", false),
	] {
		_damaged(_r_irs_1075(inp))
	}
}

test_mut_irs_1075_one_control_counts_once if {
	r := _r_irs_1075(_rm(_good_irs_1075, "/irs_1075/recordkeeping/requirements/RK-1"))
	_damaged(r)
	r.failed_controls == 1
	r.passed_controls == (r.total_controls - 1) - _na(r)
}

test_mut_irs_1075_unknown_and_section if {
	# an unknown id is ignored by this module (no finding), and the counts stay consistent
	u := _r_irs_1075(_put(_good_irs_1075, concat("/", ["/irs_1075/recordkeeping/requirements", "__unknown_id__"]), true))
	_ok(u)
	v := _r_irs_1075(_put(_good_irs_1075, concat("/", ["/irs_1075/recordkeeping/requirements", "__unknown_id__"]), "x"))
	_ok(v)

	# a whole section removed
	s := _r_irs_1075(_rm(_good_irs_1075, "/irs_1075/recordkeeping"))
	_damaged(s)
	s.failed_controls >= 1
}

# ---- maritime_33cfr101f ----
_good_maritime_33cfr101f := data.maritime_33cfr101f.main_test.all_pass_input

_r_maritime_33cfr101f(inp) := r if {
	r := data.maritime_33cfr101f.main.compliance_report with input as inp
}

test_mut_maritime_33cfr101f_leaf if {
	g := _r_maritime_33cfr101f(_good_maritime_33cfr101f)
	_ok(g)
	g.compliant == true
	g.failed_controls == 0
	every inp in [
		_rm(_good_maritime_33cfr101f, "/maritime_33cfr101f/obligations/101.620(a)"),
		_put(_good_maritime_33cfr101f, "/maritime_33cfr101f/obligations/101.620(a)", null),
		_put(_good_maritime_33cfr101f, "/maritime_33cfr101f/obligations/101.620(a)", "x"),
		_put(_good_maritime_33cfr101f, "/maritime_33cfr101f/obligations/101.620(a)", "true"),
		_put(_good_maritime_33cfr101f, "/maritime_33cfr101f/obligations/101.620(a)", 0),
		_put(_good_maritime_33cfr101f, "/maritime_33cfr101f/obligations/101.620(a)", -1),
		_put(_good_maritime_33cfr101f, "/maritime_33cfr101f/obligations/101.620(a)", []),
		_put(_good_maritime_33cfr101f, "/maritime_33cfr101f/obligations/101.620(a)", {}),
		_put(_good_maritime_33cfr101f, "/maritime_33cfr101f/obligations/101.620(a)", false),
	] {
		_damaged(_r_maritime_33cfr101f(inp))
	}
}

test_mut_maritime_33cfr101f_one_control_counts_once if {
	r := _r_maritime_33cfr101f(_rm(_good_maritime_33cfr101f, "/maritime_33cfr101f/obligations/101.620(a)"))
	_damaged(r)
	r.failed_controls == 1
	r.passed_controls == (r.total_controls - 1) - _na(r)
}

test_mut_maritime_33cfr101f_unknown_and_section if {
	# an unknown id under the attested container is a failed control, not dropped and not passed
	u := _r_maritime_33cfr101f(_put(_good_maritime_33cfr101f, concat("/", ["/maritime_33cfr101f/obligations", "__unknown_id__"]), true))
	_damaged(u)
	v := _r_maritime_33cfr101f(_put(_good_maritime_33cfr101f, concat("/", ["/maritime_33cfr101f/obligations", "__unknown_id__"]), "x"))
	_damaged(v)

	# a whole section removed
	s := _r_maritime_33cfr101f(_rm(_good_maritime_33cfr101f, "/maritime_33cfr101f/obligations"))
	_damaged(s)
	s.failed_controls >= 1
}

# ---- nispom ----
_good_nispom := data.nispom.main_test.all_pass_input

_r_nispom(inp) := r if {
	r := data.nispom.main.compliance_report with input as inp
}

test_mut_nispom_leaf if {
	g := _r_nispom(_good_nispom)
	_ok(g)
	g.compliant == true
	g.failed_controls == 0
	every inp in [
		_rm(_good_nispom, "/nispom/handles_nnpi"),
		_put(_good_nispom, "/nispom/handles_nnpi", null),
		_put(_good_nispom, "/nispom/handles_nnpi", "x"),
		_put(_good_nispom, "/nispom/handles_nnpi", "true"),
		_put(_good_nispom, "/nispom/handles_nnpi", 0),
		_put(_good_nispom, "/nispom/handles_nnpi", -1),
		_put(_good_nispom, "/nispom/handles_nnpi", []),
		_put(_good_nispom, "/nispom/handles_nnpi", {}),
	] {
		_damaged(_r_nispom(inp))
	}
}

test_mut_nispom_unknown_and_section if {
	# an unknown id is ignored by this module (no finding), and the counts stay consistent
	u := _r_nispom(_put(_good_nispom, concat("/", ["/nispom", "__unknown_id__"]), true))
	_ok(u)
	v := _r_nispom(_put(_good_nispom, concat("/", ["/nispom", "__unknown_id__"]), "x"))
	_ok(v)

	# every flag damaged at once
	w := _r_nispom(_put(_put(_put(_good_nispom, "/nispom/handles_nnpi", null), "/nispom/handles_sci", "x"), "/nispom/handles_comsec", 0))
	_damaged(w)
	w.failed_controls >= 3
}

# ---- nrc_73_54 ----
_good_nrc_73_54 := data.nrc_73_54.main_test.all_pass_input

_r_nrc_73_54(inp) := r if {
	r := data.nrc_73_54.main.compliance_report with input as inp
}

test_mut_nrc_73_54_leaf if {
	g := _r_nrc_73_54(_good_nrc_73_54)
	_ok(g)
	g.compliant == true
	g.failed_controls == 0
	every inp in [
		_rm(_good_nrc_73_54, "/nrc_73_54/paragraphs/73.54(a)(2)(iii)"),
		_put(_good_nrc_73_54, "/nrc_73_54/paragraphs/73.54(a)(2)(iii)", null),
		_put(_good_nrc_73_54, "/nrc_73_54/paragraphs/73.54(a)(2)(iii)", "x"),
		_put(_good_nrc_73_54, "/nrc_73_54/paragraphs/73.54(a)(2)(iii)", "true"),
		_put(_good_nrc_73_54, "/nrc_73_54/paragraphs/73.54(a)(2)(iii)", 0),
		_put(_good_nrc_73_54, "/nrc_73_54/paragraphs/73.54(a)(2)(iii)", -1),
		_put(_good_nrc_73_54, "/nrc_73_54/paragraphs/73.54(a)(2)(iii)", []),
		_put(_good_nrc_73_54, "/nrc_73_54/paragraphs/73.54(a)(2)(iii)", {}),
		_put(_good_nrc_73_54, "/nrc_73_54/paragraphs/73.54(a)(2)(iii)", false),
	] {
		_damaged(_r_nrc_73_54(inp))
	}
}

test_mut_nrc_73_54_one_control_counts_once if {
	r := _r_nrc_73_54(_rm(_good_nrc_73_54, "/nrc_73_54/paragraphs/73.54(a)(2)(iii)"))
	_damaged(r)
	r.failed_controls == 1
	r.passed_controls == (r.total_controls - 1) - _na(r)
}

test_mut_nrc_73_54_unknown_and_section if {
	# an unknown id under the attested container is a failed control, not dropped and not passed
	u := _r_nrc_73_54(_put(_good_nrc_73_54, concat("/", ["/nrc_73_54/paragraphs", "__unknown_id__"]), true))
	_damaged(u)
	v := _r_nrc_73_54(_put(_good_nrc_73_54, concat("/", ["/nrc_73_54/paragraphs", "__unknown_id__"]), "x"))
	_damaged(v)

	# a whole section removed
	s := _r_nrc_73_54(_rm(_good_nrc_73_54, "/nrc_73_54/paragraphs"))
	_damaged(s)
	s.failed_controls >= 1
}

# ---- uk_dpa_2018 ----
_good_uk_dpa_2018 := data.uk_dpa_2018.main_test.all_pass_input

_r_uk_dpa_2018(inp) := r if {
	r := data.uk_dpa_2018.main.compliance_report with input as inp
}

test_mut_uk_dpa_2018_leaf if {
	g := _r_uk_dpa_2018(_good_uk_dpa_2018)
	_ok(g)
	g.compliant == true
	g.failed_controls == 0
	every inp in [
		_rm(_good_uk_dpa_2018, "/uk_dpa_2018/duties/s.62(1)"),
		_put(_good_uk_dpa_2018, "/uk_dpa_2018/duties/s.62(1)", null),
		_put(_good_uk_dpa_2018, "/uk_dpa_2018/duties/s.62(1)", "x"),
		_put(_good_uk_dpa_2018, "/uk_dpa_2018/duties/s.62(1)", "true"),
		_put(_good_uk_dpa_2018, "/uk_dpa_2018/duties/s.62(1)", 0),
		_put(_good_uk_dpa_2018, "/uk_dpa_2018/duties/s.62(1)", -1),
		_put(_good_uk_dpa_2018, "/uk_dpa_2018/duties/s.62(1)", []),
		_put(_good_uk_dpa_2018, "/uk_dpa_2018/duties/s.62(1)", {}),
		_put(_good_uk_dpa_2018, "/uk_dpa_2018/duties/s.62(1)", false),
	] {
		_damaged(_r_uk_dpa_2018(inp))
	}
}

test_mut_uk_dpa_2018_one_control_counts_once if {
	r := _r_uk_dpa_2018(_rm(_good_uk_dpa_2018, "/uk_dpa_2018/duties/s.62(1)"))
	_damaged(r)
	r.failed_controls == 1
}

test_mut_uk_dpa_2018_unknown_and_section if {
	# an unknown id under the attested container is a failed control, not dropped and not passed
	u := _r_uk_dpa_2018(_put(_good_uk_dpa_2018, concat("/", ["/uk_dpa_2018/duties", "__unknown_id__"]), true))
	_damaged(u)
	v := _r_uk_dpa_2018(_put(_good_uk_dpa_2018, concat("/", ["/uk_dpa_2018/duties", "__unknown_id__"]), "x"))
	_damaged(v)

	# a whole section removed
	s := _r_uk_dpa_2018(_rm(_good_uk_dpa_2018, "/uk_dpa_2018/duties"))
	_damaged(s)
	s.failed_controls >= 1
}

# ---- zero_trust ----
_good_zero_trust := data.zero_trust.main_test.all_true

_r_zero_trust(inp) := r if {
	r := data.zero_trust.main.compliance_report with input as inp
}

test_mut_zero_trust_leaf if {
	g := _r_zero_trust(_good_zero_trust)
	_ok(g)
	g.compliant == true
	g.failed_controls == 0
	every inp in [
		_rm(_good_zero_trust, "/zero_trust/identity/criteria/ID-1"),
		_put(_good_zero_trust, "/zero_trust/identity/criteria/ID-1", null),
		_put(_good_zero_trust, "/zero_trust/identity/criteria/ID-1", "x"),
		_put(_good_zero_trust, "/zero_trust/identity/criteria/ID-1", "true"),
		_put(_good_zero_trust, "/zero_trust/identity/criteria/ID-1", 0),
		_put(_good_zero_trust, "/zero_trust/identity/criteria/ID-1", -1),
		_put(_good_zero_trust, "/zero_trust/identity/criteria/ID-1", []),
		_put(_good_zero_trust, "/zero_trust/identity/criteria/ID-1", {}),
		_put(_good_zero_trust, "/zero_trust/identity/criteria/ID-1", false),
	] {
		_damaged(_r_zero_trust(inp))
	}
}

test_mut_zero_trust_one_control_counts_once if {
	r := _r_zero_trust(_rm(_good_zero_trust, "/zero_trust/identity/criteria/ID-1"))
	_damaged(r)
	r.failed_controls == 1
	r.passed_controls == (r.total_controls - 1) - _na(r)
}

test_mut_zero_trust_unknown_and_section if {
	# an unknown id is ignored by this module (no finding), and the counts stay consistent
	u := _r_zero_trust(_put(_good_zero_trust, concat("/", ["/zero_trust/identity/criteria", "__unknown_id__"]), true))
	_ok(u)
	v := _r_zero_trust(_put(_good_zero_trust, concat("/", ["/zero_trust/identity/criteria", "__unknown_id__"]), "x"))
	_ok(v)

	# a whole section removed
	s := _r_zero_trust(_rm(_good_zero_trust, "/zero_trust/identity"))
	_damaged(s)
	s.failed_controls >= 1
}

# ---- nist_ssdf ----
_good_nist_ssdf := data.nist_ssdf.main_test.compliant_input

_r_nist_ssdf(inp) := r if {
	r := data.nist_ssdf.main.compliance_report with input as inp
}

test_mut_nist_ssdf_leaf if {
	g := _r_nist_ssdf(_good_nist_ssdf)
	_ok(g)
	g.compliant == true
	g.failed_controls == 0
	every inp in [
		_rm(_good_nist_ssdf, "/organization/roles_defined"),
		_put(_good_nist_ssdf, "/organization/roles_defined", null),
		_put(_good_nist_ssdf, "/organization/roles_defined", "x"),
		_put(_good_nist_ssdf, "/organization/roles_defined", "true"),
		_put(_good_nist_ssdf, "/organization/roles_defined", 0),
		_put(_good_nist_ssdf, "/organization/roles_defined", -1),
		_put(_good_nist_ssdf, "/organization/roles_defined", []),
		_put(_good_nist_ssdf, "/organization/roles_defined", {}),
		_put(_good_nist_ssdf, "/organization/roles_defined", false),
	] {
		_damaged(_r_nist_ssdf(inp))
	}
}

test_mut_nist_ssdf_one_control_counts_once if {
	r := _r_nist_ssdf(_rm(_good_nist_ssdf, "/organization/roles_defined"))
	_damaged(r)
	r.failed_controls == 1
	r.passed_controls == (r.total_controls - 1) - _na(r)
}

test_mut_nist_ssdf_unknown_and_section if {
	# an unknown id is ignored by this module (no finding), and the counts stay consistent
	u := _r_nist_ssdf(_put(_good_nist_ssdf, concat("/", ["/organization", "__unknown_id__"]), true))
	_ok(u)
	v := _r_nist_ssdf(_put(_good_nist_ssdf, concat("/", ["/organization", "__unknown_id__"]), "x"))
	_ok(v)

	# a whole section removed
	s := _r_nist_ssdf(_rm(_good_nist_ssdf, "/organization"))
	_damaged(s)
	s.failed_controls >= 1
}
