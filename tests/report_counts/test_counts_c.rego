# Control counts of the report contract for batch C: passed + failed (+ not applicable) = total, failed 0 when compliant,
# passed 0 and failed = total on empty input, one unattested control moves exactly one control from passed to failed.
package report_counts_c_test

import rego.v1

# ---- CIS Controls v8.1 ----
cis_all := {"cis_controls": {"safeguards": {id: true | some id, _ in data.cis_controls_v8.main.all_safeguards}}}

test_cis_v8_counts if {
	t := count(data.cis_controls_v8.main.all_safeguards)
	e := data.cis_controls_v8.main.compliance_report with input as {}
	e.passed_controls == 0
	e.failed_controls == t
	e.total_controls == t
	e.compliant == false

	p := data.cis_controls_v8.main.compliance_report with input as cis_all
	p.failed_controls == 0
	p.passed_controls == t
	p.compliant == true

	part := {"cis_controls": {"safeguards": object.remove(cis_all.cis_controls.safeguards, {"1.1", "3.3"})}}
	r := data.cis_controls_v8.main.compliance_report with input as part
	r.failed_controls == 2
	r.passed_controls == t - 2
	r.compliant == false
}

# ---- CJIS ----
cjis_all := {"cjis": {s.key: {"controls": {id: true | some id, _ in s.req}} | some s in data.cjis.main._specs}}

test_cjis_counts if {
	t := count(data.cjis.main._all)
	e := data.cjis.main.compliance_report with input as {}
	e.passed_controls == 0
	e.failed_controls == t
	e.compliant == false

	p := data.cjis.main.compliance_report with input as cjis_all
	p.failed_controls == 0
	p.passed_controls == t
	p.total_controls == t

	# v6.1 is assessed in part, so the verdict on the policy stays false
	p.assessed_checks_compliant == true
	p.assessed_controls < p.standard_total
	p.compliant == false

	part := object.union(cjis_all, {"cjis": {"access_control": {"controls": {"AC-2": false, "AC-3": "true"}}}})
	r := data.cjis.main.compliance_report with input as part
	r.failed_controls == 2
	r.passed_controls == t - 2
}

# ---- Cyber Essentials ----
ce_all := {"cyber_essentials": {s.key: {"requirements": {id: true | some id, _ in s.req}} | some s in data.cyber_essentials.main._specs}}

test_cyber_essentials_counts if {
	t := count(data.cyber_essentials.main._all)
	e := data.cyber_essentials.main.compliance_report with input as {}
	e.passed_controls == 0
	e.failed_controls == t
	e.compliant == false

	p := data.cyber_essentials.main.compliance_report with input as ce_all
	p.failed_controls == 0
	p.passed_controls == t
	p.compliant == true

	part := object.union(ce_all, {"cyber_essentials": {"firewalls": {"requirements": {"FW-1": false, "FW-2": false, "FW-3": false}}}})
	r := data.cyber_essentials.main.compliance_report with input as part
	r.failed_controls == 3
	r.passed_controls == t - 3
}

# ---- BSI C5:2026 ----
bsi_all := {"bsi_c5": {"criteria": {id: true | some id, _ in data.bsi_c5.main.criteria}}}

test_bsi_c5_counts if {
	t := count(data.bsi_c5.main.criteria)
	e := data.bsi_c5.main.compliance_report with input as {}
	e.passed_controls == 0
	e.failed_controls == t
	e.compliant == false

	p := data.bsi_c5.main.compliance_report with input as bsi_all
	p.failed_controls == 0
	p.passed_controls == t
	p.compliant == true

	part := {"bsi_c5": {"criteria": object.remove(bsi_all.bsi_c5.criteria, ["OIS-01", "SP-01"])}}
	r := data.bsi_c5.main.compliance_report with input as part
	r.failed_controls == 2
	r.passed_controls == t - 2

	# an input-contract finding alone fails the report with at least one failed control
	odd := {"bsi_c5": {"criteria": object.union(bsi_all.bsi_c5.criteria, {"ZZZ-99": true})}}
	o := data.bsi_c5.main.compliance_report with input as odd
	o.compliant == false
	o.failed_controls == 1
	o.passed_controls == t - 1
}

# ---- CERT-RMM ----
rmm_all := {"cert_rmm": {"practices": {r.id: true | some r in data.cert_rmm.main.practice_rows}}}

test_cert_rmm_counts if {
	t := count(data.cert_rmm.main.practice_rows)
	e := data.cert_rmm.main.compliance_report with input as {}
	e.passed_controls == 0
	e.failed_controls == t
	e.compliant == false

	p := data.cert_rmm.main.compliance_report with input as rmm_all
	p.failed_controls == 0
	p.passed_controls == t
	p.compliant == true

	part := {"cert_rmm": {"practices": object.remove(rmm_all.cert_rmm.practices, ["ADM:SG1.SP1", "AM:SG1.SP3", "VAR:SG4.SP1"])}}
	r := data.cert_rmm.main.compliance_report with input as part
	r.failed_controls == 3
	r.passed_controls == t - 3
}

# ---- CISA TIC 3.0 ----
tic_groups := ["data_protection", "dns", "email", "enterprise", "files", "identity", "intrusion_detection", "networking", "resiliency", "services", "ucc", "web"]

tic_all := {"cisa_tic3": {
	"pep_groups_in_scope": tic_groups,
	"capabilities": {id: true | some id, _ in data.cisa_tic3.main.capabilities},
}}

test_cisa_tic3_counts if {
	t := count(data.cisa_tic3.main.capabilities)
	e := data.cisa_tic3.main.compliance_report with input as {}
	e.passed_controls == 0
	e.failed_controls == t
	e.not_applicable_controls == 0
	e.compliant == false

	p := data.cisa_tic3.main.compliance_report with input as tic_all
	p.failed_controls == 0
	p.passed_controls == t
	p.compliant == true

	part := {"cisa_tic3": {
		"pep_groups_in_scope": tic_groups,
		"capabilities": object.remove(tic_all.cisa_tic3.capabilities, ["3.UNI.BRECO", "3.PEP.WE.BINSP"]),
	}}
	r := data.cisa_tic3.main.compliance_report with input as part
	r.failed_controls == 2
	r.passed_controls == t - 2
}

# Groups left out of scope are not applicable: in neither count.
test_cisa_tic3_scope_not_applicable if {
	scoped := {"cisa_tic3": {
		"pep_groups_in_scope": ["email"],
		"capabilities": tic_all.cisa_tic3.capabilities,
	}}
	p := data.cisa_tic3.main.compliance_report with input as scoped
	t := count(data.cisa_tic3.main.capabilities)
	p.not_applicable_controls > 0
	p.failed_controls == 0
	p.passed_controls + p.not_applicable_controls == t
	p.compliant == true

	part := {"cisa_tic3": {
		"pep_groups_in_scope": ["email"],
		"capabilities": object.remove(scoped.cisa_tic3.capabilities, ["3.PEP.EM.APPRO"]),
	}}
	r := data.cisa_tic3.main.compliance_report with input as part
	r.failed_controls == 1
	(r.passed_controls + r.failed_controls) + r.not_applicable_controls == t
}

# ---- CMS MARS-E ----
mars_all := {"cms_mars_e": {"controls": {r.id: true | some r in data.cms_mars_e.main.control_rows}}}

test_cms_mars_e_counts if {
	t := count(data.cms_mars_e.main.control_rows)
	e := data.cms_mars_e.main.compliance_report with input as {}
	e.passed_controls == 0
	e.failed_controls == t
	e.compliant == false

	p := data.cms_mars_e.main.compliance_report with input as mars_all
	p.failed_controls == 0
	p.passed_controls == t
	p.compliant == true

	ids := [r.id | some r in data.cms_mars_e.main.control_rows]
	part := {"cms_mars_e": {"controls": object.remove(mars_all.cms_mars_e.controls, [ids[0], ids[1]])}}
	r := data.cms_mars_e.main.compliance_report with input as part
	r.failed_controls == 2
	r.passed_controls == t - 2
}
