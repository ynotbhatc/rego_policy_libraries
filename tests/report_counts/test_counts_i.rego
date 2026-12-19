package report_counts_i_test

import rego.v1

import data.as9100d.main as as9100d
import data.as9100d_fixture_test as as9100d_fx
import data.fedramp.benchmark_test as fedramp_fx
import data.fedramp.main as fedramp
import data.irs_1075.main as irs
import data.irs_1075.main_test as irs_fx
import data.iso27701.main as iso27701
import data.iso27701.main_test as iso27701_fx
import data.nist.sp800_171a.main as s171a
import data.nist.sp800_171a.main_test as s171a_fx
import data.nist.sp800_171a_r2.main as s171a2
import data.nist.sp800_171a_r2.main_test as s171a2_fx
import data.nist.sp800_172.main as s172
import data.nist.sp800_172.main_test as s172_fx
import data.nist.sp800_39.main as s39
import data.nist.sp800_39.main_test as s39_fx
import data.nist.sp800_53.main as s53
import data.nist.sp800_53.main_test as s53_fx
import data.nist_800_53.main as s53_key
import data.nist_800_82.main as s82
import data.nist_800_82.main_evidence_test as s82_fx
import data.nist_privacy_framework.main as pf
import data.nist_privacy_framework.main_test as pf_fx
import data.owasp_top10.main as owasp
import data.owasp_top10.main_test as owasp_fx
import data.soc2.common_criteria_test as soc2_fx
import data.soc2.main as soc2
import data.tisax.main as tisax
import data.tisax.main_test as tisax_fx

# A finding that names no control (an unknown id, an input-contract error, a fail-closed line) makes `compliant` false.
# The counts must say so: at least one control failed, and passed + failed (+ not applicable) = total.
_holds(r) if {
	r.compliant == false
	r.failed_controls >= 1
	r.passed_controls >= 0
	(r.passed_controls + r.failed_controls) + object.get(r, "not_applicable_controls", 0) == r.total_controls
}

_signed := {"attested": true, "by": "Control owner", "date": "2026-11-01"}

_spine_off := {"findings": [{"stig_id": "R-1", "status": "Not_a_Finding"}]}

test_s171a_unknown_determination_id_is_a_failed_control if {
	good := s171a.compliance_report with input as s171a_fx._green
	good.failed_controls == 0
	good.passed_controls == good.total_controls
	inp := {"nist_sp_800_171a": {"determinations": object.union(s171a_fx._green.nist_sp_800_171a.determinations, {"ZZ-BOGUS": true})}}
	r := s171a.compliance_report with input as inp
	_holds(r)
	r.failed_controls == 1
}

test_s171a_r2_unknown_determination_id_is_a_failed_control if {
	inp := {"nist_sp_800_171a_r2": {"determinations": object.union(s171a2_fx._green.nist_sp_800_171a_r2.determinations, {"ZZ-BOGUS": true})}}
	r := s171a2.compliance_report with input as inp
	_holds(r)
	r.failed_controls == 1
}

test_s172_unknown_requirement_id_is_a_failed_control if {
	inp := {"nist_sp_800_172": object.union(s172_fx._full.nist_sp_800_172, {"requirements": object.union(s172_fx._full.nist_sp_800_172.requirements, {"ES-BOGUS": true})})}
	r := s172.compliance_report with input as inp
	_holds(r)
	r.failed_controls == 1
}

test_s39_unknown_task_id_is_a_failed_control if {
	inp := {"nist_sp_800_39": {"tasks": object.union(s39_fx.all_pass_input.nist_sp_800_39.tasks, {"9-9": true})}}
	r := s39.compliance_report with input as inp
	_holds(r)
	r.failed_controls == 1
}

test_privacy_framework_unknown_subcategory_id_is_a_failed_control if {
	inp := {"nist_privacy_framework": {"subcategories": object.union(pf_fx._green.nist_privacy_framework.subcategories, {"ZZ-P.9-9": true})}}
	r := pf.compliance_report with input as inp
	_holds(r)
	r.failed_controls == 1
}

test_owasp_unknown_category_id_is_a_failed_control if {
	inp := {"owasp_top10": {"categories": object.union(owasp_fx.all_true.owasp_top10.categories, {"A99:2025": true})}}
	r := owasp.compliance_report with input as inp
	_holds(r)
	r.failed_controls == 1
}

test_s82_bad_target_impact_is_a_failed_control if {
	r := s82.compliance_report with input as object.union(s82_fx.all_pass, {"nist_800_82": {"target_impact": "bogus"}})
	_holds(r)
	r.failed_controls == 1
}

test_as9100d_unknown_clause_id_is_a_failed_control if {
	good := as9100d.compliance_report with input as as9100d_fx.full
	good.failed_controls == 0
	inp := {"as9100d": object.union(as9100d_fx.full.as9100d, {"attestations": object.union(object.get(as9100d_fx.full.as9100d, "attestations", {}), {"99.9": true})})}
	r := as9100d.compliance_report with input as inp
	_holds(r)
	r.failed_controls == 1
}

test_irs_1075_benchmark_gap_is_a_failed_control if {
	r := irs.compliance_report with input as object.union(irs_fx.all_true, _spine_off)
		with data.crosswalk.correlation.spine_loaded as true
		with data.crosswalk.correlation.summary as {"rules_supplied": 1, "rules_unmapped": 0}
		with data.crosswalk.correlation.control_evidence as {"AC-7": {"status": "gap", "rules": ["R-1"], "open_rules": ["R-1"], "not_reviewed_rules": []}}
		with data.crosswalk.framework_overlay.control_evidence as {"irs_1075_2021": {"AC-7": {"status": "gap", "spine": {"AC-7": {"status": "gap", "rules": ["R-1"], "open_rules": ["R-1"], "not_reviewed_rules": []}}, "not_evaluated": []}}}
		with data.crosswalk.correlation.unmapped_rules as set()
		with data.crosswalk.correlation.reports_without_facts as 0
		with data.crosswalk.correlation.fail_closed as set()
	_holds(r)
	r.failed_controls == 1
	r.total_controls == r.total_requirements
}

test_fedramp_fail_closed_benchmark_is_a_failed_control if {
	r := fedramp.compliance_report with input as object.union(fedramp_fx._low, _spine_off)
		with data.crosswalk.correlation.spine_loaded as false
	_holds(r)
	r.failed_controls == 1
}

test_tisax_unknown_attestation_key_is_a_failed_control if {
	good := tisax.compliance_report with input as tisax_fx._good
	good.failed_controls == 0
	inp := {"tisax": object.union(tisax_fx._good.tisax, {"attestations": object.union(tisax_fx._good.tisax.attestations, {"ZZ.9.9": _signed})})}
	r := tisax.compliance_report with input as inp
	_holds(r)
	r.failed_controls == 1
}

test_iso27701_unknown_attestation_key_is_a_failed_control if {
	inp := {"iso27701": object.union(iso27701_fx._good.iso27701, {"attestations": object.union(iso27701_fx._good.iso27701.attestations, {"ZZ.9.9": _signed})})}
	r := iso27701.compliance_report with input as inp
	_holds(r)
	r.failed_controls == 1
}

test_soc2_unknown_attestation_key_is_a_failed_control if {
	inp := object.union(soc2_fx.fixture, {"soc2": {"attestations": {"ZZ9.9": _signed}}})
	r := soc2.compliance_report with input as inp
	_holds(r)
	r.failed_controls == 1
}

test_s53_fail_closed_benchmark_is_a_failed_control if {
	inp := object.union(s53_fx.fully_compliant_input, _spine_off)
	r := s53.compliance_report with input as inp
		with data.crosswalk.correlation.spine_loaded as false
	_holds(r)
	r.failed_controls == 1
	k := s53_key.compliance_report with input as inp
		with data.crosswalk.correlation.spine_loaded as false
	_holds(k)
	k.failed_controls == 1
}
