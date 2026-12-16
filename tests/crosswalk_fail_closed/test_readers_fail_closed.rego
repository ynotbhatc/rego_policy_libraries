# Every framework module that reads the spine takes its FAIL-CLOSED reasons from one place,
# data.crosswalk.correlation.fail_closed. These tests run the eight modules on the shipped crosswalk and check that
# each of them reports the same conditions: a result row with no status, a report that cannot be read beside one
# that can, and a row with no rule id.
package tests.crosswalk_fail_closed_test

import rego.v1

import data.cmmc
import data.cmmc_level_2_pass_test.level_2_facts
import data.cms_mars_e.main as mars_e_main
import data.fedramp.main as fedramp_main
import data.irs_1075.main as irs_main
import data.irs_1075.main_test.all_true as irs_green
import data.iso27001
import data.iso27001_annex_a_test._green as iso_green
import data.nist.csf.main as csf_main
import data.nist.csf.main_test._green as csf_green
import data.nist.sp800_53.main as nist_main
import data.nist.sp800_53.main_test.fully_compliant_input
import data.nist_800_171.main as r171_main
import data.nist_800_171.main_test._green as r171_green

# RHEL-09-411075 maps to AC-7 only.
_passing := {"facts_supplied": true, "rule_results": [{"rule": "RHEL-09-411075", "status": "Not_a_Finding"}]}

# A STIG report one level too deep: nothing in it can be read.
_wrapped := {"compliance_report": {"rule_results": [{"rule": "RHEL-09-411075", "status": "Open"}]}}

_fedramp_green := object.union(data.fedramp_test._stated, {"impact_level": "moderate"})

_mars_e_green := {"cms_mars_e": {"controls": {r.id: true | some r in mars_e_main.control_rows}}}

_reports(reps) := {"800-53": a, "FedRAMP": b, "CMMC": c, "CSF": d, "800-171": e, "ISO 27001": f, "IRS 1075": g, "MARS-E": h} if {
	a := nist_main.compliance_report with input as object.union(fully_compliant_input, {"reports": reps})
	b := fedramp_main.compliance_report with input as object.union(_fedramp_green, {"reports": reps})
	c := cmmc.cmmc_compliance_report with input as object.union(level_2_facts, {"reports": reps})
	d := csf_main.compliance_report with input as object.union(csf_green, {"reports": reps})
	e := r171_main.compliance_report with input as object.union(r171_green, {"reports": reps})
	f := iso27001.compliance_report with input as object.union(iso_green, {"reports": reps})
	g := irs_main.compliance_report with input as object.union(irs_green, {"reports": reps})
	h := mars_e_main.compliance_report with input as object.union(_mars_e_green, {"reports": reps})
}

_names := {"800-53", "FedRAMP", "CMMC", "CSF", "800-171", "ISO 27001", "IRS 1075", "MARS-E"}

# The baseline the other tests move away from: one readable passing report raises no fail-closed finding and no
# gap in any of the eight (their base inputs are not all compliant on their own facts, so `compliant` is not the test).
test_one_readable_passing_report_raises_nothing_in_any_module if {
	rs := _reports([_passing])
	object.keys(rs) == _names
	every _, r in rs {
		text := json.marshal(r)
		contains(text, "FAIL-CLOSED") == false
		contains(text, "benchmark results show a gap") == false
	}
}

test_an_unreadable_report_beside_a_readable_one_fails_every_module_closed if {
	rs := _reports([_passing, _wrapped])
	object.keys(rs) == _names
	every _, r in rs {
		r.compliant == false
		contains(json.marshal(r), "1 of the 2 benchmark report(s) supplied gave no readable rule row")
	}
}

test_a_row_with_no_status_is_a_gap_in_every_module if {
	rs := _reports([{"facts_supplied": true, "rule_results": [{"rule": "RHEL-09-411075"}]}])
	object.keys(rs) == _names
	every _, r in rs {
		r.compliant == false
		contains(json.marshal(r), "benchmark results show a gap")
		contains(json.marshal(r), "RHEL-09-411075")
	}
}

test_a_row_with_no_rule_id_fails_every_module_closed if {
	rs := _reports([{"facts_supplied": true, "rule_results": [
		{"rule": "RHEL-09-411075", "status": "Not_a_Finding"},
		{"status": "Open"},
	]}])
	object.keys(rs) == _names
	every _, r in rs {
		r.compliant == false
		contains(json.marshal(r), "1 benchmark result row(s) carried no rule id and were not counted")
	}
}
