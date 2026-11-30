package iec_62443.part3_2_zcr_test

import rego.v1

# Locks the ZCR step number of every IEC 62443-3-2 check to the fact it reads (audit 2026-11-30). Before, the module
# numbered the initial risk assessment ZCR 1, partitioning ZCR 2, target security levels ZCR 3 and requirements
# ZCR 4, stopped at ZCR 5, and had no check for risk comparison (ZCR 4) or asset owner approval (ZCR 7).
# The seven steps, as listed in the published tables of contents of ANSI/ISA-62443-3-2-2020 and IEC 62443-3-2:2020:
#   ZCR 1 identify the system under consideration, ZCR 2 initial cyber security risk assessment, ZCR 3 partition into
#   zones and conduits, ZCR 4 risk comparison, ZCR 5 detailed cyber security risk assessment, ZCR 6 document the
#   cyber security requirements, assumptions and constraints, ZCR 7 asset owner approval.
# To move a check to another step, change the module, this table and the CHANGELOG together.

# fact under input.risk_assessment -> ZCR step
_facts := {
	"asset_inventory_complete": 1,
	"suc_perimeter_and_access_points_identified": 1,
	"conducted": 2,
	"zones_and_conduits_defined": 3,
	"initial_risk_compared_to_tolerable": 4,
	"threat_modeling_performed": 5,
	"consequence_analysis_performed": 5,
	"vulnerability_assessment_performed": 5,
	"cyber_risk_identified": 5,
	"target_sl_assigned_per_zone": 5,
	"residual_risk_accepted": 5,
	"high_level_security_requirements": 6,
	"asset_owner_approved": 7,
}

_zone := {"name": "z1", "risk_assessment_documented": true, "security_level_defined": true, "security_level": 3, "criticality": "high"}

_pass := {
	"target_sl": 3,
	"risk_assessment": object.union({f: true | some f, _ in _facts}, {"review_frequency_months": 12, "third_party_review": true}),
	"zones": [_zone],
}

_violations(inp) := v if {
	v := data.iec_62443.part3_2.violations with input as inp
}

test_the_fixture_passes if {
	count(_violations(_pass)) == 0
}

test_each_fact_is_filed_under_its_zcr_step if {
	every fact, step in _facts {
		inp := object.union(_pass, {"risk_assessment": object.union(_pass.risk_assessment, {fact: false})})
		v := _violations(inp)
		count(v) == 1
		some msg in v
		startswith(msg, sprintf("IEC 62443-3-2 ZCR %d: ", [step]))
		contains(msg, "evidence") == false
	}
}

test_missing_fact_names_the_evidence_problem_under_the_same_step if {
	every fact, step in _facts {
		inp := json.patch(_pass, [{"op": "remove", "path": sprintf("/risk_assessment/%s", [fact])}])
		v := _violations(inp)
		count(v) == 1
		some msg in v
		startswith(msg, sprintf("IEC 62443-3-2 ZCR %d: ", [step]))
		contains(msg, sprintf("evidence missing: input.risk_assessment.%s not collected", [fact]))
	}
}

# The per-zone checks.
test_zone_checks_are_filed_under_their_zcr_step if {
	no_zones := _violations(object.remove(_pass, ["zones"]))
	count(no_zones) == 1
	some m1 in no_zones
	startswith(m1, "IEC 62443-3-2 ZCR 3: No security zones defined")

	undocumented := _violations(object.union(_pass, {"zones": [object.union(_zone, {"risk_assessment_documented": false})]}))
	count(undocumented) == 1
	some m2 in undocumented
	startswith(m2, "IEC 62443-3-2 ZCR 5: Zone 'z1' has no documented risk assessment")

	no_sl := _violations(object.union(_pass, {"zones": [object.union(_zone, {"security_level_defined": false})]}))
	count(no_sl) == 1
	some m3 in no_sl
	startswith(m3, "IEC 62443-3-2 ZCR 5: Zone 'z1' does not have a defined security level")

	low := _violations(object.union(_pass, {"zones": [object.union(_zone, {"security_level": 1})]}))
	count(low) == 1
	some m4 in low
	startswith(m4, "IEC 62443-3-2 ZCR 5: High-criticality zone 'z1'")

	text_sl := _violations(object.union(_pass, {"zones": [object.union(_zone, {"security_level": "3"})]}))
	count(text_sl) == 1
	some m5 in text_sl
	startswith(m5, "IEC 62443-3-2 ZCR 5: evidence missing - zone 'z1'")
}

# Steps 1 to 7 are all used, and no other number is.
test_all_seven_steps_have_a_check if {
	{s | some _, s in _facts} == {1, 2, 3, 4, 5, 6, 7}
}

# Every finding of the module on bad input carries one of the seven steps, or none (the review cycle and the
# third-party review belong to no step).
test_no_finding_uses_a_step_beyond_seven if {
	v := _violations({"target_sl": 3, "risk_assessment": {"conducted": true, "review_frequency_months": 60}, "zones": [{"name": "a", "criticality": "high", "security_level": 1}]})
	every msg in v {
		not regex.match(`^IEC 62443-3-2 ZCR (0|[8-9]|[1-9][0-9])`, msg)
	}
}
