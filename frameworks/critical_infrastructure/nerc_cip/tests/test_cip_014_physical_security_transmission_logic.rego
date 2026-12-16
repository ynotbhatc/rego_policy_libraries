package nerc_cip.cip_014_test

import rego.v1

import data.nerc_cip.cip_014 as c

# Decisions 2026-10-19: dates may be ISO-8601 (documented) or epoch ns.

with_station(i) := object.union(i, {"applicable_transmission_stations": [{"station_id": "s1"}]})

now_rfc := time.format([time.now_ns(), "UTC", "2006-01-02T15:04:05Z07:00"])

test_iso_topology_change_within_60_days_passes if {
	c.assessment_updated_after_changes with input as {"transmission_topology_changes": [{
		"assessment_triggered": true,
		"change_date": "2026-01-01T00:00:00Z",
		"assessment_completion_date": "2026-01-20T00:00:00Z",
	}]}
}

test_iso_topology_change_after_60_days_fails if {
	not c.assessment_updated_after_changes with input as {"transmission_topology_changes": [{
		"assessment_triggered": true,
		"change_date": "2026-01-01T00:00:00Z",
		"assessment_completion_date": "2026-06-20T00:00:00Z",
	}]}
}

test_ns_topology_change_within_60_days_passes if {
	c.assessment_updated_after_changes with input as {"transmission_topology_changes": [{
		"assessment_triggered": true,
		"change_date": 1767225600000000000,
		"assessment_completion_date": 1768867200000000000,
	}]}
}

station_input(review_date) := {
	"applicable_transmission_stations": [{"station_id": "s1"}],
	"station_security_plans": {"s1": {"last_review_date": review_date}},
}

test_iso_plan_review_date_is_current if {
	c.security_plans_reviewed with input as station_input(now_rfc)
}

test_ns_plan_review_date_is_current if {
	c.security_plans_reviewed with input as station_input(time.now_ns())
}

test_old_iso_plan_review_date_fails if {
	not c.security_plans_reviewed with input as station_input("2015-01-01T00:00:00Z")
}

test_iso_third_party_review_within_60_days if {
	i := {"station_security_plans": {"s1": {
		"initial_completion_date": "2026-01-01T00:00:00Z",
		"third_party_review": {"performed": true, "unaffiliated": true, "relevant_expertise": true, "documented": true, "date": "2026-02-01T00:00:00Z"},
	}}}
	c.physical_security_plan_third_party_reviewed with input as with_station(i)
}

test_iso_implementation_within_12_months if {
	i := {
		"transmission_risk_assessment": {"third_party_verification": {"last_verification_date": "2026-01-01T00:00:00Z"}},
		"station_security_plans": {"s1": {"implementation_completed": true, "implementation_date": "2026-06-01T00:00:00Z"}},
	}
	c.plan_implementation_timely with input as with_station(i)
}

# R5: "developed within 120 calendar days following the completion of Requirement R2" (CIP-014-3). Before
# 2026-12-16 no rule read the 120 days; a plan developed 121 days after R2 raised nothing.
r5(dev, impl, extra) := with_station({
	"transmission_risk_assessment": {"third_party_verification": {"last_verification_date": "2026-01-01T00:00:00Z"}},
	"station_security_plans": {"s1": object.union({"development_date": dev, "implementation_completed": true, "implementation_date": impl}, extra)},
})

_late_development(v) := [f | some f in v; contains(f.description, "120 calendar days")]

test_r5_plan_developed_121_days_after_r2_fails if {
	i := r5("2026-05-02T00:00:00Z", "2026-06-01T00:00:00Z", {})
	not c.plan_development_timely with input as i
	count(_late_development(c.violations)) == 1 with input as i
	c.report.requirements.R5_development_timely == false with input as i
}

test_r5_plan_developed_120_days_after_r2_passes if {
	i := r5("2026-05-01T00:00:00Z", "2026-06-01T00:00:00Z", {})
	c.plan_development_timely with input as i
	count(_late_development(c.violations)) == 0 with input as i
}

test_r5_development_date_missing_mistyped_early_or_future_fails if {
	every bad in [null, "soon", true, "2025-12-01T00:00:00Z", "2999-01-01T00:00:00Z"] {
		not c.plan_development_timely with input as r5(bad, "2026-06-01T00:00:00Z", {})
	}
	gone := json.remove(r5("x", "2026-06-01T00:00:00Z", {}), ["/station_security_plans/s1/development_date"])
	not c.plan_development_timely with input as gone
	some f in c.violations with input as gone
	contains(f.description, "station_security_plans[s1].development_date")
}

# Part 5.3: the timeline is the plan's own. 12 months is this library's default when the plan states none.
test_r5_execution_uses_the_plans_own_timeline if {
	late := r5("2026-02-01T00:00:00Z", "2026-11-01T00:00:00Z", {"execution_timeline_months": 6})
	not c.plan_implementation_timely with input as late
	some f in c.violations with input as late
	contains(f.description, "not executed according to the timeline specified in the plan")
	contains(f.description, "not a CIP-014-3 number")
	longer := r5("2026-02-01T00:00:00Z", "2026-11-01T00:00:00Z", {"execution_timeline_months": 18})
	c.plan_implementation_timely with input as longer
	c.plan_implementation_timely with input as r5("2026-02-01T00:00:00Z", "2026-11-01T00:00:00Z", {})
}

test_r5_execution_timeline_bad_value_fails if {
	every bad in [0, -6, "12", null, true] {
		not c.plan_implementation_timely with input as r5("2026-02-01T00:00:00Z", "2026-03-01T00:00:00Z", {"execution_timeline_months": bad})
	}
}
