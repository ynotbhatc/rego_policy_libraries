package iec_62443.part2_intervals_test

import rego.v1

# Fail closed on the interval and delay values of the part 2 and part 3 modules. A missing, null or non-numeric
# value was already an "evidence missing" finding; these tests pin that. What passed until 2026-12-16 was a value
# of 0 or less on a review, training or audit interval (no interval at all), and a negative delay or notification
# time: each is below every limit, so no finding was raised.

_msgs(pkg, inp) := v if {
	v := data.iec_62443[pkg].violations with input as inp
}

_has(pkg, inp, text) if {
	some m in _msgs(pkg, inp)
	contains(m, text)
}

_sm(extra) := {"security_management": object.union(
	{"policy_approved": true, "security_awareness_training": true, "csms_audit_conducted": true},
	extra,
)}

_intervals := {
	"policy_review_cycle_months": 12,
	"training_frequency_months": 12,
	"csms_audit_frequency_months": 24,
}

test_part2_1_interval_zero_or_negative_is_invalid if {
	every field, _ in _intervals {
		every bad in [0, -12] {
			_has("part2_1", _sm({field: bad}), sprintf("evidence invalid - input.security_management.%s is %v; it must be above 0", [field, bad]))
		}
	}
}

test_part2_1_interval_missing_null_or_text_is_evidence_missing if {
	every field, _ in _intervals {
		missing := sprintf("evidence missing - input.security_management.%s is not a number", [field])
		_has("part2_1", _sm({}), missing)
		every bad in [null, "12", true] {
			_has("part2_1", _sm({field: bad}), missing)
		}
	}
}

test_part2_1_interval_at_the_limit_has_no_finding if {
	every field, limit in _intervals {
		not _has("part2_1", _sm({field: limit}), sprintf("input.security_management.%s", [field]))
		not _has("part2_1", _sm({field: limit}), "is reviewed every")
	}
}

test_part2_1_risk_assessment_review_interval if {
	every bad in [0, -1] {
		_has("part2_1", {"risk_assessment": {"conducted": true, "review_frequency_months": bad}}, "evidence invalid - input.risk_assessment.review_frequency_months")
	}
	every bad in [null, "24"] {
		_has("part2_1", {"risk_assessment": {"conducted": true, "review_frequency_months": bad}}, "evidence missing - input.risk_assessment.review_frequency_months is not a number")
	}
	not _has("part2_1", {"risk_assessment": {"conducted": true, "review_frequency_months": 24}}, "input.risk_assessment.review_frequency_months")
}

test_part2_3_patch_delay if {
	_has("part2_3", {"patch_management": {"max_patch_delay_days": -1}}, "IEC 62443-2-3: evidence invalid - input.patch_management.max_patch_delay_days is -1; it must not be negative")
	every bad in [null, "30", true] {
		_has("part2_3", {"patch_management": {"max_patch_delay_days": bad}}, "IEC 62443-2-3: evidence missing - input.patch_management.max_patch_delay_days is not a number")
	}
	_has("part2_3", {}, "IEC 62443-2-3: evidence missing - input.patch_management.max_patch_delay_days is not a number")

	# 0 days is a real answer (patched without delay) and 90 is on the default limit
	every ok in [0, 90] {
		not _has("part2_3", {"patch_management": {"max_patch_delay_days": ok}}, "max_patch_delay_days")
		not _has("part2_3", {"patch_management": {"max_patch_delay_days": ok}}, "Critical IACS patches are delayed")
	}
}

_sp(hours) := {"is_iacs_service_provider": true, "service_provider": {"security_event_notification": true, "incident_notification_sla_hours": hours}}

test_part2_4_notification_time if {
	_has("part2_4", _sp(-4), "IEC 62443-2-4 SP.09: evidence invalid - input.service_provider.incident_notification_sla_hours is -4; it must not be negative")
	every bad in [null, "24", true] {
		_has("part2_4", _sp(bad), "IEC 62443-2-4 SP.09: evidence missing - input.service_provider.incident_notification_sla_hours is not a number")
	}
	every ok in [0, 24] {
		not _has("part2_4", _sp(ok), "incident_notification_sla_hours")
		not _has("part2_4", _sp(ok), "Security event notification SLA is")
	}
}

test_part3_2_review_interval if {
	every bad in [0, -24] {
		_has("part3_2", {"risk_assessment": {"conducted": true, "review_frequency_months": bad}}, "IEC 62443-3-2: evidence invalid - input.risk_assessment.review_frequency_months")
	}
	every bad in [null, "24"] {
		_has("part3_2", {"risk_assessment": {"conducted": true, "review_frequency_months": bad}}, "IEC 62443-3-2: evidence missing - input.risk_assessment.review_frequency_months is not a number")
	}
	not _has("part3_2", {"risk_assessment": {"conducted": true, "review_frequency_months": 24}}, "input.risk_assessment.review_frequency_months")
}
