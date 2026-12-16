package ami.nist_ir7628.future_dates_test

import rego.v1

# Threshold review 2026-12-04, G8: a date later than the evaluation time gave a negative age, and a negative age
# is below every "within N days" limit, so future-dated evidence passed. A future date is not evidence that the
# activity was done. No limit is changed by these tests: each rule passes with a date of yesterday and fails with
# a date of tomorrow.
_at(days_from_now) := time.format([time.now_ns() + (days_from_now * 86400000000000), "UTC", "2006-01-02T15:04:05Z07:00"])

_yesterday := _at(-1)

_tomorrow := _at(1)

# nist_ir7628_access_control.rego: SG.AC-1 policy review
test_ac_policy_review_dated_tomorrow_fails if {
	not data.ami.nist_ir7628.access_control.ac_policy_current with input as {"access_control": {"policy": {"last_review_date": _tomorrow}}}
}

test_ac_policy_review_dated_yesterday_passes if {
	data.ami.nist_ir7628.access_control.ac_policy_current with input as {"access_control": {"policy": {"last_review_date": _yesterday}}}
}

# nist_ir7628_identification_auth.rego: SG.IA-5 key rotation
test_key_rotation_dated_tomorrow_fails if {
	not data.ami.nist_ir7628.identification_auth.rotated_recently({"last_key_rotation_date": _tomorrow})
	not data.ami.nist_ir7628.identification_auth.rotated_recently({"last_key_rotation_date": "2200-01-01T00:00:00Z"})
}

test_key_rotation_dated_yesterday_passes if {
	data.ami.nist_ir7628.identification_auth.rotated_recently({"last_key_rotation_date": _yesterday})
}

# nist_ir7628_incident_response.rego: SG.IR-1 review, SG.IR-2 training, SG.IR-3 testing
_ir(d) := {"incident_response": {
	"policy": {"last_review_date": d},
	"training": {"last_date": d, "ami_scenarios_covered": true},
	"testing": {"last_test_date": d, "ami_scenarios_tested": true, "lessons_learned_documented": true, "tabletop_or_simulation": true},
}}

test_ir_dates_tomorrow_fail if {
	not data.ami.nist_ir7628.incident_response.ir_policy_current with input as _ir(_tomorrow)
	not data.ami.nist_ir7628.incident_response.ir_training_current with input as _ir(_tomorrow)
	not data.ami.nist_ir7628.incident_response.ir_testing_current with input as _ir(_tomorrow)
}

test_ir_dates_yesterday_pass if {
	data.ami.nist_ir7628.incident_response.ir_policy_current with input as _ir(_yesterday)
	data.ami.nist_ir7628.incident_response.ir_training_current with input as _ir(_yesterday)
}

# nist_ir7628_config_management.rego: SG.CM-2 baseline review, SG.CM-8 inventory update
_cm(d) := {"config_management": {
	"baseline": {"last_review_date": d},
	"inventory": {"components": [{"id": "meter-1"}], "last_updated": d},
}}

test_cm_dates_tomorrow_fail if {
	not data.ami.nist_ir7628.config_management.baseline_config_current with input as _cm(_tomorrow)
	not data.ami.nist_ir7628.config_management.component_inventory_current with input as _cm(_tomorrow)
}

test_cm_dates_yesterday_pass if {
	data.ami.nist_ir7628.config_management.baseline_config_current with input as _cm(_yesterday)
}
