package digital_sovereignty.ai_sovereignty_fixes_test

# AI inventories must be declared (issue #301, section scan of 2026-11-28). An absent or null ai_services /
# ml_models used to read as "nothing in scope" and passed; an empty list is how none is declared. Each case
# changes the all-pass input (good, test_ai_sovereignty_fixes.rego).

import rego.v1

_ai_descriptions(vs) := {v.description | some v in vs}

test_ai_services_absent_is_evidence_missing if {
	r := ai.report with input as json.remove(good, ["/ai_services"])
	r.compliant == false
	_ai_descriptions(r.violations) == {"AI-001: evidence missing — ai_services not declared"}
}

test_ai_services_null_is_evidence_missing if {
	r := ai.report with input as object.union(good, {"ai_services": null})
	r.compliant == false
	_ai_descriptions(r.violations) == {"AI-001: evidence missing — ai_services not declared"}
	r.service_summary.total_ai_services == 0
}

test_ml_models_absent_is_evidence_missing if {
	r := ai.report with input as json.remove(good, ["/ml_models"])
	r.compliant == false
	_ai_descriptions(r.violations) == {"AI-005: evidence missing — ml_models not declared"}
}

test_ml_models_null_is_evidence_missing if {
	r := ai.report with input as object.union(good, {"ml_models": null})
	r.compliant == false
	_ai_descriptions(r.violations) == {"AI-005: evidence missing — ml_models not declared"}
}

test_ai_empty_inventories_declare_none if {
	good.ai_services == []
	good.ml_models == []
	ai.compliant with input as good
}

test_ai_report_defined_on_null_sections_and_no_input if {
	r := ai.report with input as {k: null | some k, _ in good}
	r.compliant == false
	empty := ai.report with input as {}
	r.violation_count == empty.violation_count
	none := ai.report
	none.violations == empty.violations
}

# A null opt_out_of_training on a service that trains on regulated data is not an opt-out.
test_null_opt_out_is_not_an_opt_out if {
	inp := with_svc({"service_id": "s1", "deployment_type": "self_hosted", "data_classification_processed": "sensitive", "data_used_for_training": true, "opt_out_of_training": null, "data_retention_by_provider_days": 0, "inference_location_country": "DE"})
	not ai.training_opt_out_enabled with input as inp
	has_control(ai.violations, "AI-002") with input as inp
}
