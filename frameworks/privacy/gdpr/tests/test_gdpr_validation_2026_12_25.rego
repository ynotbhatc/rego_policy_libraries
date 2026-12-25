# Validation 2026-12-25: Art. 45 adequacy without SCCs, Art. 9(2) conditions other than consent, the
# Art. 35(3)(b) DPIA trigger, Art. 32 "as appropriate", and the consent gate. Each behaviour both ways.
package gdpr.validation_2026_12_25_test

import rego.v1

import data.gdpr.compliance as pkg
import data.gdpr.compliance_test.full_input as full

_patch(ops) := json.patch(full, ops)

test_adequacy_decision_alone_covers_a_transfer if {
	inp := _patch([
		{"op": "replace", "path": "/gdpr/international_transfers/scc_or_bcr/implemented", "value": false},
		{"op": "add", "path": "/gdpr/international_transfers/adequacy_decision", "value": {"covers_all_destinations": true}},
	])
	pkg.international_transfers with input as inp
}

test_no_adequacy_and_no_scc_fails if {
	inp := _patch([
		{"op": "replace", "path": "/gdpr/international_transfers/scc_or_bcr/implemented", "value": false},
		{"op": "add", "path": "/gdpr/international_transfers/adequacy_decision", "value": {"covers_all_destinations": false}},
	])
	not pkg.international_transfers with input as inp
	not pkg.compliant with input as inp
}

test_art9_2_h_without_consent_and_not_large_scale_passes if {
	inp := _patch([
		{"op": "replace", "path": "/gdpr/special_category_data/explicit_consent", "value": false},
		{"op": "add", "path": "/gdpr/special_category_data/art9_2_condition", "value": "h"},
		{"op": "replace", "path": "/gdpr/special_category_data/dpia/conducted", "value": false},
		{"op": "add", "path": "/gdpr/special_category_data/large_scale", "value": false},
	])
	pkg.special_category_data with input as inp
}

test_art9_no_condition_fails if {
	every cond in ["a", "k", "", 8] {
		inp := _patch([
			{"op": "replace", "path": "/gdpr/special_category_data/explicit_consent", "value": false},
			{"op": "add", "path": "/gdpr/special_category_data/art9_2_condition", "value": cond},
		])
		not pkg.special_category_data with input as inp
	}
}

test_dpia_required_when_large_scale_or_unstated if {
	every ls in [true, "false", null] {
		inp := _patch([
			{"op": "replace", "path": "/gdpr/special_category_data/dpia/conducted", "value": false},
			{"op": "add", "path": "/gdpr/special_category_data/large_scale", "value": ls},
		])
		not pkg.special_category_data with input as inp
	}
}

test_pseudonymisation_assessed_not_appropriate_passes_and_anonymisation_not_required if {
	inp := _patch([
		{"op": "replace", "path": "/gdpr/technical_measures/pseudonymisation/implemented", "value": false},
		{"op": "add", "path": "/gdpr/technical_measures/pseudonymisation/assessed_not_appropriate", "value": true},
		{"op": "remove", "path": "/gdpr/technical_measures/anonymisation"},
	])
	pkg.encryption_pseudonymisation with input as inp
	neither := _patch([{"op": "replace", "path": "/gdpr/technical_measures/pseudonymisation/implemented", "value": false}])
	not pkg.encryption_pseudonymisation with input as neither
}

test_consent_checks_apply_only_when_consent_is_relied_on if {
	no_consent := json.remove(_patch([{"op": "replace", "path": "/gdpr/lawful_basis/consent_relied_on", "value": false}]), ["gdpr/consent"])
	pkg.consent_management with input as no_consent
	relied := json.remove(full, ["gdpr/consent"])
	not pkg.consent_management with input as relied
}
