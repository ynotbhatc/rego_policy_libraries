package fisma.unreadable_rows_test

import rego.v1

# Regrade 2026-12-20, H7: an information type whose impact is null or a word that is no impact level, or a whole row
# that is null, passed (7 of 7), because the rows were filtered for an empty text only.
_fx := data.fisma.all_pass_test.fisma_all_pass

_compliant(path, value) if {
	r := data.fisma.main.compliance_report with input as json.patch(_fx, [{"op": "replace", "path": path, "value": value}])
	r.compliant
}

_it := "fisma/categorize/information_types"

_bad := {
	_it: [null, "PII", {"a": _fx.fisma.categorize.information_types[0]}, [null], ["PII"], [{}]],
	sprintf("%s/0", [_it]): [null, "PII", {}],
	sprintf("%s/0/availability_impact", [_it]): [null, "", "banana", true, 1, "not_applicable"],
	sprintf("%s/0/integrity_impact", [_it]): [null, "", "banana", "not_applicable"],
	sprintf("%s/0/confidentiality_impact", [_it]): [null, "", "banana"],
	sprintf("%s/0/rationale", [_it]): [null, " ", true],
	"fisma/prepare/common_controls": [null, "AC-1", [null], ["AC-1"]],
	"fisma/prepare/common_controls/0/provider_organization": [null, " ", true],
	"fisma/select/control_baselines/selected_controls": [null, "AC-1", {"a": 1}, [null], ["AC-1", ""]],
	"fisma/select/compensating_controls_used": [null, "true"],
	"fisma/select/tailoring/tailoring_applied": [null, "true"],
}

test_unreadable_rows_and_values_fail if {
	every path, values in _bad {
		every v in values {
			not _compliant(path, v)
		}
	}
}

test_valid_impact_values_pass if {
	every path, values in {
		"fisma/prepare/common_controls/0/inheritance_documented": [true],
		sprintf("%s/0/availability_impact", [_it]): ["low", "moderate", "high", "High"],
		sprintf("%s/0/confidentiality_impact", [_it]): ["low", "not_applicable", "Not Applicable"],
		"fisma/select/control_baselines/selected_controls": [["AC-1"], [{"control_id": "AC-1"}]],
	} {
		every v in values {
			_compliant(path, v)
		}
	}
}

# The system security plan and the authorization package compared texts with `x != ""`, true for null.
_flow := {"data_type": "PII", "source": "web", "destination": "db", "protection_mechanisms": ["TLS"], "classification": "CUI"}

test_ssp_null_texts_fail if {
	data.fisma.ssp.data_flows_mapped with input as {"ssp": {"environment": {"data_flows": [_flow]}}}
	every flows in [null, "PII", [null], {"a": _flow}, [object.union(_flow, {"source": null})], [object.union(_flow, {"protection_mechanisms": [null]})]] {
		not data.fisma.ssp.data_flows_mapped with input as {"ssp": {"environment": {"data_flows": flows}}}
	}
}

test_ato_authorization_status_needs_a_date if {
	decision := {"authorizing_official_decision": "authorize", "authorization_current": true}
	every date in [null, " ", [null]] {
		not data.fisma.main.authorization_status == "AUTHORIZED" with input as {"fisma": {"authorize": {"decision": object.union(decision, {"authorization_expiration_date": date})}}}
	}
	data.fisma.main.authorization_status == "AUTHORIZED" with input as {"fisma": {"authorize": {"decision": object.union(decision, {"authorization_expiration_date": "2028-01-31"})}}}
}
