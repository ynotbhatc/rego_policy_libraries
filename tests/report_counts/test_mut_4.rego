package report_counts_mut_4_test

import rego.v1

import data.cis_oci.main as oci
import data.cis_oci.main_test as oci_fx
import data.digital_sovereignty.all_pass_test as ds_fx
import data.digital_sovereignty.main as ds
import data.estate_continuity.main as ec
import data.estate_continuity.main_test as ec_fx
import data.fedramp.benchmark_test as fedramp_fx
import data.fedramp.main as fedramp
import data.fisma.all_pass_test as fisma_fx
import data.fisma.main as fisma
import data.gdpr.all_pass_test as gdpr_fx
import data.gdpr.main as gdpr
import data.iso27701.main as iso27701
import data.iso27701.main_test as iso27701_fx
import data.soc2.common_criteria_test as soc2_fx
import data.soc2.main as soc2
import data.tisax.main as tisax
import data.tisax.main_test as tisax_fx

# One-fact mutations of the passing fixtures. These must hold for every input:
# passed + failed + not applicable (+ pending) = total, all >= 0, compliant false => failed >= 1 and a violation,
# compliant true => failed 0 and no violation, any violation => failed >= 1.
_holds(r) if {
	r.passed_controls >= 0
	r.failed_controls >= 0
	(r.passed_controls + r.failed_controls) + (object.get(r, "not_applicable_controls", 0) + object.get(r, "pending_controls", 0)) == r.total_controls
	_verdict_matches(r)
}

_verdict_matches(r) if {
	r.compliant == false
	r.failed_controls >= 1
	count(r.violations) >= 1
}

_verdict_matches(r) if {
	r.compliant == true
	r.failed_controls == 0
	count(r.violations) == 0
}

# Regression: a domain not compliant because a fact is missing (no finding) used to give compliant false, failed 0, no violation.
test_ds_missing_location_country_fails_a_control if {
	inp := json.patch(ds_fx.digital_sovereignty_all_pass, [{"op": "remove", "path": "/hsm_configuration/location_country"}])
	r := ds.compliance_report with input as inp
	_holds(r)
	r.compliant == false
	r.failed_controls >= 1
}

test_ds_null_egress_fact_fails_a_control if {
	inp := json.patch(ds_fx.digital_sovereignty_all_pass, [{"op": "replace", "path": "/internet_egress/blocked_destinations_documented", "value": null}])
	r := ds.compliance_report with input as inp
	_holds(r)
	r.failed_controls >= 1
}

# Regression: no hosts at all gave compliant false with total 0 and failed 0.
test_ec_hosts_removed_fails_a_control if {
	inp := json.patch(ec_fx.all_pass_input, [{"op": "remove", "path": "/hosts"}])
	r := ec.compliance_report with input as inp
	_holds(r)
	r.failed_controls == 1
	r.passed_controls == 0
}

test_ec_hosts_null_fails_a_control if {
	inp := json.patch(ec_fx.all_pass_input, [{"op": "replace", "path": "/hosts", "value": null}])
	r := ec.compliance_report with input as inp
	_holds(r)
	r.failed_controls >= 1
}

test_ec_passing_fixture_still_holds if {
	r := ec.compliance_report with input as ec_fx.all_pass_input
	_holds(r)
	r.compliant == true
	r.failed_controls == 0
}

# Representative mutations on frameworks that held already.
test_iso27701_role_removed_holds if {
	inp := json.patch(iso27701_fx._good, [{"op": "remove", "path": "/iso27701/role"}])
	r := iso27701.compliance_report with input as inp
	_holds(r)
	r.failed_controls >= 1
}

test_tisax_unknown_attestation_key_holds if {
	inp := json.patch(tisax_fx._good, [{"op": "add", "path": "/tisax/attestations/zz_unknown_key", "value": true}])
	r := tisax.compliance_report with input as inp
	_holds(r)
	r.failed_controls >= 1
}

test_soc2_categories_removed_holds if {
	inp := json.patch(soc2_fx.fixture, [{"op": "remove", "path": "/soc2/categories_in_scope"}])
	r := soc2.compliance_report with input as inp
	_holds(r)
}

test_gdpr_transfers_null_holds if {
	inp := json.patch(gdpr_fx.gdpr_all_pass, [{"op": "replace", "path": "/gdpr/transfers", "value": null}])
	r := gdpr.compliance_report with input as inp
	_holds(r)
	r.failed_controls >= 1
}

test_fisma_authorize_string_holds if {
	inp := json.patch(fisma_fx.fisma_all_pass, [{"op": "replace", "path": "/fisma/authorize", "value": "x"}])
	r := fisma.compliance_report with input as inp
	_holds(r)
	r.failed_controls >= 1
}

test_fedramp_impact_level_removed_holds if {
	inp := json.patch(fedramp_fx._low, [{"op": "remove", "path": "/impact_level"}])
	r := fedramp.compliance_report with input as inp
	_holds(r)
}

test_oci_section_null_holds if {
	inp := json.patch(oci_fx.green, [{"op": "replace", "path": "/oci/compute", "value": null}])
	r := oci.compliance_report with input as inp
	_holds(r)
	r.failed_controls >= 1
}
