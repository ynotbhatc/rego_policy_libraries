package report_counts_h1_test

import rego.v1

import data.cis_m365_v7.control_results_test as m365_fx
import data.cis_m365_v7.main as m365
import data.cis_oci.main as oci
import data.cis_oci.main_test as oci_fx
import data.digital_sovereignty.all_pass_test as ds_fx
import data.digital_sovereignty.main as ds
import data.estate_continuity.main as ec
import data.estate_continuity.main_test as ec_fx
import data.fedramp.benchmark_test as fedramp_fx
import data.fedramp.main as fedramp

# ── cis_m365_v7: passed_controls added; counts come from control_results ────
test_m365_pass_fixture if {
	r := m365.compliance_report with input as m365_fx.fixture_compliant
	r.passed_controls == 160
	r.failed_controls == 0
	r.total_controls == 160
}

test_m365_profile_not_applicable_in_neither if {
	r := m365.compliance_report with input as object.union(m365_fx.fixture_compliant, {"cis_profile": {"licence": "E3", "level": 1}})
	r.total_controls == 100
	r.passed_controls == 100
	r.failed_controls == 0
}

test_m365_partial if {
	inp := object.remove(m365_fx.fixture_compliant, ["purview"])
	r := m365.compliance_report with input as inp
	r.failed_controls >= 1
	r.passed_controls >= 1
	r.passed_controls + r.failed_controls == r.total_controls
}

test_m365_empty if {
	r := m365.compliance_report with input as {}
	r.passed_controls == 0
	r.failed_controls == r.total_controls
}

# ── cis_oci ──────────────────────────────────────────────────────────────────
test_oci_pass_fixture if {
	r := oci.compliance_report with input as oci_fx.green
	r.compliant == true
	r.failed_controls == 0
	r.passed_controls == 54
	r.total_controls == 54
}

test_oci_partial_counts_controls_not_findings if {
	inp := {"oci": object.union(oci_fx.green.oci, {"cloud_guard": {"enabled": false}})}
	r := oci.compliance_report with input as inp
	r.compliant == false
	r.failed_controls >= 1
	r.failed_controls <= r.violation_count
	r.passed_controls == 54 - r.failed_controls
}

test_oci_empty if {
	r := oci.compliance_report with input as {}
	r.compliant == false
	r.passed_controls == 0
	r.failed_controls == 54
}

# ── digital_sovereignty ──────────────────────────────────────────────────────
test_ds_pass_fixture if {
	r := ds.compliance_report with input as ds_fx.digital_sovereignty_all_pass
	r.compliant == true
	r.failed_controls == 0
	r.passed_controls == r.total_controls
}

test_ds_partial if {
	inp := object.remove(ds_fx.digital_sovereignty_all_pass, ["breach_notification"])
	r := ds.compliance_report with input as inp
	r.compliant == false
	r.failed_controls >= 1
	r.failed_controls <= r.violation_count
	r.passed_controls == r.total_controls - r.failed_controls
	r.passed_controls >= 1
}

test_ds_empty if {
	r := ds.compliance_report with input as {}
	r.compliant == false
	r.passed_controls == 0
	r.failed_controls == r.total_controls
}

# ── estate_continuity: one control per host record ───────────────────────────
test_ec_pass_fixture if {
	r := ec.compliance_report with input as ec_fx.all_pass_input
	r.compliant == true
	r.total_controls == 4
	r.failed_controls == 0
	r.passed_controls == 2
	r.not_applicable_controls == 1
	r.pending_controls == 1
}

test_ec_partial if {
	extra := {"name": "db-01", "in_inventory": true, "provider": "aws_ec2", "provider_state": "running", "hours_since_evaluated": 100, "last_attempt": {"outcome": "unreachable"}}
	inp := object.union(ec_fx.all_pass_input, {"hosts": array.concat(ec_fx.all_pass_input.hosts, [extra])})
	r := ec.compliance_report with input as inp
	r.compliant == false
	r.total_controls == 5
	r.failed_controls == 1
	r.passed_controls == 2
	r.not_applicable_controls == 1
	r.pending_controls == 1
}

test_ec_duplicate_names_fail_both_records if {
	h := ec_fx.all_pass_input.hosts[0]
	inp := {"hosts": [h, h]}
	r := ec.compliance_report with input as inp
	r.compliant == false
	r.failed_controls == 2
	r.passed_controls == 0
}

# ── fedramp ──────────────────────────────────────────────────────────────────
test_fedramp_pass_fixture if {
	r := fedramp.compliance_report with input as fedramp_fx._low
	r.failed_controls == 0
	r.passed_controls == r.total_controls
}

test_fedramp_partial if {
	inp := object.union(fedramp_fx._low, {"cryptography": {"fips_140_validated": false, "algorithms_in_use": ["AES-256"]}})
	r := fedramp.compliance_report with input as inp
	r.compliant == false
	r.failed_controls >= 1
	r.passed_controls == r.total_controls - r.failed_controls
	r.passed_controls >= 1
}

test_fedramp_empty if {
	r := fedramp.compliance_report with input as {}
	r.compliant == false
	r.passed_controls == 0
	r.failed_controls == r.total_controls
}
