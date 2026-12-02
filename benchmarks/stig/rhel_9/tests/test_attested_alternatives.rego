package stig.rhel_9.attested_alternatives_test

import rego.v1

import data.stig.rhel_9.account_auth
import data.stig.rhel_9.ssh_config

# Section inputs on which a rule is satisfied by its attested alternative, not by its machine check. The green
# fixture meets every machine check, so on it input.attest and the facts an alternative reads decide nothing;
# these two show the facts scored, and the bad values below each open the rule (issue #301).
#
# Each is an input for ONE section: the facts of an unrelated section are left out (input.audit_rules; for the
# sshd input also input.pam_d), so it is an all-pass input of the section it is written for and of no other
# entrypoint, and the green fixture stays the reference input of the benchmark.

fx := data.stig.rhel_9.green_test.green_fixture

# stig.rhel_9.account_auth, RHEL-09-412080: StopIdleSessionSec is not collected; Not_Applicable on a cloud-hosted
# system with sshd ClientAliveInterval between 1 and 600 (the green fixture's ssh_config has 600)
cloud_hosted_fixture := json.patch(fx, [
	{"op": "remove", "path": "/audit_rules"},
	{"op": "remove", "path": "/logind_conf"},
	{"op": "add", "path": "/attest/rhel_09_412080_cloud_hosted", "value": true},
])

# stig.rhel_9.ssh_config, RHEL-09-255155: X11Forwarding is yes, documented with the ISSO
x11_documented_fixture := json.patch(fx, [
	{"op": "remove", "path": "/audit_rules"},
	{"op": "remove", "path": "/pam_d"},
	{"op": "replace", "path": "/ssh_config/X11Forwarding", "value": "yes"},
	{"op": "add", "path": "/attest/rhel_09_255155_x11_documented", "value": true},
])

test_fixtures_are_section_inputs if {
	not data.stig.rhel_9.audit_logging.compliant with input as cloud_hosted_fixture
	not ssh_config.compliant with input as json.patch(cloud_hosted_fixture, [{"op": "remove", "path": "/ssh_config"}])
	not data.stig.rhel_9.audit_logging.compliant with input as x11_documented_fixture
	not account_auth.compliant with input as x11_documented_fixture
}

test_cloud_hosted_fixture_passes_by_the_alternative if {
	account_auth.compliant with input as cloud_hosted_fixture
	account_auth.status_rhel_09_412080 == "Not_Applicable" with input as cloud_hosted_fixture
}

test_412080_attestation_must_be_boolean_true if {
	every bad in [false, "true", "false", 1, null] {
		inp := json.patch(cloud_hosted_fixture, [{"op": "replace", "path": "/attest/rhel_09_412080_cloud_hosted", "value": bad}])
		account_auth.status_rhel_09_412080 == "Open" with input as inp
		not account_auth.compliant with input as inp
	}
	every gone in ["/attest/rhel_09_412080_cloud_hosted", "/attest"] {
		inp := json.patch(cloud_hosted_fixture, [{"op": "remove", "path": gone}])
		account_auth.status_rhel_09_412080 == "Open" with input as inp
		not account_auth.compliant with input as inp
	}
	null_attest := json.patch(cloud_hosted_fixture, [{"op": "replace", "path": "/attest", "value": null}])
	not account_auth.compliant with input as null_attest
}

test_412080_interval_must_be_a_number_in_range if {
	every bad in ["600", 0, 601, 600.5, true, null] {
		inp := json.patch(cloud_hosted_fixture, [{"op": "replace", "path": "/ssh_config/ClientAliveInterval", "value": bad}])
		account_auth.status_rhel_09_412080 == "Open" with input as inp
		not account_auth.compliant with input as inp
	}
	no_ssh := json.patch(cloud_hosted_fixture, [{"op": "remove", "path": "/ssh_config"}])
	account_auth.status_rhel_09_412080 == "Open" with input as no_ssh
	not account_auth.compliant with input as no_ssh
	d := account_auth.detail_rhel_09_412080 with input as json.patch(cloud_hosted_fixture, [
		{"op": "add", "path": "/logind_conf", "value": {"StopIdleSessionSec": "900"}},
		{"op": "replace", "path": "/ssh_config/ClientAliveInterval", "value": "600"},
	])
	d == "RHEL-09-412080: evidence invalid — ssh_config.ClientAliveInterval is not a number (got string)"
}

test_x11_documented_fixture_passes_by_the_alternative if {
	ssh_config.compliant with input as x11_documented_fixture
	ssh_config.status_rhel_09_255155 == "Not_a_Finding" with input as x11_documented_fixture
}

test_255155_attestation_must_be_boolean_true if {
	every bad in [false, "true", "false", 1, null] {
		inp := json.patch(x11_documented_fixture, [{"op": "replace", "path": "/attest/rhel_09_255155_x11_documented", "value": bad}])
		ssh_config.status_rhel_09_255155 == "Open" with input as inp
		not ssh_config.compliant with input as inp
	}
	every gone in ["/attest/rhel_09_255155_x11_documented", "/attest"] {
		inp := json.patch(x11_documented_fixture, [{"op": "remove", "path": gone}])
		ssh_config.status_rhel_09_255155 == "Open" with input as inp
		not ssh_config.compliant with input as inp
	}
	null_attest := json.patch(x11_documented_fixture, [{"op": "replace", "path": "/attest", "value": null}])
	not ssh_config.compliant with input as null_attest
}
