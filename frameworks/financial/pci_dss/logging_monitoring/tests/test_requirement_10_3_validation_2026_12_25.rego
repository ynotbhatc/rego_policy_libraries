package pci_dss_tests.logging_monitoring.requirement_10_3_validation_test

import rego.v1

import data.pci_dss.logging_monitoring.requirement_10 as r10

# Validation 2026-12-25: 10.3.3 accepts a central internal log server or media that is difficult to modify, and
# 10.3.4 file-integrity monitoring or change detection; WORM storage and a write-only transport are not required.

_prot(extra) := {"pci": {"audit_logs": {"protection": object.union({"write_access_limited": true, "backup": {"promptly_backed_up": true}}, extra)}}}

test_central_server_and_fim_pass_without_worm if {
	r10.audit_log_protection with input as _prot({"centralized": {"implemented": true}, "integrity": {"fim_or_change_detection": true}})
}

test_worm_storage_and_hashing_pass_without_a_central_server if {
	r10.audit_log_protection with input as _prot({"immutable_storage": {"enabled": true}, "integrity": {"checksums_or_hashing": true}})
}

test_no_change_detection_fails if {
	not r10.audit_log_protection with input as _prot({"centralized": {"implemented": true}})
}

test_no_hard_to_modify_target_fails if {
	not r10.audit_log_protection with input as _prot({"integrity": {"fim_or_change_detection": true}})
}

test_log_server_needs_no_write_only_path if {
	r10.external_log_server with input as {"pci": {"audit_logs": {"external_server": {"implemented": true}}}}
	not r10.log_server_design_informational with input as {"pci": {"audit_logs": {"external_server": {"implemented": true}}}}
}
