package security.crypto_miner_detection_test

import rego.v1

test_not_clean_without_facts if {
	c := object.get(data.security.crypto_miner_detection, "compliant", false) with input as {}
	not c == true
}

test_clean_host_with_facts_is_compliant if {
	data.security.crypto_miner_detection.compliant with input as {"running_processes": [], "installed_packages": [], "network_connections": [], "systemd_services": [], "cron_jobs": [], "suspicious_files": []}
}

# 2026-11-24: a host is clean only when all six fact lists were collected; two of six is not an evaluation.
test_partial_facts_are_not_a_clean_host if {
	not data.security.crypto_miner_detection.compliant with input as {"running_processes": [], "network_connections": []}
}

# Semantic review 2026-11-13: a detection must not be dropped because a name/pid field is absent.
test_miner_process_without_name_still_violates if {
	inp := {"running_processes": [{"cmdline": "./xmrig -o pool.minexmr.com", "pid": 123}]}
	v := data.security.crypto_miner_detection.violations with input as inp
	count(v) > 0
	not data.security.crypto_miner_detection.compliant with input as inp
}

# Audit 2026-11-17 finding 18: the default is false, so empty input is an
# explicit false (not merely "not true"), a clean host is true, and a host
# with a detection is false.
test_empty_input_compliant_is_false if {
	data.security.crypto_miner_detection.compliant == false with input as {}
}

test_clean_host_compliant_is_true if {
	data.security.crypto_miner_detection.compliant == true with input as {"running_processes": [{"name": "sshd", "cmdline": "/usr/sbin/sshd -D", "pid": 1}], "installed_packages": [], "network_connections": [], "systemd_services": [], "cron_jobs": [], "suspicious_files": []}
}

test_miner_host_compliant_is_false if {
	data.security.crypto_miner_detection.compliant == false with input as {"running_processes": [{"name": "xmrig", "cmdline": "./xmrig", "pid": 9}]}
}

# Validation 2026-12-25: a stratum host is a mining-pool finding on any port and in any letter case.
_clean := {
	"running_processes": [],
	"installed_packages": [],
	"network_connections": [{"remote_host": "Stratum.Unlisted-Pool.example", "remote_port": 443, "state": "ESTABLISHED"}],
	"systemd_services": [],
	"cron_jobs": [],
	"suspicious_files": [],
}

test_stratum_host_on_an_unlisted_port_is_a_finding if {
	r := data.security.crypto_miner_detection.compliance_assessment with input as _clean
	r.compliant == false
	count(r.findings.mining_pool_connections) == 1
	some v in r.violations
	startswith(v, "CRITICAL: Connection to mining pool detected - Stratum.Unlisted-Pool.example")
}

test_ordinary_host_on_443_is_clean if {
	inp := object.union(_clean, {"network_connections": [{"remote_host": "api.example.com", "remote_port": 443, "state": "ESTABLISHED"}]})
	data.security.crypto_miner_detection.compliant with input as inp
}
