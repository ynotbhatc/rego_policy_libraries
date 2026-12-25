# Crypto Miner Detection Policy
# Detects indicators of unauthorized cryptocurrency mining software
# Part of Ansible Automated Compliance (AAC) security controls

# METADATA
# title: "Crypto Miner Detection Policy"
# custom:
#   class: threat-detection
#   framework: crypto_mining
#   source: aac
#   domains: [threat, cryptomining]
#   coverage:
#     checks: 22
#     cited: 1
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: none
#     guard: self
#     as_of: v2.5.0
package security.crypto_miner_detection

import rego.v1

# =============================================================================
# KNOWN CRYPTO MINER INDICATORS
# =============================================================================

# Common crypto miner process names
known_miner_processes := [
	"xmrig", "xmr-stak", "minerd", "cgminer", "bfgminer", "cpuminer",
	"ethminer", "claymore", "phoenixminer", "t-rex", "nbminer", "gminer",
	"lolminer", "teamredminer", "nanominer", "srbminer", "wildrig",
	"cryptonight", "stratum", "nicehash", "minergate", "coinhive",
	"kryptex", "honeyminer", "cudo", "awesome-miner", "easyminer",
]

# Known mining pool domains/patterns
known_mining_pools := [
	"pool.minexmr.com", "xmrpool.eu", "supportxmr.com", "nanopool.org",
	"2miners.com", "f2pool.com", "antpool.com", "poolin.com", "btc.com",
	"slushpool.com", "nicehash.com", "ethermine.org", "flexpool.io",
	"hiveon.net", "sparkpool.com", "miningpoolhub.com", "prohashing.com",
	"zpool.ca", "mining-dutch.nl", "hashvault.pro",
]

# Suspicious ports commonly used by miners
suspicious_ports := [3333, 4444, 5555, 7777, 8888, 9999, 14444, 45700]

# =============================================================================
# PROCESS DETECTION
# =============================================================================

# Check for known miner processes
miner_process_detected contains process if {
	some process in input.running_processes
	some miner in known_miner_processes
	contains(lower(process.name), miner)
}

miner_process_detected contains process if {
	some process in input.running_processes
	some miner in known_miner_processes
	contains(lower(process.cmdline), miner)
}

# High CPU usage processes (potential mining indicator). Reported in findings.high_cpu_processes and kept out of the
# verdict on purpose: a build, a database or a batch job runs above 80% for 30 minutes as often as a miner does, so
# it is a lead for an analyst, not evidence of mining.
high_cpu_processes contains process if {
	some process in input.running_processes
	is_number(process.cpu_percent)
	process.cpu_percent > 80
	is_number(process.running_time_minutes)
	process.running_time_minutes > 30
}

# =============================================================================
# PACKAGE DETECTION
# =============================================================================

# Check for miner packages installed
miner_package_detected contains pkg if {
	some pkg in input.installed_packages
	some miner in known_miner_processes
	contains(lower(pkg.name), miner)
}

# =============================================================================
# NETWORK DETECTION
# =============================================================================

# Check for connections to known mining pools
mining_pool_connection contains conn if {
	some conn in input.network_connections
	some pool in known_mining_pools
	contains(lower(conn.remote_host), pool)
}

# Check for connections on suspicious ports. A socket that is closed or only listens is none; any other state, and one
# that was not collected, counts.
suspicious_port_connection contains conn if {
	some conn in input.network_connections
	some port in suspicious_ports
	conn.remote_port == port
	state := upper(trim_space(sprintf("%v", [object.get(conn, "state", "not collected")])))
	not state in {"LISTEN", "LISTENING", "CLOSE", "CLOSED", "TIME_WAIT", "TIME-WAIT"}
}

# Stratum protocol (the mining protocol): a remote host named after it ("stratum.pool.example", "stratum+tcp://...")
# is a pool connection whatever its port, and the letter case of the name does not matter. Port 3333 is already one
# of suspicious_ports. Until 2026-12-25 stratum_connection was computed and fed no finding (validation 2026-12-25).
stratum_connection contains conn if {
	some conn in input.network_connections
	is_string(conn.remote_host)
	contains(lower(conn.remote_host), "stratum")
}

mining_pool_connection contains conn if some conn in stratum_connection

# =============================================================================
# FILE SYSTEM DETECTION
# =============================================================================

# Check for miner configuration files
miner_config_detected contains file if {
	some file in input.suspicious_files
	some miner in known_miner_processes
	contains(lower(file.path), miner)
}

miner_config_detected contains file if {
	some file in input.suspicious_files
	endswith(lower(file.path), "config.json")
	contains(lower(file.content), "pool")
	contains(lower(file.content), "wallet")
}

# =============================================================================
# SYSTEMD/SERVICE DETECTION
# =============================================================================

# Check for miner services
miner_service_detected contains svc if {
	some svc in input.systemd_services
	some miner in known_miner_processes
	contains(lower(svc.name), miner)
}

miner_service_detected contains svc if {
	some svc in input.systemd_services
	some miner in known_miner_processes
	contains(lower(svc.exec_start), miner)
}

# =============================================================================
# CRON JOB DETECTION
# =============================================================================

# Check for miner cron jobs
miner_cron_detected contains job if {
	some job in input.cron_jobs
	some miner in known_miner_processes
	contains(lower(job.command), miner)
}

# =============================================================================
# COMPLIANCE VIOLATIONS
# =============================================================================

violations contains msg if {
	count(miner_process_detected) > 0
	some process in miner_process_detected
	msg := sprintf("CRITICAL: Crypto miner process detected - %s (PID: %v)", [object.get(process, "name", "unknown"), object.get(process, "pid", "unknown")])
}

violations contains msg if {
	count(miner_package_detected) > 0
	some pkg in miner_package_detected
	msg := sprintf("HIGH: Crypto miner package installed - %s", [object.get(pkg, "name", "unknown")])
}

violations contains msg if {
	count(mining_pool_connection) > 0
	some conn in mining_pool_connection
	msg := sprintf("CRITICAL: Connection to mining pool detected - %s:%v", [object.get(conn, "remote_host", "unknown"), object.get(conn, "remote_port", "unknown")])
}

violations contains msg if {
	count(suspicious_port_connection) > 0
	some conn in suspicious_port_connection
	msg := sprintf("MEDIUM: Suspicious connection on mining port - %s:%v", [object.get(conn, "remote_host", "unknown"), object.get(conn, "remote_port", "unknown")])
}

violations contains msg if {
	count(miner_service_detected) > 0
	some svc in miner_service_detected
	msg := sprintf("CRITICAL: Crypto miner systemd service detected - %s", [object.get(svc, "name", "unknown")])
}

violations contains msg if {
	count(miner_cron_detected) > 0
	some job in miner_cron_detected
	msg := sprintf("HIGH: Crypto miner cron job detected - %s", [object.get(job, "command", "unknown")])
}

violations contains msg if {
	count(miner_config_detected) > 0
	some file in miner_config_detected
	msg := sprintf("MEDIUM: Crypto miner configuration file detected - %s", [object.get(file, "path", "unknown")])
}

# =============================================================================
# COMPLIANCE STATUS
# =============================================================================

# fail-closed: a host with no facts has not been checked, so it is not reported clean
# A fact is present when it is a list (an empty list says the collector looked and found none), and every
# one of the six must be sent: a detection whose list was not collected did not run. The fields
# the detections read, with their types: a fact or a field of another type cannot be searched, so it is
# reported and the host is not clean.
fact_names := {"running_processes", "installed_packages", "network_connections", "systemd_services", "cron_jobs", "suspicious_files"}

# [fact, field, type]
fact_fields := [
	["running_processes", "name", "string"],
	["running_processes", "cmdline", "string"],
	["running_processes", "pid", "number"],
	["running_processes", "cpu_percent", "number"],
	["running_processes", "running_time_minutes", "number"],
	["installed_packages", "name", "string"],
	["network_connections", "remote_host", "string"],
	["network_connections", "remote_port", "number"],
	["systemd_services", "name", "string"],
	["systemd_services", "exec_start", "string"],
	["cron_jobs", "command", "string"],
	["suspicious_files", "path", "string"],
	["suspicious_files", "content", "string"],
]

_facts_present if {
	some fact in fact_names
	is_array(input[fact])
}

violations contains msg if {
	_facts_present
	some fact in fact_names
	not fact in object.keys(input)
	msg := sprintf("EVIDENCE MISSING - %s not collected (a list; empty when there are none); the host was NOT evaluated on it", [fact])
}

violations contains msg if {
	some fact in fact_names
	fact in object.keys(input)
	not is_array(input[fact])
	msg := sprintf("EVIDENCE INVALID - %s must be a list, got %s; the host was NOT evaluated on it", [fact, type_name(input[fact])])
}

violations contains msg if {
	some fact in fact_names
	is_array(input[fact])
	some i, item in input[fact]
	not is_object(item)
	msg := sprintf("EVIDENCE INVALID - %s[%d] must be an object, got %s", [fact, i, type_name(item)])
}

violations contains msg if {
	some [fact, field, type] in fact_fields
	is_array(input[fact])
	some i, item in input[fact]
	value := item[field]
	type_name(value) != type
	msg := sprintf("EVIDENCE INVALID - %s[%d].%s must be a %s, got %s", [fact, i, field, type, type_name(value)])
}

# The field each detection matches on must be there: an item without it was not searched. A process is matched on its
# name and its command line (a renamed miner shows only there); send "" for a kernel thread, which has none. A service
# is matched the same way on its name and its ExecStart; send "" for a unit that has no ExecStart.
required_fields := {
	"running_processes": {"name", "cmdline"},
	"installed_packages": {"name"},
	"network_connections": {"remote_host", "remote_port"},
	"systemd_services": {"name", "exec_start"},
	"cron_jobs": {"command"},
	"suspicious_files": {"path"},
}

violations contains msg if {
	some fact, fields in required_fields
	is_array(input[fact])
	some i, item in input[fact]
	is_object(item)
	some field in fields
	not field in object.keys(item)
	msg := sprintf("EVIDENCE MISSING - %s[%d].%s not collected; the item was NOT evaluated on it", [fact, i, field])
}

violations contains "FAIL-CLOSED - no facts supplied (running_processes, installed_packages, network_connections, systemd_services, cron_jobs, suspicious_files); the host was NOT evaluated" if {
	not _facts_present
}

# Fail closed: compliant only when the rule below proves it. (Was
# `default compliant := true` overridden by a false-if-violations rule, which
# was safe only while the missing-facts violation existed.)
# The seven detection controls, each read from one list of facts. A control is passed only when the list was
# collected (a list of objects whose fields the control reads hold the right type) and nothing was detected in it;
# a list that is missing, null or full of nulls is not evidence of a clean host.
control_facts := {
	"miner_processes": ["running_processes", {"name"}],
	"miner_packages": ["installed_packages", {"name"}],
	"mining_pool_connections": ["network_connections", {"remote_host"}],
	"suspicious_connections": ["network_connections", {"remote_port"}],
	"miner_services": ["systemd_services", {"name"}],
	"miner_cron_jobs": ["cron_jobs", {"command"}],
	"miner_config_files": ["suspicious_files", {"path"}],
}

# {fact: {field: expected type}} from fact_fields
field_types := {fact: {field: type |
	some [f, field, type] in fact_fields
	f == fact
} |
	some [fact, _, _] in fact_fields
}

collected_controls contains c if {
	some c, spec in control_facts
	fact := spec[0]
	is_array(input[fact])
	every item in input[fact] {
		is_object(item)
		every field in spec[1] {
			type_name(item[field]) == field_types[fact][field]
		}
	}
}

clear_controls contains "miner_processes" if count(miner_process_detected) == 0

clear_controls contains "miner_packages" if count(miner_package_detected) == 0

clear_controls contains "mining_pool_connections" if count(mining_pool_connection) == 0

clear_controls contains "suspicious_connections" if count(suspicious_port_connection) == 0

clear_controls contains "miner_services" if count(miner_service_detected) == 0

clear_controls contains "miner_cron_jobs" if count(miner_cron_detected) == 0

clear_controls contains "miner_config_files" if count(miner_config_detected) == 0

passed_controls := count(collected_controls & clear_controls)

default compliant := false

compliant if {
	count(violations) == 0
}

# Risk level based on findings - using helper booleans to avoid recursion
has_critical_findings if {
	count(miner_process_detected) > 0
}

has_critical_findings if {
	count(mining_pool_connection) > 0
}

has_critical_findings if {
	count(miner_service_detected) > 0
}

has_high_findings if {
	count(miner_package_detected) > 0
}

has_high_findings if {
	count(miner_cron_detected) > 0
}

has_medium_findings if {
	count(suspicious_port_connection) > 0
}

has_medium_findings if {
	count(miner_config_detected) > 0
}

# Calculate risk level without recursion
risk_level := "critical" if {
	has_critical_findings
}

risk_level := "high" if {
	not has_critical_findings
	has_high_findings
}

risk_level := "medium" if {
	not has_critical_findings
	not has_high_findings
	has_medium_findings
}

risk_level := "low" if {
	not has_critical_findings
	not has_high_findings
	not has_medium_findings
}

# =============================================================================
# COMPLIANCE ASSESSMENT
# =============================================================================

compliance_assessment := {
	"policy": "Crypto Miner Detection",
	"version": "1.0.0",
	"compliant": compliant,
	"risk_level": risk_level,
	"total_violations": count(violations),
	"controls": sort([c | some c, _ in control_facts]),
	"passed_controls": passed_controls,
	"violations": violations,
	"findings": {
		"miner_processes": miner_process_detected,
		"miner_packages": miner_package_detected,
		"mining_pool_connections": mining_pool_connection,
		"suspicious_connections": suspicious_port_connection,
		"miner_services": miner_service_detected,
		"miner_cron_jobs": miner_cron_detected,
		"miner_config_files": miner_config_detected,
		"high_cpu_processes": high_cpu_processes,
	},
	"recommendation": recommendation,
}

recommendation := "No crypto mining indicators detected. System is compliant." if {
	compliant
}

recommendation := "IMMEDIATE ACTION REQUIRED: Crypto mining software detected. Initiate remediation playbook to remove unauthorized mining software." if {
	not compliant
}
