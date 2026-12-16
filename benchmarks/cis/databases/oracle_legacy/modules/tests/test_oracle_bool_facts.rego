package cis_oracle.bool_facts_test

import rego.v1

import data.cis_oracle.installation_patches as ip
import data.cis_oracle.listener_configuration as lc

# Audit 2026-11-29 sweep: `not oracle_version.supported`, `not oracle_inventory.exists`,
# `not admin_restrictions_enabled` and `not logging_enabled` read the string "false" as true and
# suppressed CIS 1.1, 2.1.2 and 2.1.3; `password_protected == false` and
# `valid_node_checking_enabled == false` let a missing or string value pass 2.1.5 and 2.1.6.
# Only the boolean true passes.

bad_values := [false, "false", "true", 1, 0, null]

has_prefix(vs, prefix) if {
	some v in vs
	startswith(v, prefix)
}

# ── installation_patches ───────────────────────────────────────────────

ip_base := {
	"oracle_version": {"supported": true, "version": "19c", "end_of_support": "2027-04-30"},
	"critical_patches": {"days_since_last_patch": 10, "critical_missing": 0},
	"oracle_home": {"permissions": "755", "owner": "oracle", "group": "oinstall"},
	"oracle_inventory": {"exists": true, "permissions": "755"},
}

ip_set(ptr, v) := json.patch(ip_base, [{"op": "replace", "path": ptr, "value": v}])

test_ip_base_compliant if {
	ip.compliant with input as ip_base
	r := ip.report with input as ip_base
	r.risk_level == "low"
}

test_supported_only_true if {
	every v in bad_values {
		vs := ip.violations with input as ip_set("/oracle_version/supported", v)
		has_prefix(vs, "CIS 1.1: Oracle version 19c is not supported")
		r := ip.report with input as ip_set("/oracle_version/supported", v)
		r.risk_level == "critical"
	}
	vs := ip.violations with input as json.remove(ip_base, ["/oracle_version/supported"])
	"CIS 1.1: Oracle version 19c is not supported (end of support: 2027-04-30) [evidence missing: supported not collected]" in vs
	vs2 := ip.violations with input as ip_set("/oracle_version/supported", "false")
	"CIS 1.1: Oracle version 19c is not supported (end of support: 2027-04-30) [evidence invalid: supported is not a boolean (got string)]" in vs2
}

test_unsupported_without_version_still_reported if {
	vs := ip.violations with input as {"oracle_version": {"supported": false}}
	"CIS 1.1: Oracle version unknown is not supported (end of support: unknown)" in vs
}

test_inventory_exists_only_true if {
	every v in bad_values {
		vs := ip.violations with input as ip_set("/oracle_inventory/exists", v)
		has_prefix(vs, "CIS 1.1: Oracle inventory (oraInventory) does not exist or is not accessible")
	}
	vs := ip.violations with input as json.remove(ip_base, ["/oracle_inventory/exists"])
	"CIS 1.1: Oracle inventory (oraInventory) does not exist or is not accessible [evidence missing: exists not collected]" in vs
}

# ── listener_configuration ─────────────────────────────────────────────

good_listener := {
	"name": "L1", "services": ["svc"], "admin_restrictions": "ON", "logging_enabled": true,
	"log_directory": "/var/log", "port": 1999, "password_protected": true, "secure_protocol": "TCPS",
	"valid_node_checking_enabled": true,
}

lc_base := {"listeners": [good_listener], "listener_ora": {"admin_restrictions_enabled": true, "contains_extproc": false, "file_permissions": "640", "owner": "oracle"}}

lc_set(ptr, v) := json.patch(lc_base, [{"op": "replace", "path": ptr, "value": v}])

listener_facts := {
	"/listeners/0/logging_enabled": "CIS 2.1.3: Listener 'L1' does not have logging enabled",
	"/listeners/0/password_protected": "CIS 2.1.5: Listener 'L1' is not password protected",
	"/listeners/0/valid_node_checking_enabled": "CIS 2.1.6: Listener 'L1' does not have VALID_NODE_CHECKING enabled",
	"/listener_ora/admin_restrictions_enabled": "CIS 2.1.2: ADMIN_RESTRICTIONS is not set to ON in listener.ora",
}

test_lc_base_compliant if {
	lc.compliant with input as lc_base
}

test_listener_facts_only_true if {
	every ptr, prefix in listener_facts {
		every v in bad_values {
			vs := lc.violations with input as lc_set(ptr, v)
			has_prefix(vs, prefix)
			not lc.compliant with input as lc_set(ptr, v)
		}
		vs := lc.violations with input as json.remove(lc_base, [ptr])
		has_prefix(vs, prefix)
	}
}

test_listener_messages_say_why if {
	vs := lc.violations with input as lc_set("/listeners/0/password_protected", "false")
	"CIS 2.1.5: Listener 'L1' is not password protected [evidence invalid: password_protected is not a boolean (got string)]" in vs
	ws := lc.violations with input as lc_set("/listeners/0/logging_enabled", false)
	"CIS 2.1.3: Listener 'L1' does not have logging enabled" in ws
	r := lc.report with input as lc_set("/listeners/0/password_protected", "true")
	r.listener_summary.not_password_protected == 1
}

test_logging_needs_a_directory if {
	vs := lc.violations with input as json.remove(lc_base, ["/listeners/0/log_directory"])
	"CIS 2.1.3: Listener 'L1' logging directory is not configured" in vs
	ws := lc.violations with input as lc_set("/listeners/0/log_directory", "")
	"CIS 2.1.3: Listener 'L1' logging directory is not configured" in ws
}

test_listener_without_name_still_reported if {
	vs := lc.violations with input as json.remove(lc_set("/listeners/0/port", 1521), ["/listeners/0/name"])
	"CIS 2.1.4: Listener 'unknown' is using default port 1521 (security through obscurity)" in vs
}

# Found by the section bad-input check: a missing or string port passed 2.1.4, a null listener_ora or
# oracle_inventory dropped the finding, and a missing critical_patches block passed CIS 1.1.
test_port_must_be_a_number if {
	every v in ["1521", "1999", null] {
		vs := lc.violations with input as lc_set("/listeners/0/port", v)
		"CIS 2.1.4: Listener 'L1' evidence missing — port is not a number" in vs
	}
	vs := lc.violations with input as json.remove(lc_base, ["/listeners/0/port"])
	"CIS 2.1.4: Listener 'L1' evidence missing — port is not a number" in vs
}

test_null_blocks_keep_their_findings if {
	not ip.compliant with input as ip_set("/oracle_inventory", null)
	not ip.compliant with input as ip_set("/oracle_version", null)
	not ip.compliant with input as json.remove(ip_base, ["/critical_patches"])
	not lc.compliant with input as lc_set("/listener_ora", null)
	r := lc.report with input as lc_set("/listeners", null)
	r.compliant == false
}

test_reports_defined_without_input if {
	r := ip.report with input as {}
	r.compliant == false
	s := lc.report with input as {}
	s.compliant == false
}

test_orchestrator_verdict_is_false_not_undefined if {
	data.cis_oracle.compliant == false with input as {}
}
