package cis_oracle.file_mode_evidence_test

import rego.v1

# A file mode is read from a string of octal digits only. A mode sent as anything else (a number, a boolean, a
# list, text that is not octal digits, "") fails the check with an "evidence invalid" finding that names the fact;
# a missing or null mode never passes.

ip := data.cis_oracle.installation_patches

lc := data.cis_oracle.listener_configuration

ip_base := {
	"oracle_version": {"supported": true, "version": "19c"},
	"critical_patches": {"days_since_last_patch": 10, "critical_missing": 0},
	"oracle_home": {"permissions": "755", "owner": "oracle", "group": "oinstall"},
	"oracle_inventory": {"exists": true, "permissions": "755"},
}

ip_home(m) := object.union(ip_base, {"oracle_home": {"permissions": m, "owner": "oracle", "group": "oinstall"}})

ip_inv(m) := object.union(ip_base, {"oracle_inventory": {"exists": true, "permissions": m}})

lc_base := {
	"listeners": [{
		"name": "L1",
		"services": ["svc"],
		"admin_restrictions": "ON",
		"logging_enabled": true,
		"log_directory": "/var/log",
		"port": 1999,
		"password_protected": true,
		"secure_protocol": "TCPS",
		"valid_node_checking_enabled": true,
	}],
	"listener_ora": {"admin_restrictions_enabled": true, "contains_extproc": false, "file_permissions": "640", "owner": "oracle"},
}

lc_mode(m) := object.union(lc_base, {"listener_ora": object.union(lc_base.listener_ora, {"file_permissions": m})})

invalid(violations, fact) if {
	some v in violations
	startswith(v, "CIS")
	contains(v, sprintf("evidence invalid — %s cannot be read as a file mode", [fact]))
	contains(v, "send a string of octal digits such as \"0644\"; a JSON number is not read as octal")
}

test_ip_baseline_is_compliant if {
	ip.compliant with input as ip_base
}

test_ip_home_number_644_is_invalid if {
	not ip.compliant with input as ip_home(644)
	invalid(ip.violations, "oracle_home.permissions") with input as ip_home(644)
	r := ip.violations with input as ip_home(644)
	some v in r
	contains(v, "(got number 644)")
}

test_ip_home_number_420_is_invalid if {
	not ip.compliant with input as ip_home(420)
	invalid(ip.violations, "oracle_home.permissions") with input as ip_home(420)
}

test_ip_home_one_step_too_permissive_is_not_met if {
	not ip.compliant with input as ip_home("775")
	not invalid(ip.violations, "oracle_home.permissions") with input as ip_home("775")
	some v in ip.violations with input as ip_home("775")
	contains(v, "too permissive")
}

test_ip_home_text_is_invalid if {
	every m in ["rw-r--r--", "9", "", true, ["755"]] {
		not ip.compliant with input as ip_home(m)
		invalid(ip.violations, "oracle_home.permissions") with input as ip_home(m)
	}
}

test_ip_home_missing_and_null_never_pass if {
	not ip.compliant with input as json.remove(ip_base, ["/oracle_home/permissions"])
	not ip.compliant with input as ip_home(null)
	not invalid(ip.violations, "oracle_home.permissions") with input as ip_home(null)
}

test_ip_inventory_number_is_invalid if {
	every m in [644, 420, 755, true, "rw-r--r--", "9", ""] {
		not ip.compliant with input as ip_inv(m)
		invalid(ip.violations, "oracle_inventory.permissions") with input as ip_inv(m)
	}
}

test_ip_inventory_string_modes if {
	ip.compliant with input as ip_inv("0755")
	not ip.compliant with input as ip_inv("775")
	not invalid(ip.violations, "oracle_inventory.permissions") with input as ip_inv("775")
}

test_ip_inventory_missing_and_null_never_pass if {
	not ip.compliant with input as json.remove(ip_base, ["/oracle_inventory/permissions"])
	not ip.compliant with input as ip_inv(null)
}

test_lc_baseline_is_compliant if {
	lc.compliant with input as lc_base
}

test_lc_number_is_invalid if {
	every m in [640, 416, 0, true, ["640"], "rw-r-----", "9", ""] {
		not lc.compliant with input as lc_mode(m)
		invalid(lc.violations, "listener_ora.file_permissions") with input as lc_mode(m)
	}
}

test_lc_string_modes if {
	lc.compliant with input as lc_mode("0640")
	not lc.compliant with input as lc_mode("660")
	not invalid(lc.violations, "listener_ora.file_permissions") with input as lc_mode("660")
}

test_lc_missing_and_null_never_pass if {
	not lc.compliant with input as json.remove(lc_base, ["/listener_ora/file_permissions"])
	not lc.compliant with input as lc_mode(null)
}
