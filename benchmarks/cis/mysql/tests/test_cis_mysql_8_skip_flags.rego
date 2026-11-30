package cis.mysql_8_skip_flags_test

import rego.v1

import data.cis.mysql_8

# Audit 2026-11-28 (M1): 2.2-2.4 passed when the startup flag was missing (`not input.x`), and the
# config twins 4.9 / 8.3 passed when missing and failed on the server value "OFF".

good := {"mysql": {
	"startup_options": {"skip_grant_tables": false, "skip_networking": false, "skip_show_database": false},
	"config": {"skip_grant_tables": "OFF", "skip_networking": "OFF"},
}}

startup := {"2.2": "skip_grant_tables", "2.3": "skip_networking", "2.4": "skip_show_database"}

config := {"4.9": "skip_grant_tables", "8.3": "skip_networking"}

with_value(section, flag, value) := json.patch(good, [{"op": "replace", "path": sprintf("/mysql/%s/%s", [section, flag]), "value": value}])

without(section, flag) := json.patch(good, [{"op": "remove", "path": sprintf("/mysql/%s/%s", [section, flag])}])

cited(vs, id) if {
	some v in vs
	startswith(v, sprintf("%s:", [id]))
}

test_good_flags_raise_no_skip_finding if {
	vs := mysql_8.violations with input as good
	every id, _ in object.union(startup, config) {
		not cited(vs, id)
	}
}

test_startup_flag_missing_or_not_boolean_fails if {
	every id, flag in startup {
		vs_missing := mysql_8.violations with input as without("startup_options", flag)
		sprintf("%s: evidence missing — mysql.startup_options.%s not collected", [id, flag]) in vs_missing
		every value in [true, "false", "true", 1, null] {
			vs := mysql_8.violations with input as with_value("startup_options", flag, value)
			cited(vs, id)
		}
		vs_str := mysql_8.violations with input as with_value("startup_options", flag, "false")
		sprintf("%s: evidence invalid — mysql.startup_options.%s is not a boolean (got string)", [id, flag]) in vs_str
	}
}

test_config_flag_missing_or_not_off_fails if {
	every id, flag in config {
		vs_missing := mysql_8.violations with input as without("config", flag)
		sprintf("%s: evidence missing — mysql.config.%s not collected", [id, flag]) in vs_missing
		every value in ["ON", false, true, "false", 1, null] {
			vs := mysql_8.violations with input as with_value("config", flag, value)
			cited(vs, id)
		}
	}
}

test_empty_mysql_cites_every_skip_flag if {
	vs := mysql_8.violations with input as {"mysql": {}}
	every id, _ in object.union(startup, config) {
		cited(vs, id)
	}
}
