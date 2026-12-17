package cis.server.mysql_test

import rego.v1

# A file mode is read from a string of octal digits only. This module reports each check as a boolean, so a mode
# sent as anything else (a number, a boolean, a list, text that is not octal digits, "") leaves the check false,
# as do a missing and a null mode.

rules := [
	"data_directory_configured",
	"config_file_permissions_restrictive",
	"data_directory_permissions_restrictive",
	"error_log_permissions_restrictive",
	"slow_query_log_permissions_restrictive",
	"relay_log_permissions_restrictive",
	"general_log_permissions_restrictive",
	"ssl_key_permissions_restrictive",
	"ssl_cert_permissions_restrictive",
]

paths := ["/etc/mysql/my.cnf", "/var/lib/mysql", "/var/log/mysql/error.log", "/var/log/mysql/slow.log", "/var/log/mysql/relay.log", "/var/log/mysql/general.log", "/etc/mysql/server-key.pem", "/etc/mysql/server-cert.pem"]

entry(m) := {"owner": "mysql", "group": "mysql", "mode": m}

# every file carries the same mode: 0400 is within every limit the module checks
fixture(m) := {
	"mysql_config": {
		"datadir": "/var/lib/mysql",
		"basedir": "/usr",
		"log_error": "/var/log/mysql/error.log",
		"slow_query_log": "ON",
		"slow_query_log_file": "/var/log/mysql/slow.log",
		"relay_log": "/var/log/mysql/relay.log",
		"general_log": "ON",
		"general_log_file": "/var/log/mysql/general.log",
		"ssl_key": "/etc/mysql/server-key.pem",
		"ssl_cert": "/etc/mysql/server-cert.pem",
	},
	"file_permissions": {p: entry(m) | some p in paths},
}

test_string_modes_pass if {
	every rule in rules {
		data.cis.server.mysql[rule] with input as fixture("0400")
	}
	every m in ["400", "0o400"] {
		data.cis.server.mysql.ssl_key_permissions_restrictive with input as fixture(m)
	}
}

test_number_modes_do_not_pass if {
	every rule in rules {
		not data.cis.server.mysql[rule] with input as fixture(644)
		not data.cis.server.mysql[rule] with input as fixture(420)
		not data.cis.server.mysql[rule] with input as fixture(400)
	}
}

test_too_permissive_string_fails if {
	every rule in rules {
		not data.cis.server.mysql[rule] with input as fixture("0644")
		not data.cis.server.mysql[rule] with input as fixture("0777")
	}
}

test_unreadable_modes_do_not_pass if {
	every rule in rules {
		every m in ["rw-------", "9", "", true, ["0400"], {"mode": "0400"}] {
			not data.cis.server.mysql[rule] with input as fixture(m)
		}
	}
}

test_missing_and_null_mode_do_not_pass if {
	every rule in rules {
		not data.cis.server.mysql[rule] with input as {}
		not data.cis.server.mysql[rule] with input as json.remove(fixture("0400"), ["/file_permissions"])
		not data.cis.server.mysql[rule] with input as fixture(null)
	}
}

test_number_mode_fails_the_aggregate if {
	data.cis.server.mysql.mysql_server_compliant != true with input as fixture(644)
	r := data.cis.server.mysql.mysql_server_compliance with input as fixture(644)
	r.overall_compliant == false
}
