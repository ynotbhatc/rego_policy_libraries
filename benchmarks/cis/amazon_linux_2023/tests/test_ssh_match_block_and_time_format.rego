package cis_amazon_linux_2023.ssh_test

import rego.v1

# Validation 2026-12-25: in a raw sshd_config the lines after the first Match belong to that block and are not the
# host's global settings; sshd time values take the full sshd_config(5) TIME FORMATS grammar.

_match_cfg := concat("\n", [
	"Port 22",
	"PermitRootLogin no",
	"Match User backup",
	"  PermitRootLogin yes",
	"  MaxAuthTries 3",
])

test_ssh_lines_after_the_first_match_are_not_global if {
	pairs := data.cis_amazon_linux_2023.ssh.sshd_pairs with input as {"ssh": {"sshd_config_raw": _match_cfg}}
	pairs == [["port", "22"], ["permitrootlogin", "no"]]
}

test_ssh_without_match_every_active_line_is_global if {
	pairs := data.cis_amazon_linux_2023.ssh.sshd_pairs with input as {"ssh": {"sshd_config_raw": "PermitRootLogin no\n# Match all\nMaxAuthTries 4"}}
	pairs == [["permitrootlogin", "no"], ["maxauthtries", "4"]]
}

test_ssh_time_values_in_every_sshd_unit if {
	data.cis_amazon_linux_2023.ssh.sshd_seconds("60") == 60
	data.cis_amazon_linux_2023.ssh.sshd_seconds("60s") == 60
	data.cis_amazon_linux_2023.ssh.sshd_seconds("1m") == 60
	data.cis_amazon_linux_2023.ssh.sshd_seconds("1m30s") == 90
	data.cis_amazon_linux_2023.ssh.sshd_seconds("1H") == 3600
	data.cis_amazon_linux_2023.ssh.sshd_seconds("1w1d") == 691200
}

test_ssh_time_values_that_are_not_sshd_times_are_unreadable if {
	not data.cis_amazon_linux_2023.ssh.sshd_seconds("1x")
	not data.cis_amazon_linux_2023.ssh.sshd_seconds("m")
	not data.cis_amazon_linux_2023.ssh.sshd_seconds("")
	not data.cis_amazon_linux_2023.ssh.sshd_seconds("-5")
}
