package cis_rocky_linux_9_firewalld_values_test

# (top-level package name on purpose: the smoke tests evaluate everything under data.cis_rocky_linux_9)
#
# firewalld facts that are words from a closed set (bad-input backlog, 2026-12): a zone target, and on the
# 9-family benchmarks the backend and LogDenied. A word outside the set is not an answer, so "false", "true" or
# "no" in the fact does not pass the recommendation. Written by hand; the generator's own tests cover the
# pass and fail examples of each recommendation.

import rego.v1

zone(target) := {
	"name": "public", "interfaces": ["eth0"], "target": target, "permanent_target": target,
	"icmp_block_inversion": false, "icmp_blocks": ["timestamp-reply", "timestamp-request"],
}

fw(target) := {"firewall": {"backend": "nftables", "log_denied": "unicast", "zones": [zone(target)]}}

# 4.1.4 is not met: the zone that fails is named in the finding
target_not_met(vs) if {
	some v in vs
	startswith(v, "4.1.4: not met")
}

test_zone_target_from_firewalld_passes if {
	every t in ["default", "DROP", "%%REJECT%%", "REJECT", "drop"] {
		not target_not_met(data.cis_rocky_linux_9.network.violations) with input as fw(t)
	}
}

test_zone_target_accept_or_unknown_word_fails if {
	every t in ["ACCEPT", "accept", "false", "true", "no", ""] {
		target_not_met(data.cis_rocky_linux_9.network.violations) with input as fw(t)
	}
}

# a zone serving only loopback or virtual interfaces is out of scope, whatever its target
test_loopback_zone_target_is_not_judged if {
	i := {"firewall": {"zones": [zone("default"), object.union(zone("ACCEPT"), {"name": "trusted", "interfaces": ["lo"]})]}}
	not target_not_met(data.cis_rocky_linux_9.network.violations) with input as i
}

backend_not_met := "4.1.2: not met — firewalld backend must be explicitly configured"

test_backend_nftables_passes_and_any_other_word_fails if {
	not backend_not_met in data.cis_rocky_linux_9.network.violations with input as {"firewall": {"backend": "nftables"}}
	not backend_not_met in data.cis_rocky_linux_9.network.violations with input as {"firewall": {"backend": "NFTables"}}
	every b in ["iptables", "false", "true", "no"] {
		backend_not_met in data.cis_rocky_linux_9.network.violations with input as {"firewall": {"backend": b}}
	}
	"4.1.2: evidence missing — firewall.backend not collected" in data.cis_rocky_linux_9.network.violations with input as {"firewall": {"backend": false}}
}

log_not_met := "4.1.10: not met — checked condition — firewalld logs denied packets"

test_log_denied_setting_passes_and_off_or_unknown_word_fails if {
	every v in ["all", "unicast", "broadcast", "multicast", "ALL"] {
		not log_not_met in data.cis_rocky_linux_9.network.violations with input as {"firewall": {"log_denied": v}}
	}
	every v in ["off", "false", "true", "no"] {
		log_not_met in data.cis_rocky_linux_9.network.violations with input as {"firewall": {"log_denied": v}}
	}
	"4.1.10: evidence missing — firewall.log_denied not collected" in data.cis_rocky_linux_9.network.violations with input as {"firewall": {"log_denied": false}}
}
