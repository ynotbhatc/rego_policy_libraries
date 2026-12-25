package cis_rocky_linux_9.unreadable_rows_test

import rego.v1

import data.cis_rocky_linux_9.acceptance_r3.l2 as good

# Evidence a check cannot read: rows that are not objects or lack the field the check selects on, lists that are not
# lists, a unit entry without a state. Such a row used to drop out of the check without a finding. Each case is the
# only thing wrong with the module's all-pass host, cut down to the facts the section reads.

put(facts, path, value) := json.patch(facts, [{"op": "add", "path": path, "value": value}])

failed(vs, id) if {
	some v in vs
	startswith(v, sprintf("%s: ", [id]))
}

file_facts := json.filter(good, ["attest/suid_sgid_files_reviewed", "critical_files", "sticky_bit", "ungrouped_files", "unowned_files", "world_writable"])

# a row without a file name may be the row of any of the files 7.1.1 to 7.1.10 read
test_critical_file_rows if {
	every row in [null, "/etc/passwd", {}, {"file": null, "exists": true}, {"file": " ", "exists": true}] {
		vs := data.cis_rocky_linux_9.file_permissions.violations with input as put(file_facts, "/critical_files/analysis/-", row)
		count([v | some v in vs; contains(v, ": evidence missing — critical_files.analysis[")]) == 10
		failed(vs, "7.1.1")
		failed(vs, "7.1.10")
	}
}

service_facts := json.filter(good, ["attest/listening_services_approved", "chronyd", "gui", "mta", "packages/autofs", "packages/avahi", "packages/bind", "packages/cockpit-ws", "packages/cups", "packages/cyrus-imapd", "packages/dhcp-server", "packages/dnsmasq", "packages/dovecot", "packages/ftp", "packages/httpd", "packages/net-snmp", "packages/nfs-utils", "packages/nginx", "packages/openldap-clients", "packages/rpcbind", "packages/rsync-daemon", "packages/samba", "packages/squid", "packages/telnet", "packages/telnet-server", "packages/tftp", "packages/tftp-server", "packages/vsftpd", "packages/xorg-x11-server-Xwayland", "packages/xorg-x11-server-common"])

# Postfix prints inet_interfaces on every host it is installed on; elsewhere the listener list answers alone
test_mta_interfaces if {
	postfix := put(service_facts, "/packages/postfix", true)
	data.cis_rocky_linux_9.services.compliant with input as postfix
	every bad in [null, ["all"], 25, true, ""] {
		vs := data.cis_rocky_linux_9.services.violations with input as json.patch(postfix, [{"op": "add", "path": "/mta/inet_interfaces", "value": bad}])
		failed(vs, "2.1.19")
	}
	vs := data.cis_rocky_linux_9.services.violations with input as json.remove(postfix, ["/mta/inet_interfaces"])
	failed(vs, "2.1.19")

	# "true" as text does not say that Postfix is absent
	every unread in ["true", "false", 1] {
		doc := json.patch(service_facts, [{"op": "add", "path": "/packages/postfix", "value": unread}, {"op": "remove", "path": "/mta/inet_interfaces"}])
		unsure := data.cis_rocky_linux_9.services.violations with input as doc
		failed(unsure, "2.1.19")
	}
	every other in [json.remove(service_facts, ["/packages/postfix"]), put(service_facts, "/packages/postfix", false)] {
		data.cis_rocky_linux_9.services.compliant with input as json.remove(other, ["/mta/inet_interfaces"])
		unreadable := data.cis_rocky_linux_9.services.violations with input as json.patch(other, [{"op": "add", "path": "/mta/inet_interfaces", "value": ["all"]}])
		failed(unreadable, "2.1.19")
	}
}

sysctl_doc(rows) := {"sysctl_parameters": {"analysis": rows, "persisted": {"kernel.yama.ptrace_scope": "1"}}}

# a row without a parameter name may be the row of the parameter, so no other entry or field answers for it
test_unnamed_sysctl_rows if {
	run := {"parameter": "kernel.yama.ptrace_scope", "current_value": "1"}
	read := data.cis_rocky_linux_9.boot_security.violations with input as sysctl_doc([run])
	not failed(read, "1.5.7")
	every bad in [null, "kernel.yama.ptrace_scope", {}, {"parameter": null, "current_value": "0"}, {"current_value": "0"}] {
		vs := data.cis_rocky_linux_9.boot_security.violations with input as sysctl_doc([run, bad])
		some v in vs
		startswith(v, "1.5.7: evidence missing")
	}
}

zone_facts := json.filter(good, ["attest/firewalld_default_zone_drop", "attest/firewalld_loopback_source_traffic_configured", "attest/firewalld_loopback_traffic_configured", "attest/firewalld_services_ports_reviewed", "attest/ipv6_status_identified", "disabled_network_modules", "firewall", "packages/bluez", "packages/firewalld", "packages/iptables-services", "packages/ufw", "services/firewalld.service", "services/nftables.service", "sysctl_parameters", "wireless_interfaces"])

# the interfaces decide whether a zone is in scope
test_firewalld_zone_interfaces if {
	zone := zone_facts.firewall.zones[0]
	every bad in [null, "eth0", {"0": "eth0"}, [null], [""], ["eth0", {}]] {
		vs := data.cis_rocky_linux_9.network.violations with input as put(zone_facts, "/firewall/zones/-", object.union(zone, {"interfaces": bad}))
		some v in vs
		startswith(v, "4.1.4: evidence missing")
	}
	every row in [null, "public", {}, object.remove(object.union(zone, {"target": "ACCEPT", "permanent_target": "ACCEPT"}), ["interfaces"])] {
		vs := data.cis_rocky_linux_9.network.violations with input as put(zone_facts, "/firewall/zones/-", row)
		failed(vs, "4.1.4")
	}
	every bad in [null, "192.0.2.0/24", {"0": "192.0.2.0/24"}, [null], [""], [24]] {
		vs := data.cis_rocky_linux_9.network.violations with input as put(zone_facts, "/firewall/zones/-", object.union(zone, {"interfaces": [], "sources": bad}))
		some v in vs
		startswith(v, "4.1.4: evidence missing")
	}
}

accepting(bindings) := object.union({"name": "x", "target": "ACCEPT", "permanent_target": "ACCEPT", "icmp_block_inversion": false, "icmp_blocks": []}, bindings)

with_zone(facts, bindings) := put(facts, "/firewall/zones/-", accepting(bindings))

no_default := json.remove(zone_facts, ["/firewall/default_zone"])

default_is(name) := put(zone_facts, "/firewall/default_zone", name)

zone_result(facts) := result if {
	vs := data.cis_rocky_linux_9.network.violations with input as facts
	result := zone_verdict(vs)
}

zone_verdict(vs) := "pass" if count(vs) == 0

zone_verdict(vs) := "not met" if {
	some v in vs
	startswith(v, "4.1.4: not met")
}

zone_verdict(vs) := "missing" if {
	count(vs) > 0
	every v in vs { startswith(v, "4.1.4: evidence missing") }
}

# `every` over an empty interface list is true: a zone bound to sources only was exempt, whatever its target
test_accepting_zone_in_force_fails if {
	every bindings in [
		{"interfaces": [], "sources": ["192.0.2.0/24"]},
		{"interfaces": ["lo"], "sources": ["192.0.2.0/24"]},
		{"interfaces": ["lo", "eth1"], "sources": []},
		{"interfaces": ["eth1"]},
	] {
		zone_result(with_zone(zone_facts, bindings)) == "not met"
		zone_result(with_zone(no_default, bindings)) == "not met"
	}

	# the default zone takes what no other zone claims, with nothing bound to it
	every bindings in [{"interfaces": [], "sources": []}, {"interfaces": []}, {"interfaces": ["lo"], "sources": []}] {
		zone_result(with_zone(default_is("x"), bindings)) == "not met"
	}
}

# the stock zone "trusted": ACCEPT, nothing bound to it
test_accepting_zone_without_an_outside_binding if {
	every bindings in [{"interfaces": [], "sources": []}, {"interfaces": ["lo"], "sources": []}, {"interfaces": ["virbr0"], "sources": []}] {
		zone_result(with_zone(zone_facts, bindings)) == "pass"
		vs := data.cis_rocky_linux_9.network.violations with input as with_zone(no_default, bindings)
		zone_verdict(vs) == "missing"
		[contains(v, "may be in force: default zone not collected") | some v in vs; contains(v, "zone x, target ACCEPT,")] == [true]
	}

	# without its sources such a zone may be in force
	every bindings in [{"interfaces": []}, {"interfaces": ["lo"]}] {
		vs := data.cis_rocky_linux_9.network.violations with input as with_zone(zone_facts, bindings)
		count(vs) == 1
		contains(vs[_], "zone x, target ACCEPT, may be in force: sources not collected (firewall.zones[].sources)")

		# one line per zone, with everything that is missing
		both := data.cis_rocky_linux_9.network.violations with input as with_zone(no_default, bindings)
		count([v | some v in both; contains(v, "zone x,")]) == 1
		contains(both[_], "sources not collected (firewall.zones[].sources), default zone not collected (firewall.default_zone)")
	}
}

# only bridges that Docker, libvirt, Podman and CNI name themselves are known to have no physical member
test_bridges_of_containers_and_machines if {
	every name in ["docker0", "docker_gwbridge", "br-0123456789ab", "virbr0", "podman0", "cni0", "cni-podman0", "veth1a2b3c4", "veth0", "vethA1b2C3"] {
		zone_result(with_zone(zone_facts, {"interfaces": [name], "sources": []})) == "pass"
	}
	every name in ["br-ex", "br-0123456789", "br-int0000000", "br0", "bridge0", "docker-lan", "virbr-lan", "lo1"] {
		zone_result(with_zone(zone_facts, {"interfaces": [name], "sources": []})) == "not met"
	}
}

test_unreadable_default_zone_is_not_collected if {
	every unset in [null, "", "not_set", "unknown", 1, ["public"]] {
		zone_result(with_zone(default_is(unset), {"interfaces": [], "sources": []})) == "missing"
	}
}

test_zone_that_refuses_traffic_needs_no_more_facts if {
	every bindings in [{"interfaces": []}, {"interfaces": [], "sources": []}, {"interfaces": ["lo"]}, {"interfaces": [], "sources": ["192.0.2.0/24"]}] {
		facts := put(no_default, "/firewall/zones/-", object.union(zone_facts.firewall.zones[0], object.union(bindings, {"name": "x"})))
		zone_result(json.remove(facts, ["/firewall/zones/1"])) == "pass"
	}
}

test_missing_facts_do_not_hide_an_open_zone if {
	facts := put(with_zone(no_default, {"interfaces": ["lo"]}), "/firewall/zones/-", object.union(accepting({"interfaces": ["eth1"]}), {"name": "y"}))
	zone_result(facts) == "not met"
}

# a default zone outside the list is in force all the same
test_default_zone_must_be_listed if {
	vs := data.cis_rocky_linux_9.network.violations with input as default_is("trusted-lan")
	some v in vs
	contains(v, "default zone trusted-lan is not in firewall.zones")
}

log_facts := json.filter(good, ["attest/journald_file_access_reviewed", "attest/journald_rotation_reviewed", "attest/logrotate_reviewed", "attest/rsyslog_logging_rules_reviewed", "attest/rsyslog_remote_host_configured", "attest/rsyslog_tls_ca_configured", "attest/rsyslog_tls_client_cert_configured", "journald", "log_file_permissions", "packages/rsyslog-gnutls", "packages/rsyslog-openssl", "rsyslog", "services/systemd-journal-remote.service", "services/systemd-journal-remote.socket"])

test_log_file_rows if {
	root_file := {"actual_mode": "0600", "actual_owner": "root", "actual_group": "root"}
	every bad in [root_file, object.union(root_file, {"file": null}), object.union(root_file, {"file": ""}), null, "/var/log/messages"] {
		vs := data.cis_rocky_linux_9.logging.violations with input as put(log_facts, "/log_file_permissions/analysis/-", bad)
		failed(vs, "6.1.3.1")
	}
}

# a zone that fails is named, with the targets that fail it
test_failing_zone_is_named if {
	vs := data.cis_rocky_linux_9.network.violations with input as with_zone(zone_facts, {"interfaces": ["eth9"], "sources": []})
	some v in vs
	startswith(v, "4.1.4: not met — zone x is in force with target ACCEPT")
	not "4.1.4: not met — firewalld active zone target must be explicitly configured" in vs
}
