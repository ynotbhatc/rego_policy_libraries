package cis_suse16.unreadable_rows_test

import rego.v1

import data.cis_suse16.all_pass_fixture_test.fixture_compliant as good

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
		vs := data.cis_suse16.file_permissions.violations with input as put(file_facts, "/critical_files/analysis/-", row)
		count([v | some v in vs; contains(v, ": evidence missing — critical_files.analysis[")]) == 10
		failed(vs, "7.1.1")
		failed(vs, "7.1.10")
	}
}

service_facts := json.filter(good, ["attest/listening_services_approved", "mta", "packages/apache2", "packages/autofs", "packages/avahi", "packages/bind", "packages/cups", "packages/cyrus-imapd", "packages/dnsmasq", "packages/dovecot", "packages/ftp", "packages/kea", "packages/net-snmp", "packages/nfs-kernel-server", "packages/nginx", "packages/openldap2", "packages/openldap2_6", "packages/openldap2_6-client", "packages/rpcbind", "packages/rsync", "packages/samba", "packages/squid", "packages/telnet", "packages/telnet-server", "packages/tftp", "packages/tftp-server", "packages/vsftpd", "packages/xinetd", "packages/xwayland", "packages/ypbind"])

# Postfix prints inet_interfaces on every host it is installed on; elsewhere the listener list answers alone
test_mta_interfaces if {
	postfix := put(service_facts, "/packages/postfix", true)
	data.cis_suse16.services.compliant with input as postfix
	every bad in [null, ["all"], 25, true, ""] {
		vs := data.cis_suse16.services.violations with input as json.patch(postfix, [{"op": "add", "path": "/mta/inet_interfaces", "value": bad}])
		failed(vs, "2.1.21")
	}
	vs := data.cis_suse16.services.violations with input as json.remove(postfix, ["/mta/inet_interfaces"])
	failed(vs, "2.1.21")
	every other in [json.remove(service_facts, ["/packages/postfix"]), put(service_facts, "/packages/postfix", false)] {
		data.cis_suse16.services.compliant with input as json.remove(other, ["/mta/inet_interfaces"])
		unreadable := data.cis_suse16.services.violations with input as json.patch(other, [{"op": "add", "path": "/mta/inet_interfaces", "value": ["all"]}])
		failed(unreadable, "2.1.21")
	}
}

account_facts := json.filter(good, ["user_group/dotfiles", "user_group/group_content", "user_group/interactive_homes", "user_group/passwd_content", "user_group/shadow_entries"])

# 7.2.2 reads password_empty, or the account state `passwd -S` prints (P: has_password, L: locked, NP: neither)
test_empty_password_states if {
	every ok in [{"password_empty": false}, {"has_password": true, "locked": false}, {"has_password": false, "locked": true}, {"locked": true}] {
		data.cis_suse16.user_group.compliant with input as put(account_facts, "/user_group/shadow_entries/-", object.union({"user": "x", "last_change": 19000}, ok))
	}
	every bad in [{"password_empty": true}, {"has_password": false, "locked": false}] {
		vs := data.cis_suse16.user_group.violations with input as put(account_facts, "/user_group/shadow_entries/-", object.union({"user": "x"}, bad))
		some v in vs
		startswith(v, "7.2.2: not met")
	}
	every unread in [{"user": "x"}, {"password_empty": null}, {"password_empty": "false"}, {"has_password": false}, {"has_password": "true", "locked": null}, null, "x"] {
		vs := data.cis_suse16.user_group.violations with input as put(account_facts, "/user_group/shadow_entries/-", unread)
		some v in vs
		startswith(v, "7.2.2: evidence missing")
	}
}

# the list of packages with a pending update holds names
test_pending_updates_are_names if {
	facts := {"packages": {"pam": true}}
	every ok in [[], ["vim"]] {
		vs := data.cis_suse16.pam.violations with input as object.union(facts, {"pending_updates": ok})
		not failed(vs, "5.3.1.1")
	}
	every bad in [null, "vim", [null], [""], ["vim", {}]] {
		vs := data.cis_suse16.pam.violations with input as object.union(facts, {"pending_updates": bad})
		some v in vs
		startswith(v, "5.3.1.1: evidence missing")
	}
}

zone_facts := json.filter(good, ["attest/firewall_default_drop_configured", "attest/firewalld_loopback_source_traffic_configured", "attest/firewalld_loopback_traffic_configured", "attest/firewalld_services_ports_reviewed", "firewalld", "packages/firewalld", "services/firewalld.service"])

# the interfaces decide whether a zone is in scope
test_firewalld_zone_interfaces if {
	zone := zone_facts.firewalld.zones[0]
	every bad in [null, "eth0", {"0": "eth0"}, [null], [""], ["eth0", {}]] {
		vs := data.cis_suse16.firewall.violations with input as put(zone_facts, "/firewalld/zones/-", object.union(zone, {"interfaces": bad}))
		some v in vs
		startswith(v, "4.1.4: evidence missing")
	}
	every row in [null, "public", {}, object.remove(object.union(zone, {"target": "ACCEPT", "permanent_target": "ACCEPT"}), ["interfaces"])] {
		vs := data.cis_suse16.firewall.violations with input as put(zone_facts, "/firewalld/zones/-", row)
		failed(vs, "4.1.4")
	}
	every bad in [null, "192.0.2.0/24", {"0": "192.0.2.0/24"}, [null], [""], [24]] {
		vs := data.cis_suse16.firewall.violations with input as put(zone_facts, "/firewalld/zones/-", object.union(zone, {"interfaces": [], "sources": bad}))
		some v in vs
		startswith(v, "4.1.4: evidence missing")
	}
}

accepting(bindings) := object.union({"name": "x", "target": "ACCEPT", "permanent_target": "ACCEPT", "icmp_block_inversion": false, "icmp_blocks": []}, bindings)

# `every` over an empty interface list is true: a zone bound to sources only was exempt, whatever its target
test_firewalld_zone_scope if {
	# in scope: the target is checked. Without a sources field the zone is an active one without an interface.
	every bindings in [
		{"interfaces": [], "sources": ["192.0.2.0/24"]},
		{"interfaces": []},
		{"interfaces": ["lo"], "sources": ["192.0.2.0/24"]},
		{"interfaces": ["lo", "eth1"], "sources": []},
	] {
		vs := data.cis_suse16.firewall.violations with input as put(zone_facts, "/firewalld/zones/-", accepting(bindings))
		some v in vs
		startswith(v, "4.1.4: not met")
		data.cis_suse16.firewall.compliant with input as put(zone_facts, "/firewalld/zones/-", object.union(zone_facts.firewalld.zones[0], bindings))
	}

	# out of scope: loopback only, and a zone nothing is bound to
	every bindings in [{"interfaces": ["lo"]}, {"interfaces": ["lo", "virbr0"], "sources": []}, {"interfaces": [], "sources": []}] {
		data.cis_suse16.firewall.compliant with input as put(zone_facts, "/firewalld/zones/-", accepting(bindings))

		# such zones alone do not show a protected one
		only := json.patch(zone_facts, [{"op": "replace", "path": "/firewalld/zones", "value": [accepting(bindings)]}])
		not data.cis_suse16.firewall.compliant with input as only
	}
}
