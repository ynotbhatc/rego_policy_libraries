package cis_amazon_linux_2023.unreadable_rows_test

import rego.v1

import data.cis_amazon_linux_2023.all_pass_fixture_test.fixture_compliant as good

# Evidence a check cannot read: rows that are not objects or lack the field the check selects on, lists that are not
# lists, a unit entry without a state. Such a row used to drop out of the check without a finding. Each case is the
# only thing wrong with the module's all-pass host, cut down to the facts the section reads.

put(facts, path, value) := json.patch(facts, [{"op": "add", "path": path, "value": value}])

failed(vs, id) if {
	some v in vs
	startswith(v, sprintf("%s: ", [id]))
}

file_facts := json.filter(good, ["attest/suid_sgid_files_reviewed", "attest/system_file_permissions_reviewed", "critical_files", "sticky_bit", "ungrouped_files", "unowned_files", "world_writable"])

# a row without a file name may be the row of any of the files 6.1.1 to 6.1.9 read
test_critical_file_rows if {
	every row in [null, "/etc/passwd", {}, {"file": null, "exists": true}, {"file": " ", "exists": true}] {
		vs := data.cis_amazon_linux_2023.file_permissions.violations with input as put(file_facts, "/critical_files/analysis/-", row)
		count([v | some v in vs; contains(v, ": evidence missing — critical_files.analysis[")]) == 9
		failed(vs, "6.1.1")
		failed(vs, "6.1.9")
	}
}

service_facts := json.filter(good, ["attest/listening_services_approved", "chronyd", "mta", "packages/avahi", "packages/bind", "packages/cups", "packages/cyrus-imapd", "packages/dhcp-server", "packages/dnsmasq", "packages/dovecot", "packages/ftp", "packages/httpd", "packages/net-snmp", "packages/nfs-utils", "packages/nginx", "packages/openldap-clients", "packages/rpcbind", "packages/rsync-daemon", "packages/samba", "packages/squid", "packages/telnet", "packages/telnet-server", "packages/tftp-server", "packages/vsftpd", "packages/xorg-x11-server-common", "services/nfs-server.service", "services/rpcbind.service", "services/rpcbind.socket", "services/rsyncd.service", "services/snmpd.service"])

# Postfix prints inet_interfaces on every host it is installed on; elsewhere the listener list answers alone
test_mta_interfaces if {
	postfix := put(service_facts, "/packages/postfix", true)
	data.cis_amazon_linux_2023.services.compliant with input as postfix
	every bad in [null, ["all"], 25, true, ""] {
		vs := data.cis_amazon_linux_2023.services.violations with input as json.patch(postfix, [{"op": "add", "path": "/mta/inet_interfaces", "value": bad}])
		failed(vs, "2.2.15")
	}
	vs := data.cis_amazon_linux_2023.services.violations with input as json.remove(postfix, ["/mta/inet_interfaces"])
	failed(vs, "2.2.15")

	# "true" as text does not say that Postfix is absent
	every unread in ["true", "false", 1] {
		doc := json.patch(service_facts, [{"op": "add", "path": "/packages/postfix", "value": unread}, {"op": "remove", "path": "/mta/inet_interfaces"}])
		unsure := data.cis_amazon_linux_2023.services.violations with input as doc
		failed(unsure, "2.2.15")
	}
	every other in [json.remove(service_facts, ["/packages/postfix"]), put(service_facts, "/packages/postfix", false)] {
		data.cis_amazon_linux_2023.services.compliant with input as json.remove(other, ["/mta/inet_interfaces"])
		unreadable := data.cis_amazon_linux_2023.services.violations with input as json.patch(other, [{"op": "add", "path": "/mta/inet_interfaces", "value": ["all"]}])
		failed(unreadable, "2.2.15")
	}
}

sysctl_doc(rows) := {"sysctl_parameters": {"analysis": rows, "persisted": {"kernel.yama.ptrace_scope": "1"}}}

# a row without a parameter name may be the row of the parameter, so no other entry or field answers for it
test_unnamed_sysctl_rows if {
	run := {"parameter": "kernel.yama.ptrace_scope", "current_value": "1"}
	read := data.cis_amazon_linux_2023.boot_security.violations with input as sysctl_doc([run])
	not failed(read, "1.5.2")
	every bad in [null, "kernel.yama.ptrace_scope", {}, {"parameter": null, "current_value": "0"}, {"current_value": "0"}] {
		vs := data.cis_amazon_linux_2023.boot_security.violations with input as sysctl_doc([run, bad])
		some v in vs
		startswith(v, "1.5.2: evidence missing")
	}
}
