package cis_ubuntu_22_04.unreadable_rows_test

import rego.v1

import data.cis_ubuntu_22_04.all_pass_fixture_test.fixture_compliant as good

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
		vs := data.cis_ubuntu_22_04.file_permissions.violations with input as put(file_facts, "/critical_files/analysis/-", row)
		count([v | some v in vs; contains(v, ": evidence missing — critical_files.analysis[")]) == 10
		failed(vs, "7.1.1")
		failed(vs, "7.1.10")
	}
}

service_facts := json.filter(good, ["attest/listening_services_approved", "mta", "packages/apache2", "packages/autofs", "packages/avahi-daemon", "packages/bind9", "packages/cups", "packages/dnsmasq", "packages/dovecot-imapd", "packages/dovecot-pop3d", "packages/ftp", "packages/isc-dhcp-server", "packages/ldap-utils", "packages/nfs-kernel-server", "packages/nginx", "packages/nis", "packages/rpcbind", "packages/rsh-client", "packages/rsync", "packages/samba", "packages/slapd", "packages/snmpd", "packages/squid", "packages/talk", "packages/telnet", "packages/tftpd-hpa", "packages/tnftp", "packages/vsftpd", "packages/xinetd", "packages/xserver-common", "packages/ypserv"])

# Postfix prints inet_interfaces on every host it is installed on; elsewhere the listener list answers alone
test_mta_interfaces if {
	postfix := put(service_facts, "/packages/postfix", true)
	data.cis_ubuntu_22_04.services.compliant with input as postfix
	every bad in [null, ["all"], 25, true, ""] {
		vs := data.cis_ubuntu_22_04.services.violations with input as json.patch(postfix, [{"op": "add", "path": "/mta/inet_interfaces", "value": bad}])
		failed(vs, "2.1.21")
	}
	vs := data.cis_ubuntu_22_04.services.violations with input as json.remove(postfix, ["/mta/inet_interfaces"])
	failed(vs, "2.1.21")

	# "true" as text does not say that Postfix is absent
	every unread in ["true", "false", 1] {
		doc := json.patch(service_facts, [{"op": "add", "path": "/packages/postfix", "value": unread}, {"op": "remove", "path": "/mta/inet_interfaces"}])
		unsure := data.cis_ubuntu_22_04.services.violations with input as doc
		failed(unsure, "2.1.21")
	}
	every other in [json.remove(service_facts, ["/packages/postfix"]), put(service_facts, "/packages/postfix", false)] {
		data.cis_ubuntu_22_04.services.compliant with input as json.remove(other, ["/mta/inet_interfaces"])
		unreadable := data.cis_ubuntu_22_04.services.violations with input as json.patch(other, [{"op": "add", "path": "/mta/inet_interfaces", "value": ["all"]}])
		failed(unreadable, "2.1.21")
	}
}

time_facts := json.filter(good, ["chronyd", "services/chrony.service", "services/systemd-timesyncd.service"])

# chrony alone is in use only when the entry of systemd-timesyncd can be read, or there is none
test_time_daemon_units if {
	unit := "/services/systemd-timesyncd.service"
	every bad in [null, "inactive", [], {}, {"state": "inactive"}, {"status": "masked"}, {"state": null, "status": "masked"}] {
		vs := data.cis_ubuntu_22_04.time_sync.violations with input as put(time_facts, unit, bad)
		failed(vs, "2.3.1.1")
		not data.cis_ubuntu_22_04.time_sync.compliant with input as put(time_facts, unit, bad)
	}
	data.cis_ubuntu_22_04.time_sync.compliant with input as json.remove(time_facts, [unit])

	# a row of systemd-timesyncd that cannot be read is missing evidence, not a daemon that is off
	every bad in [null, {"status": "enabled"}, {"state": "running"}] {
		vs := data.cis_ubuntu_22_04.time_sync.violations with input as put(time_facts, unit, bad)
		some v in vs
		startswith(v, "2.3.2.2: evidence missing")
		not "2.3.2.2: not met — systemd-timesyncd must be turned on and running" in vs
	}
}

account_facts := json.filter(good, ["user_group/dotfiles", "user_group/group_content", "user_group/interactive_homes", "user_group/passwd_content", "user_group/shadow_entries"])

# 7.2.2 reads password_empty, or the account state `passwd -S` prints (P: has_password, L: locked, NP: neither)
test_empty_password_states if {
	every ok in [{"password_empty": false}, {"has_password": true, "locked": false}, {"has_password": false, "locked": true}, {"locked": true}] {
		data.cis_ubuntu_22_04.user_group.compliant with input as put(account_facts, "/user_group/shadow_entries/-", object.union({"user": "x", "last_change": 19000}, ok))
	}
	every bad in [{"password_empty": true}, {"has_password": false, "locked": false}] {
		vs := data.cis_ubuntu_22_04.user_group.violations with input as put(account_facts, "/user_group/shadow_entries/-", object.union({"user": "x"}, bad))
		some v in vs
		startswith(v, "7.2.2: not met")
	}
	every unread in [{"user": "x"}, {"password_empty": null}, {"password_empty": "false"}, {"has_password": false}, {"has_password": "true", "locked": null}, null, "x"] {
		vs := data.cis_ubuntu_22_04.user_group.violations with input as put(account_facts, "/user_group/shadow_entries/-", unread)
		some v in vs
		startswith(v, "7.2.2: evidence missing")
	}
}

# the list of packages with a pending update holds names
test_pending_updates_are_names if {
	facts := {"packages": {"libpam-runtime": true}}
	every ok in [[], ["vim"]] {
		vs := data.cis_ubuntu_22_04.pam.violations with input as object.union(facts, {"pending_updates": ok})
		not failed(vs, "5.3.1.1")
	}
	every bad in [null, "vim", [null], [""], ["vim", {}]] {
		vs := data.cis_ubuntu_22_04.pam.violations with input as object.union(facts, {"pending_updates": bad})
		some v in vs
		startswith(v, "5.3.1.1: evidence missing")
	}
}

banner_facts := json.filter(good, ["initial_setup/issue_content", "initial_setup/issue_exists", "initial_setup/issue_group", "initial_setup/issue_mode", "initial_setup/issue_net_content", "initial_setup/issue_net_exists", "initial_setup/issue_net_group", "initial_setup/issue_net_mode", "initial_setup/issue_net_owner", "initial_setup/issue_owner", "initial_setup/motd_content", "initial_setup/motd_exists", "initial_setup/motd_extra_files", "initial_setup/motd_group", "initial_setup/motd_mode", "initial_setup/motd_owner"])

# the files are selected by their path
test_motd_file_rows if {
	every bad in [null, "/etc/motd.d/x", {}, {"path": null, "content": "\\r"}, {"content": "\\r"}] {
		vs := data.cis_ubuntu_22_04.banners.violations with input as put(banner_facts, "/initial_setup/motd_extra_files/-", bad)
		failed(vs, "1.6.1")
	}
}
