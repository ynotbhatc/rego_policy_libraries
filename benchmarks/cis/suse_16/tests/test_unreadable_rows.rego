package cis_suse16.unreadable_rows_test

import rego.v1

import data.cis_suse16.all_pass_fixture_test.fixture_compliant as good

# Evidence a check cannot read: rows that are not objects or lack the field the check selects on, lists that are not
# lists, a unit entry without a state. Such a row used to drop out of the check without a finding. Each case is the
# only thing wrong with the module's all-pass host.

put(path, value) := json.patch(good, [{"op": "add", "path": path, "value": value}])

failed(vs, id) if {
	some v in vs
	startswith(v, sprintf("%s: ", [id]))
}

# a row without a file name may be the row of any of the files 7.1.1 to 7.1.10 read
test_critical_file_rows if {
	every row in [null, "/etc/passwd", {}, {"file": null, "exists": true}, {"file": " ", "exists": true}] {
		vs := data.cis_suse16.file_permissions.violations with input as put("/critical_files/analysis/-", row)
		count([v | some v in vs; contains(v, ": evidence missing — critical_files.analysis[")]) == 10
		failed(vs, "7.1.1")
		failed(vs, "7.1.10")
	}
}

# Postfix prints inet_interfaces on every host it is installed on; elsewhere the listener list answers alone
test_mta_interfaces if {
	postfix := put("/packages/postfix", true)
	data.cis_suse16.services.compliant with input as postfix
	every bad in [null, ["all"], 25, true, ""] {
		vs := data.cis_suse16.services.violations with input as json.patch(postfix, [{"op": "add", "path": "/mta/inet_interfaces", "value": bad}])
		failed(vs, "2.1.21")
	}
	vs := data.cis_suse16.services.violations with input as json.remove(postfix, ["/mta/inet_interfaces"])
	failed(vs, "2.1.21")
	every other in [json.remove(good, ["/packages/postfix"]), put("/packages/postfix", false)] {
		data.cis_suse16.services.compliant with input as json.remove(other, ["/mta/inet_interfaces"])
		unreadable := data.cis_suse16.services.violations with input as json.patch(other, [{"op": "add", "path": "/mta/inet_interfaces", "value": ["all"]}])
		failed(unreadable, "2.1.21")
	}
}

# 7.2.2 reads password_empty, or the account state `passwd -S` prints (P: has_password, L: locked, NP: neither)
test_empty_password_states if {
	every ok in [{"password_empty": false}, {"has_password": true, "locked": false}, {"has_password": false, "locked": true}, {"locked": true}] {
		data.cis_suse16.user_group.compliant with input as put("/user_group/shadow_entries/-", object.union({"user": "x", "last_change": 19000}, ok))
	}
	every bad in [{"password_empty": true}, {"has_password": false, "locked": false}] {
		vs := data.cis_suse16.user_group.violations with input as put("/user_group/shadow_entries/-", object.union({"user": "x"}, bad))
		some v in vs
		startswith(v, "7.2.2: not met")
	}
	every unread in [{"user": "x"}, {"password_empty": null}, {"password_empty": "false"}, {"has_password": false}, {"has_password": "true", "locked": null}, null, "x"] {
		vs := data.cis_suse16.user_group.violations with input as put("/user_group/shadow_entries/-", unread)
		some v in vs
		startswith(v, "7.2.2: evidence missing")
	}
}

# the interfaces decide whether a zone is in scope
test_firewalld_zone_interfaces if {
	zone := good.firewalld.zones[0]
	every bad in [null, "eth0", {"0": "eth0"}, [null], [""], ["eth0", {}]] {
		vs := data.cis_suse16.firewall.violations with input as put("/firewalld/zones/-", object.union(zone, {"interfaces": bad}))
		some v in vs
		startswith(v, "4.1.4: evidence missing")
	}
	every row in [null, "public", {}, object.remove(object.union(zone, {"target": "ACCEPT", "permanent_target": "ACCEPT"}), ["interfaces"])] {
		vs := data.cis_suse16.firewall.violations with input as put("/firewalld/zones/-", row)
		failed(vs, "4.1.4")
	}

	# a zone bound to sources only has no interface
	data.cis_suse16.firewall.compliant with input as put("/firewalld/zones/-", object.union(zone, {"interfaces": []}))
}
