package cis_rocky_linux_9.unreadable_rows_test

import rego.v1

import data.cis_rocky_linux_9.acceptance_r3.l2 as good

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
		vs := data.cis_rocky_linux_9.file_permissions.violations with input as put("/critical_files/analysis/-", row)
		count([v | some v in vs; contains(v, ": evidence missing — critical_files.analysis[")]) == 10
		failed(vs, "7.1.1")
		failed(vs, "7.1.10")
	}
}

# Postfix prints inet_interfaces on every host it is installed on; elsewhere the listener list answers alone
test_mta_interfaces if {
	postfix := put("/packages/postfix", true)
	data.cis_rocky_linux_9.services.compliant with input as postfix
	every bad in [null, ["all"], 25, true, ""] {
		vs := data.cis_rocky_linux_9.services.violations with input as json.patch(postfix, [{"op": "add", "path": "/mta/inet_interfaces", "value": bad}])
		failed(vs, "2.1.19")
	}
	vs := data.cis_rocky_linux_9.services.violations with input as json.remove(postfix, ["/mta/inet_interfaces"])
	failed(vs, "2.1.19")
	every other in [json.remove(good, ["/packages/postfix"]), put("/packages/postfix", false)] {
		data.cis_rocky_linux_9.services.compliant with input as json.remove(other, ["/mta/inet_interfaces"])
		unreadable := data.cis_rocky_linux_9.services.violations with input as json.patch(other, [{"op": "add", "path": "/mta/inet_interfaces", "value": ["all"]}])
		failed(unreadable, "2.1.19")
	}
}

# the interfaces decide whether a zone is in scope
test_firewalld_zone_interfaces if {
	zone := good.firewall.zones[0]
	every bad in [null, "eth0", {"0": "eth0"}, [null], [""], ["eth0", {}]] {
		vs := data.cis_rocky_linux_9.network.violations with input as put("/firewall/zones/-", object.union(zone, {"interfaces": bad}))
		some v in vs
		startswith(v, "4.1.4: evidence missing")
	}
	every row in [null, "public", {}, object.remove(object.union(zone, {"target": "ACCEPT", "permanent_target": "ACCEPT"}), ["interfaces"])] {
		vs := data.cis_rocky_linux_9.network.violations with input as put("/firewall/zones/-", row)
		failed(vs, "4.1.4")
	}

	# a zone bound to sources only has no interface
	data.cis_rocky_linux_9.network.compliant with input as put("/firewall/zones/-", object.union(zone, {"interfaces": []}))
}

test_log_file_rows if {
	root_file := {"actual_mode": "0600", "actual_owner": "root", "actual_group": "root"}
	every bad in [root_file, object.union(root_file, {"file": null}), object.union(root_file, {"file": ""}), null, "/var/log/messages"] {
		vs := data.cis_rocky_linux_9.logging.violations with input as put("/log_file_permissions/analysis/-", bad)
		failed(vs, "6.1.3.1")
	}
}
