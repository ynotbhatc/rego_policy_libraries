package cis_amazon_linux_2023.unreadable_rows_test

import rego.v1

import data.cis_amazon_linux_2023.all_pass_fixture_test.fixture_compliant as good

# Evidence a check cannot read: rows that are not objects or lack the field the check selects on, lists that are not
# lists, a unit entry without a state. Such a row used to drop out of the check without a finding. Each case is the
# only thing wrong with the module's all-pass host.

put(path, value) := json.patch(good, [{"op": "add", "path": path, "value": value}])

failed(vs, id) if {
	some v in vs
	startswith(v, sprintf("%s: ", [id]))
}

# a row without a file name may be the row of any of the files 6.1.1 to 6.1.9 read
test_critical_file_rows if {
	every row in [null, "/etc/passwd", {}, {"file": null, "exists": true}, {"file": " ", "exists": true}] {
		vs := data.cis_amazon_linux_2023.file_permissions.violations with input as put("/critical_files/analysis/-", row)
		count([v | some v in vs; contains(v, ": evidence missing — critical_files.analysis[")]) == 9
		failed(vs, "6.1.1")
		failed(vs, "6.1.9")
	}
}

# Postfix prints inet_interfaces on every host it is installed on; elsewhere the listener list answers alone
test_mta_interfaces if {
	postfix := put("/packages/postfix", true)
	data.cis_amazon_linux_2023.services.compliant with input as postfix
	every bad in [null, ["all"], 25, true, ""] {
		vs := data.cis_amazon_linux_2023.services.violations with input as json.patch(postfix, [{"op": "add", "path": "/mta/inet_interfaces", "value": bad}])
		failed(vs, "2.2.15")
	}
	vs := data.cis_amazon_linux_2023.services.violations with input as json.remove(postfix, ["/mta/inet_interfaces"])
	failed(vs, "2.2.15")
	every other in [json.remove(good, ["/packages/postfix"]), put("/packages/postfix", false)] {
		data.cis_amazon_linux_2023.services.compliant with input as json.remove(other, ["/mta/inet_interfaces"])
		unreadable := data.cis_amazon_linux_2023.services.violations with input as json.patch(other, [{"op": "add", "path": "/mta/inet_interfaces", "value": ["all"]}])
		failed(unreadable, "2.2.15")
	}
}
