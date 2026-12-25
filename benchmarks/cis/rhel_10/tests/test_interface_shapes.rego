package cis.rhel_10.interface_shapes_test

import rego.v1

import data.cis.rhel_10.all_pass_fixture_test.fixture_compliant as good

# 3.1.1 reads the interfaces. Ansible sends ansible_interfaces as a list of names and the details of each interface in
# ansible_<name> (H8 of the regrade of 2026-12-20: the names alone passed); a collector may send one object per
# interface instead.

ids := {"311": "3.1.1: ", "811": "8.1.1: "}

has(vs, start) if {
	some v in vs
	startswith(v, start)
}

violations(facts, removed) := vs if {
	doc := json.patch(json.remove(good, removed), [{"op": "add", "path": "/ansible_facts", "value": object.union(json.remove(good, removed).ansible_facts, facts)}])
	vs := data.cis.rhel_10.violations with input as doc
}

disable_all := ["/ansible_facts/ansible_sysctl/net.ipv6.conf.all.disable_ipv6"]

with_ipv6 := {"device": "eth0", "ipv6": [{"address": "2001:db8::10", "prefix": "64", "scope": "global"}]}

without_ipv6 := {"device": "eth0", "ipv4": {"address": "192.0.2.10"}}

lo := {"device": "lo", "ipv4": {"address": "127.0.0.1"}}

test_names_alone_say_nothing_about_ipv6 if {
	vs := violations({"ansible_interfaces": ["lo", "eth0"]}, disable_all)
	count(vs) == 2
	has(vs, "3.1.1: evidence missing — ansible_facts.ansible_eth0 not collected")
	has(vs, "3.1.1: evidence missing — ansible_facts.ansible_lo not collected")
	r := data.cis.rhel_10.main.compliance_report with input as json.patch(json.remove(good, disable_all), [{"op": "replace", "path": "/ansible_facts/ansible_interfaces", "value": ["lo", "eth0"]}])
	r.compliant == false
	r.failed_controls == 1
}

test_names_with_their_ansible_facts if {
	names := {"ansible_interfaces": ["lo", "eth0"], "ansible_lo": lo}

	# no address: IPv6 is not in use, whatever the kernel settings say
	violations(object.union(names, {"ansible_eth0": without_ipv6}), disable_all) == []
	vs := violations(object.union(names, {"ansible_eth0": with_ipv6}), disable_all)
	vs == ["3.1.1: Verify if IPv6 is enabled on the system"]

	# an address, and the kernel settings state that IPv6 is in use
	violations(object.union(names, {"ansible_eth0": with_ipv6}), []) == []
}

test_interface_names_are_looked_up_as_ansible_writes_them if {
	# only the hyphen is replaced: a VLAN keeps its dot
	violations({"ansible_interfaces": ["br-ex", "eth0.100"], "ansible_br_ex": lo, "ansible_eth0.100": lo}, disable_all) == []
	violations({"ansible_interfaces": ["br-ex"], "ansible_br_ex": with_ipv6}, disable_all) == ["3.1.1: Verify if IPv6 is enabled on the system"]
	violations({"ansible_interfaces": ["eth0.100"], "ansible_eth0.100": with_ipv6}, disable_all) == ["3.1.1: Verify if IPv6 is enabled on the system"]
	has(violations({"ansible_interfaces": ["eth0.100"], "ansible_eth0_100": lo}, disable_all), "3.1.1: evidence missing — ansible_facts.ansible_eth0.100 not collected")
}

names_with(ipv6, sysctl) := vs if {
	facts := object.union(json.remove(good, ["/ansible_facts/ansible_sysctl"]).ansible_facts, {"ansible_interfaces": ["lo", "eth0"], "ansible_sysctl": object.union({"fs.suid_dumpable": "0"}, sysctl)})
	vs := data.cis.rhel_10.violations with input as {"ansible_facts": facts, "ipv6": ipv6}
}

test_collector_ipv6_status_decides_for_names_alone if {
	names_with({"disabled": true}, {}) == []
	names_with({"disabled": false}, {}) == ["3.1.1: Verify if IPv6 is enabled on the system"]
	off := {"net.ipv6.conf.all.disable_ipv6": 1, "net.ipv6.conf.default.disable_ipv6": 1}
	names_with({"disabled": false}, off) == []
	every unread in [null, "true", 1] {
		has(names_with({"disabled": unread}, {}), "3.1.1: evidence missing")
	}
}

test_disable_ipv6_as_number_or_text if {
	every v in [0, "0", 1, "1"] {
		names_with({}, {"net.ipv6.conf.all.disable_ipv6": v, "net.ipv6.conf.default.disable_ipv6": v}) == []
	}
	every v in [true, false, null, "", 2] {
		has(names_with({}, {"net.ipv6.conf.all.disable_ipv6": v, "net.ipv6.conf.default.disable_ipv6": v}), "3.1.1: evidence missing")
	}
}

test_kernel_settings_answer_for_names_alone if {
	names := {"ansible_interfaces": ["lo", "eth0"]}
	violations(names, []) == []
	off := {"ansible_sysctl": {"fs.suid_dumpable": "0", "net.ipv6.conf.all.disable_ipv6": "1", "net.ipv6.conf.default.disable_ipv6": "1"}}
	violations(object.union(names, off), []) == []
	mixed := {"ansible_sysctl": {"net.ipv6.conf.all.disable_ipv6": "1"}}
	has(violations(object.union(names, mixed), []), ids["311"])
}

test_objects_with_and_without_addresses if {
	has(violations({"ansible_interfaces": [with_ipv6]}, disable_all), ids["311"])
	violations({"ansible_interfaces": [without_ipv6]}, disable_all) == []
}

test_unreadable_interfaces_are_missing_evidence if {
	every bad in [[], [null], [""], [" "], [{}], [1], ["eth0", null], [{"device": "eth0", "ipv6": null}], [{"device": "eth0", "ipv6": "fe80::1"}], "eth0", {"0": "eth0"}, null] {
		has(violations({"ansible_interfaces": bad}, []), "3.1.1: evidence missing — ansible_facts.ansible_interfaces not collected")
	}
	every bad in [null, "up", {}, [without_ipv6]] {
		has(violations({"ansible_interfaces": ["eth0"], "ansible_eth0": bad}, disable_all), "3.1.1: evidence missing — ansible_facts.ansible_eth0 not collected")
	}
}

test_unreadable_service_rows_are_missing_evidence if {
	every bad in [null, "app.service", 1, ["app.service"]] {
		has(violations({"systemd_services": [bad]}, []), "8.1.1: evidence missing — ansible_facts.systemd_services[0] is not an object")
	}
	has(violations({"systemd_services": [{}]}, []), ids["811"])
	has(violations({"systemd_services": []}, []), "8.1.1: evidence missing")
	has(violations({"system_files": []}, []), "6.1.1: evidence missing")
}
