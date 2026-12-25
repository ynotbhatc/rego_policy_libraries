package cis.unreadable_facts_test

import rego.v1

# A sysctl value is a number or the text of one. to_number reads null as 0 and true as 1, so a fact nobody had
# collected passed every check that wants 0, and a boolean every check that wants 1.

net_good := object.union(data.cis.network_test.good_v4, data.cis.network_test.ipv6_locked)

test_sysctl_values_that_are_not_numbers if {
	data.cis.network.network_compliant with input as net_good
	every key in object.keys(net_good) - {"wireless_interfaces"} {
		every bad in [null, true, false, "", "on", [0], {}, 2, "2"] {
			not data.cis.network.network_compliant with input as object.union(net_good, {key: bad})
		}
		data.cis.network.network_compliant with input as object.union(net_good, {key: sprintf("%d", [net_good[key]])})
	}
}

test_wireless_interfaces_must_be_a_list if {
	every bad in [null, "", {}, "wlan0", ["wlan0"]] {
		not data.cis.network.network_compliant with input as object.union(net_good, {"wireless_interfaces": bad})
	}
}

fs(loaded) := {"loaded_modules": loaded, "mounts": {"/tmp": {"options": ["nodev", "nosuid", "noexec"]}}}

test_loaded_modules_must_be_names if {
	every ok in [["ext4"], "ext4 xfs"] {
		data.cis.filesystem.filesystem_compliant with input as fs(ok)
	}
	every bad in [null, "", " ", [null], [""], [{}], ["ext4", null], {"0": "ext4"}, 1] {
		not data.cis.filesystem.filesystem_compliant with input as fs(bad)
	}
}

test_ubuntu_module_lists_must_be_names if {
	facts := {"loaded_modules": ["ext4"], "blacklisted_modules": ["cramfs"]}
	data.cis.ubuntu.initial_setup.cramfs_disabled with input as facts
	every bad in [null, "", [null], ["ext4", null], [""], [{}], 1] {
		not data.cis.ubuntu.initial_setup.cramfs_disabled with input as object.union(facts, {"loaded_modules": bad})
	}
}
