package stig.juniper_srx_sg_ndm_ssh_list_marker_test

import data.stig.juniper_srx_sg_ndm_test.green_fixture
import rego.v1

# a switched-off value of an SSH list the rules read whole leaves the configuration unreadable
test_switched_off_ssh_value_is_not_read_as_active if {
	every key in ["@macs", "@ciphers", "@key-exchange"] {
		inp := object.union(green_fixture, {"config": {"system": {"services": {"ssh": {key: [null, {"inactive": true}]}}}}})
		not data.stig.juniper_srx_sg_ndm.core._config_readable with input as inp
	}
}
