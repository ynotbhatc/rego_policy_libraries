package stig.juniper_srx_sg_ndm_test

import data.stig.juniper_srx_sg_ndm
import rego.v1

# A list entry with no value (a slot that was never filled) makes the whole list unreadable: the controls that read it
# are not passed on the entries that are left, and "nothing configured" is not concluded from it.
test_hollow_ntp_server_entry_is_not_a_configured_server if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/config/system/ntp/server", "value": [{"name": null}]}])
	juniper_srx_sg_ndm.core.status_r_jusx_dm_000094 != "Not_a_Finding" with input as inp
}

test_hollow_entry_next_to_a_real_one_makes_the_list_unreadable if {
	servers := array.concat(green_fixture.config.system.ntp.server, [{"name": null}])
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/config/system/ntp/server", "value": servers}])
	juniper_srx_sg_ndm.core.status_r_jusx_dm_000094 != "Not_a_Finding" with input as inp
}

test_empty_object_entry_is_not_a_configured_server if {
	inp := json.patch(green_fixture, [{"op": "replace", "path": "/config/system/ntp/server", "value": [{}]}])
	juniper_srx_sg_ndm.core.status_r_jusx_dm_000094 != "Not_a_Finding" with input as inp
}
