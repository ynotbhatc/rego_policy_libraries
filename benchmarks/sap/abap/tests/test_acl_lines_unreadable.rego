package sap_abap_baseline.acl_lines_test

import rego.v1

import data.sap_abap_baseline.main

_green := data.sap_abap_baseline.all_pass_test.all_pass_extended

_acls := {
	"RFCGW-A_a secinfo.2": "/sap/abap/gateway/secinfo/lines",
	"RFCGW-A_a reginfo.2": "/sap/abap/gateway/reginfo/lines",
	"RFCGW-A_h prxinfo.2": "/sap/abap/gateway/prxyinfo/lines",
	"MSGSRV-A_e.1": "/sap/abap/message_server/acl/lines",
	"MSGSRV-A_e.3": "/sap/abap/message_server/acl/lines",
}

_flagged(id, path, value) if {
	vs := main.violations with input as json.patch(_green, [{"op": "replace", "path": path, "value": value}])
	some v in vs
	startswith(v, sprintf("%s: ", [id]))
}

# lines that cannot be read as ACL entries: no list, entries that are no text, and the old format in which a line
# without P or D permits
test_acl_lines_that_cannot_be_read_are_a_finding if {
	every id, path in _acls {
		every value in [null, "P TP=*", {"0": "P TP=*"}, [null], [{}], [7], ["TP=* USER=* HOST=* USER-HOST=*"]] {
			_flagged(id, path, value)
		}
	}
}

# a bare * inside a value list is as generic as a bare *
test_generic_value_in_a_list_is_a_finding if {
	_flagged("MSGSRV-A_e.1", _acls["MSGSRV-A_e.1"], ["HOST=10.0.0.1,*"])
	_flagged("RFCGW-A_a secinfo.2", _acls["RFCGW-A_a secinfo.2"], ["P TP=* USER=* HOST=internal,* USER-HOST=*"])
}

test_comments_and_blank_lines_are_read if {
	every id in ["RFCGW-A_a secinfo.2", "RFCGW-A_a reginfo.2", "RFCGW-A_h prxinfo.2"] {
		not _flagged(id, _acls[id], ["#VERSION=2", "", "P SOURCE=a DEST=b TP=x", "D TP=*"])
	}
	not _flagged("MSGSRV-A_e.1", _acls["MSGSRV-A_e.1"], ["# hosts", "", "HOST=*.example.com"])
}

test_counts_add_up_with_not_applicable if {
	r := main.compliance_report with input as _green
	r.not_applicable_controls > 0
	r.total_controls == (r.passed_controls + r.failed_controls) + r.not_applicable_controls
	r.total_controls == r.controls_evaluated
}
