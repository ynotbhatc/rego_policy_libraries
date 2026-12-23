package cis_vmware_esxi_9_unreadable_evidence_test

import rego.v1

# Evidence that cannot be read, or that holds a form the product's grammar does not have, is a finding of the named
# recommendation. Each case is [recommendation, JSON patch on the passing fixture].
_bad := [
	["7.18", [{"op": "add", "path": "/esxi/vms/0/advanced_settings/isolation.tools.copy.disable", "value": null}]],
	["7.19", [{"op": "add", "path": "/esxi/vms/0/advanced_settings/isolation.tools.paste.disable", "value": null}]],
	["7.17", [{"op": "add", "path": "/esxi/vms/0/advanced_settings/isolation.tools.dnd.disable", "value": null}]],
	["7.25", [{"op": "add", "path": "/esxi/vms/0/advanced_settings/logging", "value": null}]],
	["7.4", [{"op": "add", "path": "/esxi/vms/0/advanced_settings/mks.enable3d", "value": null}]],
	# an NTP server entry that names nothing is no time source
	["2.6", [{"op": "replace", "path": "/esxi/ntp/servers/0", "value": null}, {"op": "replace", "path": "/esxi/ntp/servers/1", "value": ""}]],
	["2.7", [{"op": "replace", "path": "/esxi/ntp/servers", "value": [{}]}]],
]

# valid forms that must keep passing: [what it is, JSON patch]
_good := [
	["a third named NTP server", [{"op": "add", "path": "/esxi/ntp/servers/-", "value": "time.example.com"}]],
	["a setting the VM does not have", [{"op": "remove", "path": "/esxi/vms/0/advanced_settings/logging"}]],
]

_violations(patch) := vs if {
	vs := data.cis_vmware_esxi_9.violations with input as json.patch(data.cis_vmware_esxi_9_test.green, patch)
}

_survivors := [c |
	some c in _bad
	vs := _violations(c[1])
	count([v | some v in vs; startswith(v, sprintf("%s: ", [c[0]]))]) == 0
]

test_unreadable_evidence_is_a_finding if _survivors == []

_refused := [c[0] | some c in _good; count(_violations(c[1])) > 0]

test_valid_forms_still_pass if _refused == []
