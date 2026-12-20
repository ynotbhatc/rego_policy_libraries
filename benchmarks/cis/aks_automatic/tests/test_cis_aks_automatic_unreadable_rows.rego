# METADATA
# title: "Test - CIS aks_automatic: node pools and authorized IP ranges that cannot be read are findings"
# custom:
#   class: test
package cis_aks_automatic.unreadable_rows_test

import rego.v1

import data.cis_aks_automatic as b
import data.cis_aks_automatic_test.green

_endpoint(profile) := json.patch(green, [{"op": "add", "path": "/aks/cluster/apiServerAccessProfile", "value": profile}])

_open(vs) if {
	some v in vs
	startswith(v, "5.4.1: ")
}

test_a_node_pool_must_be_readable if {
	every pool in [null, "system", {}, {"name": null}] {
		vs := b.violations with input as json.patch(green, [{"op": "replace", "path": "/aks/cluster/agentPoolProfiles/0", "value": pool}])
		some v in vs
		startswith(v, "5.4.3: ")
	}
}

test_authorized_ranges_must_be_readable if {
	every ranges in [["anywhere"], ["10.0.0.0/8", null], ["10.0.0.0/8", ""], "10.0.0.0/8", ["0.0.0.0/0"], ["::/0"], []] {
		vs := b.violations with input as _endpoint({"enablePrivateCluster": false, "authorizedIpRanges": ranges})
		_open(vs)
	}
	every ranges in [["192.0.2.0/24"], ["192.0.2.7", "198.51.100.0/24"]] {
		vs := b.violations with input as _endpoint({"enablePrivateCluster": false, "authorizedIpRanges": ranges})
		not _open(vs)
	}
}
