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
	every ranges in [
		["anywhere"], ["10.0.0.0/8", null], ["10.0.0.0/8", ""], "10.0.0.0/8", ["0.0.0.0/0"], ["::/0"], [],
		["0.0.0.0/00"], ["10.0.0.0/08"], ["0.0.0.0/1", "128.0.0.0/1"], ["::/1", "8000::/1"], ["::ffff:0:0/96"], ["::ffff:0:0/97", "::ffff:8000:0/97"],
	] {
		vs := b.violations with input as _endpoint({"enablePrivateCluster": false, "authorizedIpRanges": ranges})
		_open(vs)
	}
	every ranges in [["192.0.2.0/24"], ["192.0.2.7", "198.51.100.0/24"], ["10.0.0.0/8", "172.16.0.0/12"]] {
		vs := b.violations with input as _endpoint({"enablePrivateCluster": false, "authorizedIpRanges": ranges})
		not _open(vs)
	}
}

# the REST API spells the keys enableNodePublicIP and authorizedIPRanges, the Azure CLI enableNodePublicIp and authorizedIpRanges
test_every_spelling_of_a_key_is_read if {
	every key in ["enableNodePublicIP", "enableNodePublicIp", "enable_node_public_ip"] {
		vs := b.violations with input as json.patch(green, [{"op": "replace", "path": "/aks/cluster/agentPoolProfiles/0", "value": {"name": "a", key: true}}])
		some v in vs
		startswith(v, "5.4.3: ")
	}
	both := b.violations with input as json.patch(green, [{"op": "replace", "path": "/aks/cluster/agentPoolProfiles/0", "value": {"name": "a", "enableNodePublicIP": false, "enableNodePublicIp": true}}])
	some v in both
	startswith(v, "5.4.3: ")
	rest := b.violations with input as _endpoint({"enablePrivateCluster": false, "authorizedIPRanges": ["192.0.2.0/24"]})
	not _open(rest)
	conflict := b.violations with input as _endpoint({"enablePrivateCluster": false, "authorizedIPRanges": ["0.0.0.0/0"], "authorizedIpRanges": ["192.0.2.0/24"]})
	_open(conflict)
}

test_public_fqdn_is_read_under_the_names_azure_uses if {
	every key in ["enablePublicFqdn", "enablePrivateClusterPublicFQDN", "enablePrivateClusterPublicFqdn"] {
		b._public_fqdn_off with input as _endpoint({"enablePrivateCluster": true, key: false})
		not b._public_fqdn_off with input as _endpoint({"enablePrivateCluster": true, key: true})
	}
	not b._public_fqdn_off with input as _endpoint({"enablePrivateCluster": true})
}

test_unlisted_and_conflicting_spellings if {
	every pool in [
		{"name": "a", "EnableNodePublicIP": true}, {"name": "a", "ENABLE_NODE_PUBLIC_IP": true}, {"name": "a", "enable-node-public-ip": true},
		{"name": "a", "enableNodePublicIP": false, "enable_node_public_ip": true},
		{"name": "a", "enableNodePublicIP": true, "enable_node_public_ip": false},
		{"name": "a", "enableNodePublicIP": "true"}, {"name": "a", "properties": {"enableNodePublicIP": true}}, {"name": "a", "properties": "x"},
	] {
		not b._no_public_ip(pool)
	}
	every pool in [{"name": "a"}, {"name": "a", "enableNodePublicIP": null}, {"name": "a", "enable_node_public_ip": false}] {
		b._no_public_ip(pool)
	}
	every unreadable in [null, "x", ["enableNodePublicIP"], true] {
		not b._no_public_ip(unreadable)
	}
}

test_api_server_profile_spellings if {
	every profile in [{"enable_private_cluster": true, "enable_private_cluster_public_fqdn": false}, {"EnablePrivateCluster": true, "EnablePublicFQDN": false}] {
		vs := b.violations with input as _endpoint(profile)
		not _open(vs)
		b._public_fqdn_off with input as _endpoint(profile)
	}
	every profile in [
		{"enablePrivateCluster": true, "enable_private_cluster": false}, {"enablePrivateCluster": false, "enable_private_cluster": true},
		{"authorizedIpRanges": ["192.0.2.0/24"], "authorized_ip_ranges": []}, {"authorizedIPRanges": [], "authorizedIpRanges": ["192.0.2.0/24"]},
		"private", ["enablePrivateCluster"],
	] {
		vs := b.violations with input as _endpoint(profile)
		_open(vs)
	}
	not b._public_fqdn_off with input as _endpoint({"enablePublicFqdn": false, "enable_private_cluster_public_fqdn": true})
	not b._public_fqdn_off with input as _endpoint({"enablePublicFqdn": true, "enable_private_cluster_public_fqdn": false})
}

test_open_range_beside_every_companion if {
	every open in [["0.0.0.0/0"], ["0.0.0.0/1", "128.0.0.0/1"], ["::/0"], ["::/1", "8000::/1"]] {
		every other in [["192.0.2.0/24"], ["192.0.2.7"], ["2001:db8::/32"], ["::/1"], ["2000::/3", "10.0.0.0/8"]] {
			b._whole_space(array.concat(open, other))
			b._whole_space(array.concat(other, open))
		}
	}
	not b._whole_space(["0.0.0.0/1", "8000::/1"])
	vs := b.violations with input as _endpoint({"enablePrivateCluster": false, "authorizedIpRanges": ["0.0.0.0/0", "::/1"]})
	_open(vs)
}
