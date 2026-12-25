# METADATA
# title: "Test - CIS EKS: rows and containers that cannot be read are invalid evidence"
# custom:
#   class: test
package cis_eks.unreadable_rows_test

import rego.v1

_green := data.cis_eks.main_test.compliant_input

_report := data.cis_eks.main.compliance_report

_set(path, value) := json.patch(_green, [{"op": "add", "path": path, "value": value}])

_invalid(r, id) if {
	some msg in r.violations
	startswith(msg, sprintf("CIS EKS %s: evidence invalid", [id]))
}

# [path, values that cannot be read there, a control that reads the inventory]
_cases := [
	["/cis_eks/workloads/0/kind", [null, "", 5], "4.2.1"],
	["/cis_eks/workloads/0/spec/template/spec/containers", [null, "x", {}, [], [null], ["x"], [{}]], "4.2.1"],
	["/cis_eks/workloads/1/spec/containers", [null, "x", {}, [], [null], ["x"], [{}]], "4.4.1"],
	["/cis_eks/workloads/1/spec/initContainers", [null, "x", {}, [null]], "4.2.5"],
	["/cis_eks/workloads/1/spec/containers/0/securityContext", [null, "x", [{"privileged": true}]], "4.2.1"],
	["/cis_eks/workloads/1/spec/containers/0/env", [null, "x", [null], ["SECRET"]], "4.4.1"],
	["/cis_eks/workloads/1/spec/serviceAccountName", [null, "", 1], "5.2.1"],
	["/cis_eks/workloads/1/metadata/namespace", [null, "", 1], "4.5.2"],
	["/cis_eks/namespaces/1/metadata/labels", [null, "x", []], "4.2.1"],
	["/cis_eks/role_bindings/0", [null, "x", {}], "4.1.5"],
	["/cis_eks/role_bindings/0/subjects", [null, "x", {}, [null], ["default"]], "4.1.5"],
	["/cis_eks/access_entries/0", [null, "x", {}], "4.1.7"],
	["/cis_eks/ecr/repository_scanning_configurations/0", [null, "x", {}], "5.1.1"],
	["/cis_eks/access_entries/0/accessPolicies", ["x", ["unreadable"], {"policyArn": "arn:aws:eks::aws:cluster-access-policy/x"}], "4.1.7"],
]

_replace(path, value) := json.patch(_green, [{"op": "replace", "path": path, "value": value}])

# read at the evidence rules, not at one report per value; the report is read in the tests below
_flagged(id) if {
	some problem in data.cis_eks.main._record_problems
	problem[0] in data.cis_eks.main.requires[id]
}

_flagged("4.1.7") if {
	some e in data.cis_eks.main.eks.access_entries
	not data.cis_eks.main.entry_scoped(e)
}

test_unreadable_evidence_is_invalid if {
	every c in _cases {
		every bad in c[1] {
			_flagged(c[2]) with input as _put(c[0], bad)
		}
	}
}

# a list row is replaced, not inserted before
_put(path, value) := _replace(path, value) if regex.match(`/[0-9]+$`, path)

_put(path, value) := _set(path, value) if not regex.match(`/[0-9]+$`, path)

# regrade H6: a workload without spec.containers passed 47 of 47
test_missing_containers_is_invalid if {
	every path in ["/cis_eks/workloads/0/spec/template/spec/containers", "/cis_eks/workloads/1/spec/containers", "/cis_eks/workloads/0/kind"] {
		r := _report with input as json.patch(_green, [{"op": "remove", "path": path}])
		_invalid(r, "4.2.1")
	}
}

# Kubernetes leaves optional fields out: absent is unset, and an empty list is a list
test_optional_fields_may_be_absent if {
	every doc in [
		json.patch(_green, [{"op": "remove", "path": "/cis_eks/role_bindings/0/subjects"}]),
		_set("/cis_eks/workloads/1/spec/initContainers", []),
		_set("/cis_eks/workloads/1/spec/containers/0/env", [{"name": "A", "value": "b"}]),
	] {
		r := _report with input as doc
		r.compliant
	}
}

# an access policy list that names nothing does not scope the entry: its rows are unreadable evidence of 4.1.7
test_access_entry_with_blank_policies_is_not_scoped if {
	r := _report with input as object.union(_green, {"cis_eks": {"access_entries": [{"principalArn": "arn:aws:iam::1:role/x", "accessPolicies": [null, {}], "kubernetesGroups": [""]}]}})
	some msg in r.violations
	startswith(msg, "CIS EKS 4.1.7: evidence invalid — access_entries[0].accessPolicies[0] names no policy ARN")
}

test_public_cidr_that_is_not_a_range if {
	every cidrs in [[null], [""], ["anywhere"]] {
		r := _report with input as object.union(_green, {"cis_eks": {"cluster": {"resourcesVpcConfig": {"endpointPublicAccess": true, "endpointPrivateAccess": true, "publicAccessCidrs": cidrs}}}})
		_invalid(r, "5.4.1")
	}
}

_endpoint(cidrs) := object.union(_green, {"cis_eks": {"cluster": {"resourcesVpcConfig": {"endpointPublicAccess": true, "endpointPrivateAccess": true, "publicAccessCidrs": cidrs}}}})

_has_5_4_1(r) if {
	some v in r.violations
	startswith(v, "CIS EKS 5.4.1:")
}

test_public_cidrs_that_are_the_internet_together if {
	every cidrs in [["0.0.0.0/0"], ["0.0.0.0/00"], ["0.0.0.0/1", "128.0.0.0/1"], ["10.0.0.0/8", "0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/1"], ["::/0"], ["::/1", "8000::/1"], ["::ffff:0:0/96"]] {
		not data.cis_eks.main.public_access_restricted with input as _endpoint(cidrs)
	}
	open := _report with input as _endpoint(["0.0.0.0/1", "128.0.0.0/1"])
	_has_5_4_1(open)
	r := _report with input as _endpoint(["192.0.2.0/24", "10.0.0.0/8"])
	not _has_5_4_1(r)
}

# a Go flag: the last value wins, so every one must be true
test_contradictory_network_policy_arguments if {
	every args in [["--enable-network-policy=true"], ["--enable-network-policy"], ["--enable-network-policy=1"]] {
		data.cis_eks.main.self_managed_network_policy_on with input as {"cis_eks": {"vpc_cni": {"aws_node_args": args}}}
	}
	every args in [["--enable-network-policy=true", "--enable-network-policy=false"], ["--enable-network-policy=0"], ["--enable-network-policy-x=true"], []] {
		not data.cis_eks.main.self_managed_network_policy_on with input as {"cis_eks": {"vpc_cni": {"aws_node_args": args}}}
	}
}

# the IPv4 and IPv6 ranges are merged apart: an open range stays open beside any other
test_open_cidr_beside_every_companion if {
	every open in [["0.0.0.0/0"], ["0.0.0.0/1", "128.0.0.0/1"], ["::/0"], ["::/1", "8000::/1"]] {
		every other in [["192.0.2.0/24"], ["2001:db8::/32"], ["::/1"], ["2000::/3", "10.0.0.0/8"], ["::/64"]] {
			data.cis_eks.main._whole_space(array.concat(open, other))
			data.cis_eks.main._whole_space(array.concat(other, open))
		}
	}
	not data.cis_eks.main._whole_space(["0.0.0.0/1", "8000::/1"])
	r := _report with input as _endpoint(["0.0.0.0/0", "::/1"])
	_has_5_4_1(r)
}

test_unknown_subject_kind if {
	r := _report with input as json.patch(_green, [{"op": "replace", "path": "/cis_eks/role_bindings/0/subjects/0/kind", "value": "serviceaccount"}])
	_invalid(r, "4.1.5")
}

# a policy row without an ARN or a group that is not a name is not readable, even beside a row that scopes the entry
test_access_entry_unreadable_scope_rows_are_findings if {
	every entry in [
		{"principalArn": "arn:aws:iam::1:role/x", "accessPolicies": [{"policyArn": "unreadable"}], "kubernetesGroups": ["dev-readers"]},
		{"principalArn": "arn:aws:iam::1:role/x", "accessPolicies": [{"policyArn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"}], "kubernetesGroups": [null]},
		{"principalArn": "arn:aws:iam::1:role/x", "accessPolicies": [{}], "kubernetesGroups": ["dev-readers"]},
		{"principalArn": "arn:aws:iam::1:role/x", "accessPolicies": ["arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"], "kubernetesGroups": null},
		{"principalArn": "arn:aws:iam::1:role/x", "accessPolicies": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy", "kubernetesGroups": ["dev-readers"]},
	] {
		r := _report with input as object.union(_green, {"cis_eks": {"access_entries": [entry]}})
		not r.compliant
	}
}

test_access_entry_scoped_by_group_or_arn_passes if {
	every entry in [
		{"principalArn": "arn:aws:iam::1:role/x", "accessPolicies": [], "kubernetesGroups": ["dev-readers"]},
		{"principalArn": "arn:aws:iam::1:role/x", "accessPolicies": ["arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"], "kubernetesGroups": []},
		{"principalArn": "arn:aws:iam::1:role/x", "accessPolicies": ["arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"]},
	] {
		r := _report with input as object.union(_green, {"cis_eks": {"access_entries": [entry]}})
		r.compliant
	}
}
