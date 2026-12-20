# METADATA
# title: "Test - CIS EKS: rows and containers that cannot be read are invalid evidence"
# custom:
#   class: test
package cis_eks.unreadable_rows_test

import rego.v1

_green := data.cis_eks.main_test.compliant_input

_report := data.cis_eks.main.compliance_report

# an access entry whose policies name nothing is not scoped; every other case is invalid evidence
_finding("4.1.7") := ""

_finding(id) := "evidence invalid" if id != "4.1.7"

_set(path, value) := json.patch(_green, [{"op": "add", "path": path, "value": value}])

_invalid(r, id) if {
	some msg in r.violations
	startswith(msg, sprintf("CIS EKS %s: %s", [id, _finding(id)]))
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

test_unreadable_evidence_is_invalid if {
	every c in _cases {
		every bad in c[1] {
			r := _report with input as _put(c[0], bad)
			not r.compliant
			_invalid(r, c[2])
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

# an access policy list that names nothing does not scope the entry
test_access_entry_with_blank_policies_is_not_scoped if {
	r := _report with input as object.union(_green, {"cis_eks": {"access_entries": [{"principalArn": "arn:aws:iam::1:role/x", "accessPolicies": [null, {}], "kubernetesGroups": [""]}]}})
	some msg in r.violations
	startswith(msg, "CIS EKS 4.1.7: access entries have no access policy")
}

test_public_cidr_that_is_not_a_range if {
	every cidrs in [[null], [""], ["anywhere"]] {
		r := _report with input as object.union(_green, {"cis_eks": {"cluster": {"resourcesVpcConfig": {"endpointPublicAccess": true, "endpointPrivateAccess": true, "publicAccessCidrs": cidrs}}}})
		_invalid(r, "5.4.1")
	}
}
