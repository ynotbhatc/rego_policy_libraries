# METADATA
# title: "Test - CIS OpenShift: lists and rows that cannot be read are not collected"
# custom:
#   class: test
package cis_openshift_4.unreadable_rows_test

import rego.v1

import data.cis_openshift_4 as b
import data.cis_openshift_4_test.green

_gates := "/openshift/kubeapiserver/spec/observedConfig/apiServerArguments"

_args := "/openshift/kube_scheduler_pod/spec/containers/0/args"

# [path, what is put there, the recommendation that reads it]
_cases := [
	["/files/pki/0/path", [null, "", 5], "1.1.20"],
	["/scc/items/0", [null, "restricted", {}], "5.2.1"],
	["/openshift/kube_apiserver_config/apiServerArguments/authorization-mode", [[""], [null], "RBAC"], "1.2.6"],
	[_gates, [null, [], "x"], "1.2.7"],
	[sprintf("%s/feature-gates", [_gates]), [[""], [null], "APIPriorityAndFairness=false"], "1.2.7"],
	[_args, [null, "x", [""], [null]], "1.4.2"],
	["/openshift/apiserver/spec", [null, "x", [{"tlsSecurityProfile": {"type": "Old"}}]], "1.2.30"],
	["/oauth/identity_providers/0", [null, "corporate-idp", {}], "3.1.1"],
]

_cites(vs, id) if {
	some v in vs
	startswith(v, sprintf("%s: ", [id]))
}

# one damaged value of each case per document (every case has at least three)
_damaged(n) := json.patch(green, [{"op": "replace", "path": c[0], "value": c[1][n]} | some c in _whole_cases])

# feature-gates lies inside another damaged path and has its own test
_whole_cases := [c | some c in _cases; not endswith(c[0], "/feature-gates")]

test_unreadable_evidence_fails_its_recommendation if {
	every n in [0, 1, 2] {
		vs := b.violations with input as _damaged(n)
		every c in _whole_cases {
			_cites(vs, c[2])
		}
	}
}

test_unreadable_feature_gates if {
	every bad in [[""], [null], "APIPriorityAndFairness=false"] {
		vs := b.violations with input as json.patch(green, [{"op": "replace", "path": sprintf("%s/feature-gates", [_gates]), "value": bad}])
		_cites(vs, "1.2.7")
	}
}

test_evidence_that_is_not_sent if {
	absent := {_gates: "1.2.7", _args: "1.4.2", "/openshift/apiserver/spec": "1.2.30", "/files/pki/0/path": "1.1.20"}
	every path, id in absent {
		vs := b.violations with input as json.patch(green, [{"op": "remove", "path": path}])
		_cites(vs, id)
	}
}

# the API prints both capability lists for every SCC, null when there are none
test_scc_capability_lists_must_be_sent if {
	scc := object.union(green.scc.items[2], {"defaultAddCapabilities": null})
	every list in [null, []] {
		vs := b.violations with input as object.union(green, {"scc": {"items": [object.union(scc, {"allowedCapabilities": list})]}})
		not _cites(vs, "5.2.8")
	}
	vs := b.violations with input as object.union(green, {"scc": {"items": [json.remove(scc, ["allowedCapabilities"])]}})
	_cites(vs, "5.2.8")
}

# the operator always writes apiServerArguments: an empty object holds none of them, so the gates are not known
test_empty_operator_arguments_are_not_collected if {
	vs := b.violations with input as json.patch(green, [{"op": "replace", "path": _gates, "value": {}}])
	_cites(vs, "1.2.7")
	_cites(vs, "1.2.14")
}

# an identity provider names itself and its type; one without either is not a provider users sign in through
test_identity_provider_without_name_or_type if {
	every idp in [{"type": "OpenID"}, {"name": "corporate-idp"}, {"name": "", "type": "OpenID"}] {
		vs := b.violations with input as json.patch(green, [{"op": "replace", "path": "/oauth/identity_providers/0", "value": idp}])
		_cites(vs, "3.1.1")
	}
	vs := b.violations with input as json.patch(green, [{"op": "add", "path": "/oauth/identity_providers/-", "value": {"name": "ldap", "type": "LDAP", "mappingMethod": "claim"}}])
	not _cites(vs, "3.1.1")
}
