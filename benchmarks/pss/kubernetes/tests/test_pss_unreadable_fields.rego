# METADATA
# title: "Test - Pod Security Standards: lists and settings that cannot be read do not pass"
# custom:
#   class: test
package k8s_pss.unreadable_fields_test

import rego.v1

import data.k8s_pss.main as pss
import data.k8s_pss.main_test.restricted_pod

_c := "/pod/spec/containers/0"

# [path, values that cannot be read there]
_cases := [
	["/pod/spec/volumes", ["x", {}, [null], ["x"], [{}], [{"hostPath": {"path": "/"}}]]],
	["/pod/spec/securityContext/sysctls", ["x", {}, [null], [{}]]],
	["/pod/spec/securityContext/seccompProfile", ["Unconfined", [{"type": "Unconfined"}]]],
	["/pod/spec/securityContext/seLinuxOptions", ["x", [{"type": "spc_t"}]]],
	[concat("", [_c, "/ports"]), ["x", {"hostPort": 80}, [null], ["80"]]],
	[concat("", [_c, "/securityContext/capabilities"]), ["x", [{"add": ["SYS_ADMIN"]}], {"add": "SYS_ADMIN", "drop": ["ALL"]}, {"add": [null], "drop": ["ALL"]}]],
	[concat("", [_c, "/securityContext/appArmorProfile"]), ["Unconfined", [{"type": "Unconfined"}]]],
	[concat("", [_c, "/livenessProbe"]), ["x", {"httpGet": [{"host": "10.0.0.1"}]}]],
	[concat("", [_c, "/lifecycle"]), ["x", {"preStop": {"tcpSocket": "10.0.0.1:80"}}]],
]

test_unreadable_fields_are_findings if {
	every c in _cases {
		every bad in c[1] {
			r := pss.compliance_report with input as json.patch(restricted_pod, [{"op": "add", "path": c[0], "value": bad}])
			not r.baseline_compliant
		}
	}
}

# Kubernetes reads null as unset
test_null_and_empty_are_unset if {
	every path in ["/pod/spec/volumes", concat("", [_c, "/ports"]), concat("", [_c, "/livenessProbe"])] {
		r := pss.compliance_report with input as json.patch(restricted_pod, [{"op": "add", "path": path, "value": null}])
		r.compliant
	}
}

# Baseline allows undefined, RuntimeDefault and Localhost, not only "anything but Unconfined"
test_unknown_seccomp_type_is_not_baseline if {
	every type in ["Unconfined", "unconfined", "", "x"] {
		r := pss.compliance_report with input as json.patch(restricted_pod, [{"op": "add", "path": "/pod/spec/securityContext/seccompProfile", "value": {"type": type}}])
		not r.baseline_compliant
	}
}
