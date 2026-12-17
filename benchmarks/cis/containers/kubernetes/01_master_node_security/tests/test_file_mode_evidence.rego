package cis.kubernetes.master_test

import rego.v1

# A file mode is read from a string of octal digits only. This module reports each check as a boolean, so a mode
# sent as anything else (a number, a boolean, a list, text that is not octal digits, "") leaves the check false,
# as do a missing and a null mode.

manifests := {
	"api_server_pod_file_permissions": "/etc/kubernetes/manifests/kube-apiserver.yaml",
	"controller_manager_pod_file_permissions": "/etc/kubernetes/manifests/kube-controller-manager.yaml",
	"scheduler_pod_file_permissions": "/etc/kubernetes/manifests/kube-scheduler.yaml",
	"etcd_pod_file_permissions": "/etc/kubernetes/manifests/etcd.yaml",
}

mode_input(path, m) := {"file_permissions": {path: {"mode": m}}}

test_string_modes_pass if {
	every rule, path in manifests {
		data.cis.kubernetes.master[rule] with input as mode_input(path, "0644")
		data.cis.kubernetes.master[rule] with input as mode_input(path, "644")
		data.cis.kubernetes.master[rule] with input as mode_input(path, "0o600")
	}
}

test_number_644_does_not_pass if {
	every rule, path in manifests {
		not data.cis.kubernetes.master[rule] with input as mode_input(path, 644)
	}
}

test_number_420_does_not_pass if {
	every rule, path in manifests {
		not data.cis.kubernetes.master[rule] with input as mode_input(path, 420)
	}
}

test_one_step_too_permissive_string_fails if {
	every rule, path in manifests {
		not data.cis.kubernetes.master[rule] with input as mode_input(path, "0664")
		not data.cis.kubernetes.master[rule] with input as mode_input(path, "755")
	}
}

test_unreadable_modes_do_not_pass if {
	every rule, path in manifests {
		every m in ["rw-r--r--", "9", "", true, ["0644"], {"mode": "0644"}] {
			not data.cis.kubernetes.master[rule] with input as mode_input(path, m)
		}
	}
}

test_missing_and_null_mode_do_not_pass if {
	every rule, path in manifests {
		not data.cis.kubernetes.master[rule] with input as {}
		not data.cis.kubernetes.master[rule] with input as {"file_permissions": {path: {}}}
		not data.cis.kubernetes.master[rule] with input as mode_input(path, null)
	}
}

test_number_mode_fails_the_aggregate if {
	r := data.cis.kubernetes.master.kubernetes_master_compliance with input as mode_input("/etc/kubernetes/manifests/etcd.yaml", 644)
	r.etcd_pod_file_permissions == false
	r.overall_compliant == false
}
