package cis.kubernetes.master_test

import rego.v1

# Validation fix pass 2026-10-17.

test_restrictive_manifest_mode_600_passes if {
	data.cis.kubernetes.master.api_server_pod_file_permissions with input as {"file_permissions": {"/etc/kubernetes/manifests/kube-apiserver.yaml": {"mode": "600"}}}
}

test_manifest_mode_0644_passes if {
	data.cis.kubernetes.master.etcd_pod_file_permissions with input as {"file_permissions": {"/etc/kubernetes/manifests/etcd.yaml": {"mode": "0644"}}}
}

test_manifest_mode_664_fails if {
	not data.cis.kubernetes.master.scheduler_pod_file_permissions with input as {"file_permissions": {"/etc/kubernetes/manifests/kube-scheduler.yaml": {"mode": "664"}}}
}

test_missing_apiserver_args_do_not_pass_negative_checks if {
	not data.cis.kubernetes.master.basic_auth_file_not_set with input as {}
	not data.cis.kubernetes.master.token_auth_file_not_set with input as {}
	not data.cis.kubernetes.master.kubelet_https_enabled with input as {}
	not data.cis.kubernetes.master.authorization_mode_not_always_allow with input as {}
	not data.cis.kubernetes.master.admission_control_service_account with input as {}
}

test_negative_check_passes_with_args_present if {
	data.cis.kubernetes.master.basic_auth_file_not_set with input as {"kube_apiserver_args": "--anonymous-auth=false"}
}

test_report_fully_populated_on_empty_input if {
	r := data.cis.kubernetes.master.kubernetes_master_compliance with input as {}
	r.overall_compliant == false
	count(r) == 24
}

# Validation 2026-12-25: flag values are a comma list read from the flag's own argument.
test_always_allow_inside_mode_list_fails if {
	not data.cis.kubernetes.master.authorization_mode_not_always_allow with input as {"kube_apiserver_args": "kube-apiserver --authorization-mode=Node,AlwaysAllow,RBAC"}
	not data.cis.kubernetes.master.authorization_mode_not_always_allow with input as {"kube_apiserver_args": "kube-apiserver --anonymous-auth=false"}
	data.cis.kubernetes.master.authorization_mode_not_always_allow with input as {"kube_apiserver_args": "kube-apiserver --authorization-mode=Node,RBAC"}
}

test_mode_from_other_flag_not_counted if {
	args := {"kube_apiserver_args": "kube-apiserver --authorization-mode=AlwaysAllow --foo=Node --bar=RBAC"}
	not data.cis.kubernetes.master.authorization_mode_includes_node with input as args
	not data.cis.kubernetes.master.authorization_mode_includes_rbac with input as args
	ok := {"kube_apiserver_args": "kube-apiserver --authorization-mode=Node,RBAC"}
	data.cis.kubernetes.master.authorization_mode_includes_node with input as ok
	data.cis.kubernetes.master.authorization_mode_includes_rbac with input as ok
}

test_admission_plugin_list_exact_names if {
	not data.cis.kubernetes.master.admission_control_not_always_admit with input as {"kube_apiserver_args": "kube-apiserver --enable-admission-plugins=NodeRestriction,AlwaysAdmit"}
	data.cis.kubernetes.master.admission_control_not_always_admit with input as {"kube_apiserver_args": "kube-apiserver --enable-admission-plugins=NodeRestriction"}
	not data.cis.kubernetes.master.admission_control_always_pull_images with input as {"kube_apiserver_args": "kube-apiserver --enable-admission-plugins=NodeRestriction --x=AlwaysPullImages"}
	data.cis.kubernetes.master.admission_control_always_pull_images with input as {"kube_apiserver_args": "kube-apiserver --enable-admission-plugins=NodeRestriction,AlwaysPullImages"}
}
