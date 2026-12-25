package stig.rke2_unreadable_evidence_test

import rego.v1

# Written by tools/stig_generators/evidence_guard.py: one value that cannot be read per place the guard covers, on an
# input where the rule passed before the guard. Each case: the test input, the damage and the rule that must be Open.

_core_base := {"attest": {"kube_system_resources_approved": true, "no_sensitive_values_in_workload_env": true, "rke2_images_signature_verified": true, "rke2_only_essential_components_enabled": true, "rke2_pps_ppsm_cal_compliant": true, "rke2_supported_version_and_current_images": true}, "cluster": {"images": ["rancher/hardened-kubernetes:v1.30.2-rke2r1-build20240611", "rancher/hardened-etcd:v3.5.13-k3s1-build20240531"], "namespace_resources": {"default": ["service/kubernetes"], "kube-node-lease": [], "kube-public": []}}, "collection_status": {"images": "ok", "namespace_resources": "ok"}, "rke2": {"args": {"kube_apiserver": {"anonymous-auth": "false", "audit-log-maxage": "30", "audit-log-mode": "blocking-strict", "audit-policy-file": "/etc/rancher/rke2/audit-policy.yaml", "authorization-mode": "Node,RBAC", "tls-cipher-suites": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "tls-min-version": "VersionTLS12"}, "kube_controller_manager": {"bind-address": "127.0.0.1", "tls-cipher-suites": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "tls-min-version": "VersionTLS12", "use-service-account-credentials": "true"}, "kube_scheduler": {"tls-cipher-suites": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "tls-min-version": "VersionTLS12"}, "kubelet": {"anonymous-auth": "false", "authorization-mode": "Webhook", "protect-kernel-defaults": "true", "read-only-port": "0", "streaming-connection-idle-timeout": "5m"}}, "audit_policy": {"apiVersion": "audit.k8s.io/v1", "kind": "Policy", "metadata": {"name": "rke2-audit-policy"}, "rules": [{"level": "Metadata", "resources": [{"group": "", "resources": ["secrets"]}]}, {"level": "RequestResponse", "resources": [{"group": "", "resources": ["*"]}]}]}, "config": {"pod-security-admission-config-file": "/etc/rancher/rke2/rke2-pss.yaml", "profile": "cis", "write-kubeconfig-mode": "0600"}, "files": {"agent": [{"group": "root", "mode": "0640", "name": "kubelet.kubeconfig", "owner": "root"}, {"group": "root", "mode": "0600", "name": "client-ca.crt", "owner": "root"}, {"group": "root", "mode": "0600", "name": "client-kubelet.key", "owner": "root"}, {"group": "root", "mode": "0700", "name": "pod-manifests", "owner": "root"}, {"group": "root", "mode": "0700", "name": "etc", "owner": "root"}], "bin": [{"group": "root", "mode": "0750", "name": "kubectl", "owner": "root"}, {"group": "root", "mode": "0750", "name": "containerd", "owner": "root"}], "data": [{"group": "root", "mode": "0750", "name": "v1.30.2-rke2r1-a1b2c3", "owner": "root"}], "etc": [{"group": "root", "mode": "0600", "name": "config.yaml", "owner": "root"}, {"group": "root", "mode": "0600", "name": "rke2-pss.yaml", "owner": "root"}], "root": [{"group": "root", "mode": "0700", "name": "agent", "owner": "root"}, {"group": "root", "mode": "0750", "name": "bin", "owner": "root"}, {"group": "root", "mode": "0750", "name": "data", "owner": "root"}, {"group": "root", "mode": "0700", "name": "server", "owner": "root"}], "server": [{"group": "root", "mode": "0700", "name": "cred", "owner": "root"}, {"group": "root", "mode": "0700", "name": "db", "owner": "root"}, {"group": "root", "mode": "0700", "name": "tls", "owner": "root"}, {"group": "root", "mode": "0750", "name": "manifests", "owner": "root"}, {"group": "root", "mode": "0750", "name": "logs", "owner": "root"}, {"group": "root", "mode": "0600", "name": "token", "owner": "root"}]}, "pss_defaults": {"audit": "restricted", "audit-version": "latest", "enforce": "restricted", "enforce-version": "latest", "warn": "restricted", "warn-version": "latest"}}}

_core_cases := [
	{"at": "cluster.images[]", "damage": "blank", "rule": "CNTR-R2-001580", "finding": "finding_r_cntr_r2_001580", "patch": [{"op": "add", "path": "/cluster/images/-", "value": ""}]},
	{"at": "cluster.images[]", "damage": "blank rows", "rule": "CNTR-R2-001580", "finding": "finding_r_cntr_r2_001580", "patch": [{"op": "replace", "path": "/cluster/images", "value": [""]}]},
	{"at": "cluster.images[]", "damage": "empty object", "rule": "CNTR-R2-001580", "finding": "finding_r_cntr_r2_001580", "patch": [{"op": "add", "path": "/cluster/images/-", "value": {}}]},
	{"at": "cluster.images[]", "damage": "in a list", "rule": "CNTR-R2-001580", "finding": "finding_r_cntr_r2_001580", "patch": [{"op": "replace", "path": "/cluster/images", "value": [["rancher/hardened-kubernetes:v1.30.2-rke2r1-build20240611", "rancher/hardened-etcd:v3.5.13-k3s1-build20240531"]]}]},
	{"at": "cluster.images[]", "damage": "in an object", "rule": "CNTR-R2-001580", "finding": "finding_r_cntr_r2_001580", "patch": [{"op": "replace", "path": "/cluster/images/0", "value": {"name": "rancher/hardened-kubernetes:v1.30.2-rke2r1-build20240611"}}]},
	{"at": "cluster.images[]", "damage": "null", "rule": "CNTR-R2-001580", "finding": "finding_r_cntr_r2_001580", "patch": [{"op": "add", "path": "/cluster/images/-", "value": null}]},
	{"at": "cluster.images[]", "damage": "number", "rule": "CNTR-R2-001580", "finding": "finding_r_cntr_r2_001580", "patch": [{"op": "add", "path": "/cluster/images/-", "value": 7}]},
	{"at": "cluster.images[]", "damage": "object", "rule": "CNTR-R2-001580", "finding": "finding_r_cntr_r2_001580", "patch": [{"op": "add", "path": "/cluster/images/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "rke2.args.kube_apiserver[]", "damage": "as an object", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "replace", "path": "/rke2/args/kube_apiserver/anonymous-auth", "value": {"0": "false"}}]},
	{"at": "rke2.args.kube_apiserver[]", "damage": "empty object", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "add", "path": "/rke2/args/kube_apiserver/zz_unreadable", "value": {}}]},
	{"at": "rke2.args.kube_apiserver[]", "damage": "in a list", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "replace", "path": "/rke2/args/kube_apiserver/anonymous-auth", "value": ["false"]}]},
	{"at": "rke2.args.kube_apiserver[]", "damage": "in an object", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "replace", "path": "/rke2/args/kube_apiserver/anonymous-auth", "value": {"name": "false"}}]},
	{"at": "rke2.args.kube_apiserver[]", "damage": "null", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "add", "path": "/rke2/args/kube_apiserver/zz_unreadable", "value": null}]},
	{"at": "rke2.args.kube_apiserver[]", "damage": "number", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "add", "path": "/rke2/args/kube_apiserver/zz_unreadable", "value": 7}]},
	{"at": "rke2.args.kube_apiserver[]", "damage": "object", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "add", "path": "/rke2/args/kube_apiserver/zz_unreadable", "value": {"name": "zz_unreadable"}}]},
	{"at": "rke2.args.kube_apiserver[][]", "damage": "empty object", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "replace", "path": "/rke2/args/kube_apiserver/anonymous-auth", "value": ["false", "true", {}]}]},
	{"at": "rke2.args.kube_apiserver[][]", "damage": "null", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "replace", "path": "/rke2/args/kube_apiserver/anonymous-auth", "value": ["false", "true", null]}]},
	{"at": "rke2.args.kube_apiserver[][]", "damage": "number", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "replace", "path": "/rke2/args/kube_apiserver/anonymous-auth", "value": ["false", "true", 7]}]},
	{"at": "rke2.args.kube_apiserver[][]", "damage": "object", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "replace", "path": "/rke2/args/kube_apiserver/anonymous-auth", "value": ["false", "true", {"name": "zz_unreadable"}]}]},
	{"at": "rke2.args.kube_controller_manager[]", "damage": "empty object", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "add", "path": "/rke2/args/kube_controller_manager/zz_unreadable", "value": {}}]},
	{"at": "rke2.args.kube_controller_manager[]", "damage": "in a list", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "replace", "path": "/rke2/args/kube_controller_manager/bind-address", "value": ["127.0.0.1"]}]},
	{"at": "rke2.args.kube_controller_manager[]", "damage": "in an object", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "replace", "path": "/rke2/args/kube_controller_manager/bind-address", "value": {"name": "127.0.0.1"}}]},
	{"at": "rke2.args.kube_controller_manager[]", "damage": "null", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "add", "path": "/rke2/args/kube_controller_manager/zz_unreadable", "value": null}]},
	{"at": "rke2.args.kube_controller_manager[]", "damage": "number", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "add", "path": "/rke2/args/kube_controller_manager/zz_unreadable", "value": 7}]},
	{"at": "rke2.args.kube_controller_manager[]", "damage": "object", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "add", "path": "/rke2/args/kube_controller_manager/zz_unreadable", "value": {"name": "zz_unreadable"}}]},
	{"at": "rke2.args.kube_scheduler[]", "damage": "empty object", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "add", "path": "/rke2/args/kube_scheduler/zz_unreadable", "value": {}}]},
	{"at": "rke2.args.kube_scheduler[]", "damage": "null", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "add", "path": "/rke2/args/kube_scheduler/zz_unreadable", "value": null}]},
	{"at": "rke2.args.kube_scheduler[]", "damage": "number", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "add", "path": "/rke2/args/kube_scheduler/zz_unreadable", "value": 7}]},
	{"at": "rke2.args.kube_scheduler[]", "damage": "object", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "add", "path": "/rke2/args/kube_scheduler/zz_unreadable", "value": {"name": "zz_unreadable"}}]},
	{"at": "rke2.args.kubelet[]", "damage": "empty object", "rule": "CNTR-R2-000110", "finding": "finding_r_cntr_r2_000110", "patch": [{"op": "add", "path": "/rke2/args/kubelet/zz_unreadable", "value": {}}]},
	{"at": "rke2.args.kubelet[]", "damage": "in a list", "rule": "CNTR-R2-000130", "finding": "finding_r_cntr_r2_000130", "patch": [{"op": "replace", "path": "/rke2/args/kubelet/anonymous-auth", "value": ["false"]}]},
	{"at": "rke2.args.kubelet[]", "damage": "in an object", "rule": "CNTR-R2-000130", "finding": "finding_r_cntr_r2_000130", "patch": [{"op": "replace", "path": "/rke2/args/kubelet/anonymous-auth", "value": {"name": "false"}}]},
	{"at": "rke2.args.kubelet[]", "damage": "null", "rule": "CNTR-R2-000110", "finding": "finding_r_cntr_r2_000110", "patch": [{"op": "add", "path": "/rke2/args/kubelet/zz_unreadable", "value": null}]},
	{"at": "rke2.args.kubelet[]", "damage": "number", "rule": "CNTR-R2-000110", "finding": "finding_r_cntr_r2_000110", "patch": [{"op": "add", "path": "/rke2/args/kubelet/zz_unreadable", "value": 7}]},
	{"at": "rke2.args.kubelet[]", "damage": "object", "rule": "CNTR-R2-000110", "finding": "finding_r_cntr_r2_000110", "patch": [{"op": "add", "path": "/rke2/args/kubelet/zz_unreadable", "value": {"name": "zz_unreadable"}}]},
	{"at": "rke2.audit_policy.rules[]", "damage": "blank", "rule": "CNTR-R2-000060", "finding": "finding_r_cntr_r2_000060", "patch": [{"op": "add", "path": "/rke2/audit_policy/rules/-", "value": ""}]},
	{"at": "rke2.audit_policy.rules[]", "damage": "empty object", "rule": "CNTR-R2-000060", "finding": "finding_r_cntr_r2_000060", "patch": [{"op": "add", "path": "/rke2/audit_policy/rules/-", "value": {}}]},
	{"at": "rke2.audit_policy.rules[]", "damage": "null", "rule": "CNTR-R2-000060", "finding": "finding_r_cntr_r2_000060", "patch": [{"op": "add", "path": "/rke2/audit_policy/rules/-", "value": null}]},
	{"at": "rke2.audit_policy.rules[]", "damage": "number", "rule": "CNTR-R2-000060", "finding": "finding_r_cntr_r2_000060", "patch": [{"op": "add", "path": "/rke2/audit_policy/rules/-", "value": 7}]},
	{"at": "rke2.audit_policy.rules[]", "damage": "text", "rule": "CNTR-R2-000060", "finding": "finding_r_cntr_r2_000060", "patch": [{"op": "add", "path": "/rke2/audit_policy/rules/-", "value": "unreadable"}]},
	{"at": "rke2.audit_policy.rules[].resources", "damage": "as an object", "rule": "CNTR-R2-000060", "finding": "finding_r_cntr_r2_000060", "patch": [{"op": "replace", "path": "/rke2/audit_policy/rules/0/resources", "value": {"0": {"group": "", "resources": ["secrets"]}}}]},
	{"at": "rke2.audit_policy.rules[].resources[]", "damage": "blank", "rule": "CNTR-R2-000060", "finding": "finding_r_cntr_r2_000060", "patch": [{"op": "add", "path": "/rke2/audit_policy/rules/0/resources/-", "value": ""}]},
	{"at": "rke2.audit_policy.rules[].resources[]", "damage": "empty object", "rule": "CNTR-R2-000060", "finding": "finding_r_cntr_r2_000060", "patch": [{"op": "add", "path": "/rke2/audit_policy/rules/0/resources/-", "value": {}}]},
	{"at": "rke2.audit_policy.rules[].resources[]", "damage": "null", "rule": "CNTR-R2-000060", "finding": "finding_r_cntr_r2_000060", "patch": [{"op": "add", "path": "/rke2/audit_policy/rules/0/resources/-", "value": null}]},
	{"at": "rke2.audit_policy.rules[].resources[]", "damage": "number", "rule": "CNTR-R2-000060", "finding": "finding_r_cntr_r2_000060", "patch": [{"op": "add", "path": "/rke2/audit_policy/rules/0/resources/-", "value": 7}]},
	{"at": "rke2.audit_policy.rules[].resources[]", "damage": "text", "rule": "CNTR-R2-000060", "finding": "finding_r_cntr_r2_000060", "patch": [{"op": "add", "path": "/rke2/audit_policy/rules/0/resources/-", "value": "unreadable"}]},
	{"at": "rke2.audit_policy.rules[].resources[].resources", "damage": "as an object", "rule": "CNTR-R2-000060", "finding": "finding_r_cntr_r2_000060", "patch": [{"op": "replace", "path": "/rke2/audit_policy/rules/0/resources/0/resources", "value": {"0": "secrets"}}]},
	{"at": "rke2.audit_policy.rules[].resources[].resources[]", "damage": "blank", "rule": "CNTR-R2-000060", "finding": "finding_r_cntr_r2_000060", "patch": [{"op": "add", "path": "/rke2/audit_policy/rules/0/resources/0/resources/-", "value": ""}]},
	{"at": "rke2.audit_policy.rules[].resources[].resources[]", "damage": "empty object", "rule": "CNTR-R2-000060", "finding": "finding_r_cntr_r2_000060", "patch": [{"op": "add", "path": "/rke2/audit_policy/rules/0/resources/0/resources/-", "value": {}}]},
	{"at": "rke2.audit_policy.rules[].resources[].resources[]", "damage": "null", "rule": "CNTR-R2-000060", "finding": "finding_r_cntr_r2_000060", "patch": [{"op": "add", "path": "/rke2/audit_policy/rules/0/resources/0/resources/-", "value": null}]},
	{"at": "rke2.audit_policy.rules[].resources[].resources[]", "damage": "number", "rule": "CNTR-R2-000060", "finding": "finding_r_cntr_r2_000060", "patch": [{"op": "add", "path": "/rke2/audit_policy/rules/0/resources/0/resources/-", "value": 7}]},
	{"at": "rke2.audit_policy.rules[].resources[].resources[]", "damage": "object", "rule": "CNTR-R2-000060", "finding": "finding_r_cntr_r2_000060", "patch": [{"op": "add", "path": "/rke2/audit_policy/rules/0/resources/0/resources/-", "value": {"name": "zz_unreadable"}}]},
	{"at": "rke2.config[]", "damage": "as an object", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "replace", "path": "/rke2/config/profile", "value": {"0": "cis"}}]},
	{"at": "rke2.config[]", "damage": "empty object", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "add", "path": "/rke2/config/zz_unreadable", "value": {}}]},
	{"at": "rke2.config[]", "damage": "in an object", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "replace", "path": "/rke2/config/pod-security-admission-config-file", "value": {"name": "/etc/rancher/rke2/rke2-pss.yaml"}}]},
	{"at": "rke2.config[]", "damage": "null", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "add", "path": "/rke2/config/zz_unreadable", "value": null}]},
	{"at": "rke2.config[]", "damage": "number", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "add", "path": "/rke2/config/zz_unreadable", "value": 7}]},
	{"at": "rke2.config[]", "damage": "object", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "add", "path": "/rke2/config/zz_unreadable", "value": {"name": "zz_unreadable"}}]},
	{"at": "rke2.config[][]", "damage": "blank", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "replace", "path": "/rke2/config/profile", "value": ["cis", ""]}]},
	{"at": "rke2.config[][]", "damage": "empty object", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "replace", "path": "/rke2/config/profile", "value": ["cis", {}]}]},
	{"at": "rke2.config[][]", "damage": "in a list", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "replace", "path": "/rke2/config/profile", "value": [["cis"]]}]},
	{"at": "rke2.config[][]", "damage": "in an object", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "replace", "path": "/rke2/config/profile", "value": [{"name": "cis"}]}]},
	{"at": "rke2.config[][]", "damage": "null", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "replace", "path": "/rke2/config/profile", "value": ["cis", null]}]},
	{"at": "rke2.config[][]", "damage": "number", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "replace", "path": "/rke2/config/profile", "value": ["cis", 7]}]},
	{"at": "rke2.config[][]", "damage": "object", "rule": "CNTR-R2-000010", "finding": "finding_r_cntr_r2_000010", "patch": [{"op": "replace", "path": "/rke2/config/profile", "value": ["cis", {"name": "zz_unreadable"}]}]},
	{"at": "rke2.files.root[].mode", "damage": "in a list", "rule": "CNTR-R2-000520", "finding": "finding_r_cntr_r2_000520", "patch": [{"op": "replace", "path": "/rke2/files/root/0/mode", "value": ["0700"]}]},
	{"at": "rke2.files.root[].mode", "damage": "in an object", "rule": "CNTR-R2-000520", "finding": "finding_r_cntr_r2_000520", "patch": [{"op": "replace", "path": "/rke2/files/root/0/mode", "value": {"name": "0700"}}]},
	{"at": "rke2.files.root[].mode", "damage": "null", "rule": "CNTR-R2-000520", "finding": "finding_r_cntr_r2_000520", "patch": [{"op": "replace", "path": "/rke2/files/root/0/mode", "value": null}]},
	{"at": "rke2.files.root[].mode", "damage": "number", "rule": "CNTR-R2-000520", "finding": "finding_r_cntr_r2_000520", "patch": [{"op": "replace", "path": "/rke2/files/root/0/mode", "value": 7}]},
	{"at": "rke2.files.root[].mode", "damage": "removed", "rule": "CNTR-R2-000520", "finding": "finding_r_cntr_r2_000520", "patch": [{"op": "remove", "path": "/rke2/files/root/0/mode"}]},
]

test_core_unreadable_evidence_is_open_1 if {
	every c in array.slice(_core_cases, 0, 15) {
		f := data.stig.rke2.core._judged(data.stig.rke2.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_2 if {
	every c in array.slice(_core_cases, 15, 30) {
		f := data.stig.rke2.core._judged(data.stig.rke2.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_3 if {
	every c in array.slice(_core_cases, 30, 45) {
		f := data.stig.rke2.core._judged(data.stig.rke2.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_4 if {
	every c in array.slice(_core_cases, 45, 60) {
		f := data.stig.rke2.core._judged(data.stig.rke2.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}

test_core_unreadable_evidence_is_open_5 if {
	every c in array.slice(_core_cases, 60, 75) {
		f := data.stig.rke2.core._judged(data.stig.rke2.core[c.finding]) with input as json.patch(_core_base, c.patch)
		f.stig_id == c.rule
		f.status == "Open"
	}
}
