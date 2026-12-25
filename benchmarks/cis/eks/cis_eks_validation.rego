# CIS Amazon EKS Benchmark v2.0.0
#
# All 47 recommendations of the benchmark (29 Automated, 18 Manual; every one is
# Level 1 — the benchmark's Level 2 profile is empty). IDs, titles, levels and
# Automated/Manual status are taken from the official CIS workbook; messages are
# our own words. The `controls` rule below is the full table.
#
# Query: POST /v1/data/cis_eks/main/compliance_report
#
# Fail-closed:
#   - Automated: each control evaluates raw evidence. When the evidence it needs
#     is absent the control emits "CIS EKS <id>: evidence missing — <field> not
#     collected" (never a pass).
#   - Manual: each control passes only on an explicit attestation
#     (input.cis_eks.attest.<key> == true).
#   - A boolean fact sent as another type (the strings "true" and "false" included) is
#     "CIS EKS <id>: evidence invalid — <path> is not a boolean (got <type>)" for each
#     control that reads it (see boolean_facts), never a pass.
#   Each control emits at most one message, so empty input yields exactly 47.
#
# Input contract — input.cis_eks.*
#
#   cluster                    — `aws eks describe-cluster` .cluster object (AWS field names)
#     logging.clusterLogging[]           {types[], enabled}               2.1.1
#     accessConfig.authenticationMode    API | API_AND_CONFIG_MAP | CONFIG_MAP   4.1.7, 5.5.1
#     resourcesVpcConfig.{endpointPublicAccess, endpointPrivateAccess, publicAccessCidrs[]}
#                                                                          5.4.1, 5.4.2
#   access_entries[]           — `aws eks list-access-entries` + `list-associated-access-policies`
#     {principalArn, accessPolicies[], kubernetesGroups[]}                4.1.7, 5.5.1
#   nodes[]                    — one object per worker node
#     name
#     kubeconfig_file      {exists, mode, owner, group}   (stat of the --kubeconfig file)   3.1.1, 3.1.2
#     kubelet_config_file  {exists, mode, owner, group}   (stat of the --config file)       3.1.3, 3.1.4
#     configz.kubeletconfig  — GET /api/v1/nodes/<node>/proxy/configz, verbatim             3.2.1–3.2.8
#   workloads[]                — `kubectl get deploy,sts,ds,job,cronjob,pod -A -o json` .items
#                                                       4.1.5, 4.1.6, 4.2.x, 4.4.1, 4.5.2, 5.2.1
#                                kind and spec...containers are required; fields Kubernetes leaves
#                                out (securityContext, labels, subjects) may be absent, not null
#   namespaces[]               — `kubectl get ns -o json` .items (labels used for PSA)       4.2.x
#   service_accounts[]         — `kubectl get sa -A -o json` .items                         4.1.6, 5.2.1
#   role_bindings[]            — `kubectl get rolebindings,clusterrolebindings -A -o json` .items  4.1.5
#   vpc_cni.addon              — `aws eks describe-addon --addon-name vpc-cni` .addon       4.3.1
#   vpc_cni.aws_node_args[]    — container args of the self-managed aws-node DaemonSet       4.3.1
#   ecr.repository_scanning_configurations[]
#                              — `aws ecr batch-get-repository-scanning-configuration`
#                                .scanningConfigurations for the repos EKS pulls from        5.1.1
#   attest.third_party_image_scanning  bool — alternative evidence for 5.1.1
#   attest.<key>               bool — attestations for the 18 Manual controls (see `manual_attestations`)
#
# Optional organisation settings (absent = strictest):
#   exempt_namespaces[]        — namespaces added to kube-system/kube-public/kube-node-lease
#                                as out of scope for the workload checks
#   token_mount_allowed[]      — "namespace/serviceaccount" pairs documented as needing a
#                                mounted API token (4.1.6)

# METADATA
# title: "CIS Amazon EKS Benchmark v2.0.0"
# custom:
#   class: security
#   framework: cis_eks
#   source: cis
#   domains: [kubernetes, cloud, aws]
#   coverage:
#     checks: 70
#     cited: 63
#     density: sized
#     basis: size
#     tested: true
#     entrypoint: compliance_report
#     guard: self
#     as_of: v2.5.0
package cis_eks.main

import rego.v1

default compliant := false

compliant if {
	count(violations) == 0
}

# ── Control table (from the CIS workbook) ────────────────────────────────────

controls := {
	"2.1.1": {"title": "EKS control plane logging must be turned on", "level": 1, "assessment": "Automated"},
	"3.1.1": {"title": "the kubeconfig file permissions must be set to 644 or more restrictive", "level": 1, "assessment": "Automated"},
	"3.1.2": {"title": "required value of the kubeconfig file ownership is root:root", "level": 1, "assessment": "Automated"},
	"3.1.3": {"title": "the kubelet configuration file must have permissions set to 644 or more restrictive", "level": 1, "assessment": "Automated"},
	"3.1.4": {"title": "required value of the kubelet configuration file ownership is root:root", "level": 1, "assessment": "Automated"},
	"3.2.1": {"title": "kubelet anonymous authentication must be turned off", "level": 1, "assessment": "Automated"},
	"3.2.2": {"title": "required value of kubelet authorization mode is Webhook", "level": 1, "assessment": "Automated"},
	"3.2.3": {"title": "the kubelet X.509 client CA file must be explicitly configured", "level": 1, "assessment": "Automated"},
	"3.2.4": {"title": "the kubelet read-only port must be turned off", "level": 1, "assessment": "Automated"},
	"3.2.5": {"title": "the kubelet iptables utility chains must be turned on", "level": 1, "assessment": "Automated"},
	"3.2.6": {"title": "required value of the kubelet event recording QPS is an appropriate value", "level": 1, "assessment": "Automated"},
	"3.2.7": {"title": "the kubelet client certificate rotation must be turned on", "level": 1, "assessment": "Automated"},
	"3.2.8": {"title": "serverTLSBootstrap and RotateKubeletServerCertificate must be turned on", "level": 1, "assessment": "Automated"},
	"4.1.1": {"title": "the cluster-admin role must be only used where required", "level": 1, "assessment": "Manual"},
	"4.1.2": {"title": "access to Secrets must be minimized and granted only where required", "level": 1, "assessment": "Manual"},
	"4.1.3": {"title": "wildcard use in Roles and ClusterRoles must be held to the smallest scope the platform allows", "level": 1, "assessment": "Manual"},
	"4.1.4": {"title": "access to create pods must be held to the smallest scope the platform allows", "level": 1, "assessment": "Manual"},
	"4.1.5": {"title": "default service accounts must be not actively used", "level": 1, "assessment": "Automated"},
	"4.1.6": {"title": "Service Account Tokens must be only mounted where necessary", "level": 1, "assessment": "Automated"},
	"4.1.7": {"title": "EKS cluster access by using access entries, policies, and scoped permissions must follow one approved pattern", "level": 1, "assessment": "Automated"},
	"4.1.8": {"title": "use of the Bind, Impersonate and Escalate permissions in the Kubernetes cluster must be limited", "level": 1, "assessment": "Manual"},
	"4.1.9": {"title": "access to create persistent volumes must be held to the smallest scope the platform allows", "level": 1, "assessment": "Manual"},
	"4.1.10": {"title": "access to the proxy sub-resource of nodes must be held to the smallest scope the platform allows", "level": 1, "assessment": "Manual"},
	"4.1.11": {"title": "access to webhook configuration objects must be held to the smallest scope the platform allows", "level": 1, "assessment": "Manual"},
	"4.1.12": {"title": "access to the service account token creation must be held to the smallest scope the platform allows", "level": 1, "assessment": "Manual"},
	"4.2.1": {"title": "admission of privileged containers must be held to the smallest scope the platform allows", "level": 1, "assessment": "Automated"},
	"4.2.2": {"title": "admission of containers wishing to share the host process ID namespace must be held to the smallest scope the platform allows", "level": 1, "assessment": "Automated"},
	"4.2.3": {"title": "admission of containers wishing to share the host IPC namespace must be held to the smallest scope the platform allows", "level": 1, "assessment": "Automated"},
	"4.2.4": {"title": "admission of containers wishing to share the host network namespace must be held to the smallest scope the platform allows", "level": 1, "assessment": "Automated"},
	"4.2.5": {"title": "admission of containers with allowPrivilegeEscalation must be held to the smallest scope the platform allows", "level": 1, "assessment": "Automated"},
	"4.3.1": {"title": "VPC CNI network policy support must be turned on", "level": 1, "assessment": "Automated"},
	"4.3.2": {"title": "required workloads must be covered by Kubernetes network policies", "level": 1, "assessment": "Manual"},
	"4.4.1": {"title": "exposing secrets as mounted files rather than environment variables is the approach this check requires", "level": 1, "assessment": "Automated"},
	"4.4.2": {"title": "external secret storage must be evaluated and the decision recorded", "level": 1, "assessment": "Manual"},
	"4.5.1": {"title": "administrative boundaries between resources using namespaces must exist", "level": 1, "assessment": "Manual"},
	"4.5.2": {"title": "default namespace must not be used", "level": 1, "assessment": "Automated"},
	"5.1.1": {"title": "checked condition — Image Vulnerability Scanning using Amazon ECR image scanning or a third party provider", "level": 1, "assessment": "Automated"},
	"5.1.2": {"title": "least-privilege access must be enforced for Amazon ECR repositories used by EKS workloads", "level": 1, "assessment": "Manual"},
	"5.1.3": {"title": "ECR access for EKS runtime identities to pull-only permissions must be restricted", "level": 1, "assessment": "Manual"},
	"5.1.4": {"title": "only approved container registries for images used by EKS workloads may be permitted", "level": 1, "assessment": "Manual"},
	"5.2.1": {"title": "using dedicated EKS Service Accounts is the approach this check requires", "level": 1, "assessment": "Automated"},
	"5.3.1": {"title": "customer managed KMS keys for EKS envelope encryption of Kubernetes secrets is required", "level": 1, "assessment": "Manual"},
	"5.4.1": {"title": "EKS control plane endpoint access with private access and public CIDR allowlists must be restricted", "level": 1, "assessment": "Automated"},
	"5.4.2": {"title": "private-only EKS control plane access and disable the public endpoint must be turned on", "level": 1, "assessment": "Automated"},
	"5.4.3": {"title": "clusters must be created with Private Nodes", "level": 1, "assessment": "Manual"},
	"5.4.4": {"title": "TLS certificates on EKS load balancer listeners for encrypted client connections is required", "level": 1, "assessment": "Manual"},
	"5.5.1": {"title": "EKS access entries to manage IAM principal access to Kubernetes is required", "level": 1, "assessment": "Automated"},
}

# ── Generic helpers ──────────────────────────────────────────────────────────

eks := object.get(input, "cis_eks", {})

# Parse a string of octal digits ("644", "0644", "0o644") to an integer; undefined for anything else.
# A file mode is read from a string only. A JSON number is not read: 644 prints as "644" and would be read as
# octal 644, while a collector that sends the stat mode as a number sends 420 for the same file.
octal(s) := n if {
	is_string(s)
	t := trim_prefix(lower(trim_space(s)), "0o")
	regex.match(`^[0-7]{1,4}$`, t)
	p := concat("", [substring("0000", 0, 4 - count(t)), t])
	ds := [to_number(substring(p, i, 1)) | some i in numbers.range(0, 3)]
	n := ((ds[0] * 512) + (ds[1] * 64)) + ((ds[2] * 8) + ds[3])
}

# true when mode grants nothing beyond max (both octal strings)
mode_within(mode, max) if bits.and(octal(mode), bits.and(bits.negate(octal(max)), 4095)) == 0

# true for a value that is a file mode, within a limit or not: a string of octal digits
mode_readable(m) if octal(m) >= 0

# true for a value that was sent and is not a file mode (a number, a boolean, a list, other text): evidence a
# check cannot read, never a pass. Undefined for a fact that was not sent or is null: the rules around it report
# those as before.
mode_unreadable(m) if {
	m != null
	not mode_readable(m)
}

joined(xs) := concat(", ", sort(xs))

nonempty_array(x) if {
	is_array(x)
	count(x) > 0
}

# ── Evidence collection ──────────────────────────────────────────────────────
# A field is "collected" only when it carries real evidence ({} and [] do not,
# except where noted).

nodes := eks.nodes if nonempty_array(eks.nodes)

workloads := eks.workloads if nonempty_array(eks.workloads)

collected contains "cluster.logging.clusterLogging" if is_array(eks.cluster.logging.clusterLogging)

collected contains "cluster.accessConfig.authenticationMode" if is_string(eks.cluster.accessConfig.authenticationMode)

collected contains "cluster.resourcesVpcConfig" if {
	is_boolean(eks.cluster.resourcesVpcConfig.endpointPublicAccess)
	is_boolean(eks.cluster.resourcesVpcConfig.endpointPrivateAccess)
}

# An empty list is evidence here: it means the cluster has no access entries.
collected contains "access_entries" if is_array(eks.access_entries)

collected contains "nodes[].kubeconfig_file" if {
	every n in nodes {
		is_object(n.kubeconfig_file)
		count(n.kubeconfig_file) > 0
	}
}

collected contains "nodes[].kubelet_config_file" if {
	every n in nodes {
		is_object(n.kubelet_config_file)
		count(n.kubelet_config_file) > 0
	}
}

collected contains "nodes[].configz.kubeletconfig" if {
	every n in nodes {
		is_object(n.configz.kubeletconfig)
		count(n.configz.kubeletconfig) > 0
	}
}

# A running EKS cluster always has kube-system pods, so an empty inventory is not evidence.
collected contains "workloads" if workloads

collected contains "namespaces" if nonempty_array(eks.namespaces)

collected contains "service_accounts" if nonempty_array(eks.service_accounts)

collected contains "role_bindings" if nonempty_array(eks.role_bindings)

collected contains "vpc_cni" if is_object(eks.vpc_cni.addon)

collected contains "vpc_cni" if is_array(eks.vpc_cni.aws_node_args)

collected contains "ecr.repository_scanning_configurations" if nonempty_array(eks.ecr.repository_scanning_configurations)

collected contains "ecr.repository_scanning_configurations" if eks.attest.third_party_image_scanning == true

# Evidence each Automated control needs.
requires := {
	"2.1.1": ["cluster.logging.clusterLogging"],
	"3.1.1": ["nodes[].kubeconfig_file"],
	"3.1.2": ["nodes[].kubeconfig_file"],
	"3.1.3": ["nodes[].kubelet_config_file"],
	"3.1.4": ["nodes[].kubelet_config_file"],
	"3.2.1": ["nodes[].configz.kubeletconfig"],
	"3.2.2": ["nodes[].configz.kubeletconfig"],
	"3.2.3": ["nodes[].configz.kubeletconfig"],
	"3.2.4": ["nodes[].configz.kubeletconfig"],
	"3.2.5": ["nodes[].configz.kubeletconfig"],
	"3.2.6": ["nodes[].configz.kubeletconfig"],
	"3.2.7": ["nodes[].configz.kubeletconfig"],
	"3.2.8": ["nodes[].configz.kubeletconfig"],
	"4.1.5": ["workloads", "role_bindings"],
	"4.1.6": ["workloads", "service_accounts"],
	"4.1.7": ["cluster.accessConfig.authenticationMode", "access_entries"],
	"4.2.1": ["namespaces", "workloads"],
	"4.2.2": ["namespaces", "workloads"],
	"4.2.3": ["namespaces", "workloads"],
	"4.2.4": ["namespaces", "workloads"],
	"4.2.5": ["namespaces", "workloads"],
	"4.3.1": ["vpc_cni"],
	"4.4.1": ["workloads"],
	"4.5.2": ["workloads"],
	"5.1.1": ["ecr.repository_scanning_configurations"],
	"5.2.1": ["workloads", "service_accounts"],
	"5.4.1": ["cluster.resourcesVpcConfig"],
	"5.4.2": ["cluster.resourcesVpcConfig"],
	"5.5.1": ["cluster.accessConfig.authenticationMode", "access_entries"],
}

missing_evidence(id) := [f | some f in requires[id]; not f in collected]

violations contains msg if {
	some id, _ in requires
	m := missing_evidence(id)
	count(m) > 0
	msg := sprintf("CIS EKS %s: evidence missing — %s not collected", [id, concat(", ", m)])
}

# Booleans the Automated controls read: [inventory, property, a control that reads it]. Kubernetes and AWS
# return them as JSON booleans; a string or a number in their place (the strings "true" and "false" included)
# is a collection error, so the control reports invalid evidence and its logic does not run on the value.
boolean_facts := [
	["cluster", "enabled", "2.1.1"],
	["nodes", "exists", "3.1.1"],
	["nodes", "exists", "3.1.2"],
	["nodes", "exists", "3.1.3"],
	["nodes", "exists", "3.1.4"],
	["workloads", "automountServiceAccountToken", "4.1.6"],
	["workloads", "privileged", "4.2.1"],
	["workloads", "hostPID", "4.2.2"],
	["workloads", "hostIPC", "4.2.3"],
	["workloads", "hostNetwork", "4.2.4"],
	["workloads", "allowPrivilegeEscalation", "4.2.5"],
	["service_accounts", "automountServiceAccountToken", "4.1.6"],
	["service_accounts", "automountServiceAccountToken", "5.2.1"],
	["ecr", "scanOnPush", "5.1.1"],
]

_fact_path(path) := concat("", [seg |
	some x in path
	seg := _fact_segment(x)
])

_fact_segment(x) := sprintf("[%d]", [x]) if is_number(x)

_fact_segment(x) := sprintf(".%s", [x]) if is_string(x)

_invalid_facts contains [id, msg] if {
	some [inventory, property, id] in boolean_facts
	walk(eks[inventory], [path, value])
	count(path) > 0
	path[count(path) - 1] == property
	not is_null(value)
	not is_boolean(value)
	msg := sprintf("%s%s is not a boolean (got %s)", [inventory, _fact_path(path), type_name(value)])
}

# Records the controls identify by name and read a pod spec from. A record without them cannot be scoped,
# matched or named in a finding (in Rego `not f(w.metadata.name) in S` is undefined, not true, when the
# field is absent, so the record would silently leave the check). Every control that reads the inventory
# reports such a record as invalid evidence instead.
_meta(obj) := m if {
	m := obj.metadata
	is_object(m)
} else := {}

_named(obj) if {
	n := object.get(_meta(obj), "name", null)
	is_string(n)
	trim_space(n) != ""
}

_record_problems contains ["workloads", sprintf("workloads[%d].metadata.name is missing or not a string", [i])] if {
	some i, w in workloads
	not _named(w)
}

_record_problems contains ["workloads", sprintf("workloads[%d] has no pod spec (spec, spec.template.spec or spec.jobTemplate.spec.template.spec)", [i])] if {
	some i, w in workloads
	not _has_pod_spec(w)
}

_record_problems contains ["namespaces", sprintf("namespaces[%d].metadata.name is missing or not a string", [i])] if {
	some i, ns in eks.namespaces
	not _named(ns)
}

_record_problems contains ["service_accounts", sprintf("service_accounts[%d].metadata.name is missing or not a string", [i])] if {
	some i, sa in eks.service_accounts
	not _named(sa)
}

# kind says where the pod spec is and which checks read it; namespace and serviceAccountName are compared by name.
# Every namespaced object kubectl prints carries its namespace. serviceAccountName may be absent (the namespace's
# default account is used); one that is sent must be a name.
_record_problems contains ["workloads", sprintf("workloads[%d].kind is missing or not a string", [i])] if {
	some i, w in workloads
	not _text(object.get(w, "kind", null))
}

_record_problems contains [inventory, sprintf("%s[%d].metadata.namespace is missing or not a name", [inventory, i])] if {
	some inventory in ["workloads", "service_accounts"]
	some i, obj in eks[inventory]
	not _text(object.get(_meta(obj), "namespace", null))
}

_record_problems contains ["workloads", sprintf("workloads[%d]: serviceAccountName is not a name", [i])] if {
	some i, w in workloads
	"serviceAccountName" in object.keys(pod_spec(w))
	not _text(pod_spec(w).serviceAccountName)
}

# A pod spec always has containers (a required field of PodSpec); without a readable list nothing is known about
# what the pod runs. The other fields are optional: absent means unset, but one that is sent must be readable.
_record_problems contains ["workloads", sprintf("workloads[%d]: the pod spec has no readable containers list", [i])] if {
	some i, w in workloads
	_has_pod_spec(w)
	not nonempty_array(object.get(pod_spec(w), "containers", null))
}

_record_problems contains ["workloads", sprintf("workloads[%d]: %s is not a list", [i, key])] if {
	some i, w in workloads
	some key in ["initContainers", "ephemeralContainers"]
	key in object.keys(pod_spec(w))
	not is_array(pod_spec(w)[key])
}

_record_problems contains ["workloads", sprintf("workloads[%d]: %s[%d] is not a container", [i, key, j])] if {
	some [i, key, j, c] in _container_rows
	not _filled(c)
}

_record_problems contains ["workloads", sprintf("workloads[%d]: %s[%d].securityContext is not an object", [i, key, j])] if {
	some [i, key, j, c] in _container_rows
	"securityContext" in object.keys(c)
	not is_object(c.securityContext)
}

_record_problems contains ["workloads", sprintf("workloads[%d]: %s[%d].%s is not a list of objects", [i, key, j, field])] if {
	some [i, key, j, c] in _container_rows
	some field in ["env", "envFrom"]
	field in object.keys(c)
	not _object_list(c[field])
}

_container_rows contains [i, key, j, c] if {
	some i, w in workloads
	some key in ["containers", "initContainers", "ephemeralContainers"]
	some j, c in pod_spec(w)[key]
}

_record_problems contains ["namespaces", sprintf("namespaces[%d].metadata.labels is not an object", [i])] if {
	some i, ns in eks.namespaces
	"labels" in object.keys(_meta(ns))
	not is_object(_meta(ns).labels)
}

_record_problems contains ["role_bindings", sprintf("role_bindings[%d].metadata.name is missing or not a string", [i])] if {
	some i, b in eks.role_bindings
	not _named(b)
}

# subjects is optional: a binding without it grants nobody
_record_problems contains ["role_bindings", sprintf("role_bindings[%d].subjects is not a list", [i])] if {
	some i, b in eks.role_bindings
	"subjects" in object.keys(b)
	not is_array(b.subjects)
}

_record_problems contains ["role_bindings", sprintf("role_bindings[%d].subjects[%d] is not an object", [i, j])] if {
	some i, b in eks.role_bindings
	some j, subject in b.subjects
	not is_object(subject)
}

_record_problems contains ["access_entries", sprintf("access_entries[%d].principalArn is missing or not a string", [i])] if {
	some i, e in eks.access_entries
	not _text(object.get(_object(e), "principalArn", null))
}

# what scopes an access entry must be readable: a policy row without a policy ARN, or a group that is not a name, could
# have been the policy or group that scopes it (or one that does not), so the entry cannot be judged by its other rows
_record_problems contains ["access_entries", sprintf("access_entries[%d].accessPolicies[%d] names no policy ARN", [i, j])] if {
	some i, e in eks.access_entries
	is_array(object.get(_object(e), "accessPolicies", null))
	some j, p in e.accessPolicies
	not _policy_arn(p)
}

# both lists are optional (an entry is scoped by either), but one that is sent must be a list: null or a text is not
# "no groups"
_record_problems contains ["access_entries", sprintf("access_entries[%d].%s is not a list (got %s)", [i, k, type_name(v)])] if {
	some i, e in eks.access_entries
	some k in ["accessPolicies", "kubernetesGroups"]
	k in object.keys(_object(e))
	v := e[k]
	not is_array(v)
}

_record_problems contains ["access_entries", sprintf("access_entries[%d].kubernetesGroups[%d] is not a group name", [i, j])] if {
	some i, e in eks.access_entries
	is_array(object.get(_object(e), "kubernetesGroups", null))
	some j, g in e.kubernetesGroups
	not _text(g)
}

_record_problems contains ["cluster.resourcesVpcConfig", sprintf("cluster.resourcesVpcConfig.publicAccessCidrs[%d] is not a CIDR", [i])] if {
	not eks.cluster.resourcesVpcConfig.endpointPublicAccess == false
	some i, c in eks.cluster.resourcesVpcConfig.publicAccessCidrs
	not _cidr(c)
}

_record_problems contains ["ecr.repository_scanning_configurations", sprintf("ecr.repository_scanning_configurations[%d] is not an object", [i])] if {
	not eks.attest.third_party_image_scanning == true
	some i, r in eks.ecr.repository_scanning_configurations
	not _filled(r)
}

_text(v) if {
	is_string(v)
	trim_space(v) != ""
}

_cidr(c) if _canonical_range(c)

_object(x) := x if is_object(x)

_object(x) := {} if not is_object(x)

_filled(x) if {
	is_object(x)
	count(x) > 0
}

_object_list(xs) if {
	is_array(xs)
	every x in xs {
		_filled(x)
	}
}

_record_problems contains ["role_bindings", sprintf("role_bindings[%d].subjects[%d].%s is missing or not a string", [i, j, key])] if {
	some i, b in eks.role_bindings
	some j, subject in b.subjects
	is_object(subject)
	some key in ["kind", "name"]
	not is_string(object.get(subject, key, null))
}

_record_problems contains ["role_bindings", sprintf("role_bindings[%d].subjects[%d].kind is not User, Group or ServiceAccount", [i, j])] if {
	some i, b in eks.role_bindings
	some j, subject in b.subjects
	is_string(subject.kind)
	not subject.kind in {"User", "Group", "ServiceAccount"}
}

_has_pod_spec(w) if is_object(pod_spec(w))

_invalid_facts contains [id, msg] if {
	some [inventory, msg] in _record_problems
	some id, fields in requires
	inventory in fields
}

# File modes the controls read: 3.1.1 the kubeconfig file's (a file the kubelet does not use, exists: false, is out
# of scope) and 3.1.3 the kubelet config file's. A mode that was sent and is not a string of octal digits (a number,
# a boolean, a list, other text, "") is invalid evidence: the control reports it and its logic does not run on it.
_invalid_facts contains [id, msg] if {
	some i, n in nodes
	not file_absent(n.kubeconfig_file)
	v := n.kubeconfig_file.mode
	mode_unreadable(v)
	id := "3.1.1"
	msg := sprintf("nodes[%d].kubeconfig_file.mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [i, type_name(v), json.marshal(v)])
}

_invalid_facts contains [id, msg] if {
	some i, n in nodes
	v := n.kubelet_config_file.mode
	mode_unreadable(v)
	id := "3.1.3"
	msg := sprintf("nodes[%d].kubelet_config_file.mode cannot be read as a file mode (got %s %s): send a string of octal digits such as \"0644\"; a JSON number is not read as octal", [i, type_name(v), json.marshal(v)])
}

invalid_evidence(id) := sort([msg | some [i, msg] in _invalid_facts; i == id])

violations contains msg if {
	some id, _ in requires
	count(missing_evidence(id)) == 0
	bad := invalid_evidence(id)
	count(bad) > 0
	msg := sprintf("CIS EKS %s: evidence invalid — %s", [id, concat(", ", bad)])
}

# A control's logic runs only when all its evidence is present and well typed, so the evidence-missing
# message, the evidence-invalid message and the finding are mutually exclusive.
evaluated(id) if {
	requires[id]
	count(missing_evidence(id)) == 0
	count(invalid_evidence(id)) == 0
}

# ── Manual controls: attestation ─────────────────────────────────────────────

manual_attestations := {
	"4.1.1": "cluster_admin_usage_reviewed",
	"4.1.2": "secrets_access_reviewed",
	"4.1.3": "wildcard_use_reviewed",
	"4.1.4": "pod_create_access_reviewed",
	"4.1.8": "bind_impersonate_escalate_reviewed",
	"4.1.9": "pv_create_access_reviewed",
	"4.1.10": "node_proxy_access_reviewed",
	"4.1.11": "webhook_config_access_reviewed",
	"4.1.12": "sa_token_creation_reviewed",
	"4.3.2": "network_policy_coverage_reviewed",
	"4.4.2": "external_secret_storage_reviewed",
	"4.5.1": "namespace_boundaries_reviewed",
	"5.1.2": "ecr_least_privilege_reviewed",
	"5.1.3": "ecr_pull_only_reviewed",
	"5.1.4": "approved_registries_enforced",
	"5.3.1": "secrets_cmk_envelope_encryption",
	"5.4.3": "private_nodes",
	"5.4.4": "lb_tls_listeners",
}

attested(key) if eks.attest[key] == true

violations contains msg if {
	some id, key in manual_attestations
	not attested(key)
	msg := sprintf("CIS EKS %s: manual review not attested (set input.cis_eks.attest.%s after review)", [id, key])
}

# ── 2.1 Logging ──────────────────────────────────────────────────────────────

required_log_types := {"api", "audit", "authenticator", "controllerManager", "scheduler"}

enabled_log_types contains t if {
	some e in eks.cluster.logging.clusterLogging
	e.enabled == true
	some t in e.types
}

violations contains msg if {
	evaluated("2.1.1")
	off := required_log_types - enabled_log_types
	count(off) > 0
	msg := sprintf("CIS EKS 2.1.1: control plane log types not enabled: %s", [joined(off)])
}

# ── 3.1 Worker node configuration files ──────────────────────────────────────

node_name(n) := sprintf("%v", [object.get(n, "name", "<unnamed>")])

file_absent(f) if f.exists == false

file_mode_ok(f) if mode_within(f.mode, "644")

file_owner_ok(f) if {
	f.owner == "root"
	f.group == "root"
}

# 3.1.1/3.1.2: a kubeconfig file the kubelet does not use (exists: false) is out of scope.
violations contains msg if {
	evaluated("3.1.1")
	bad := [node_name(n) | some n in nodes; not file_absent(n.kubeconfig_file); not file_mode_ok(n.kubeconfig_file)]
	count(bad) > 0
	msg := sprintf("CIS EKS 3.1.1: kubelet kubeconfig file mode is looser than 644 on nodes: %s", [joined(bad)])
}

violations contains msg if {
	evaluated("3.1.2")
	bad := [node_name(n) | some n in nodes; not file_absent(n.kubeconfig_file); not file_owner_ok(n.kubeconfig_file)]
	count(bad) > 0
	msg := sprintf("CIS EKS 3.1.2: kubelet kubeconfig file is not owned by root:root on nodes: %s", [joined(bad)])
}

violations contains msg if {
	evaluated("3.1.3")
	bad := [node_name(n) | some n in nodes; not file_mode_ok(n.kubelet_config_file)]
	count(bad) > 0
	msg := sprintf("CIS EKS 3.1.3: kubelet config file is missing or its mode is looser than 644 on nodes: %s", [joined(bad)])
}

violations contains msg if {
	evaluated("3.1.4")
	bad := [node_name(n) | some n in nodes; not file_owner_ok(n.kubelet_config_file)]
	count(bad) > 0
	msg := sprintf("CIS EKS 3.1.4: kubelet config file is missing or not owned by root:root on nodes: %s", [joined(bad)])
}

# ── 3.2 Kubelet (effective config from configz) ──────────────────────────────

kc(n) := n.configz.kubeletconfig

kubelet_ok("3.2.1", n) if kc(n).authentication.anonymous.enabled == false

kubelet_ok("3.2.2", n) if kc(n).authorization.mode == "Webhook"

kubelet_ok("3.2.3", n) if {
	f := kc(n).authentication.x509.clientCAFile
	is_string(f)
	trim_space(f) != ""
}

# Documented exception: configz omits zero-valued fields, so an absent
# readOnlyPort in a collected configz means 0 (disabled), as the benchmark notes.
kubelet_ok("3.2.4", n) if not "readOnlyPort" in object.keys(kc(n))

kubelet_ok("3.2.4", n) if kc(n).readOnlyPort == 0

kubelet_ok("3.2.5", n) if kc(n).makeIPTablesUtilChains == true

# 0 means no limit on event creation; any positive rate limit is accepted.
kubelet_ok("3.2.6", n) if {
	q := kc(n).eventRecordQPS
	is_number(q)
	q > 0
}

kubelet_ok("3.2.7", n) if kc(n).rotateCertificates == true

kubelet_ok("3.2.8", n) if {
	kc(n).serverTLSBootstrap == true
	kc(n).featureGates.RotateKubeletServerCertificate == true
}

kubelet_finding := {
	"3.2.1": "kubelet anonymous authentication is not disabled",
	"3.2.2": "kubelet authorization mode is not Webhook",
	"3.2.3": "kubelet X.509 client CA file is not configured",
	"3.2.4": "kubelet read-only port is enabled",
	"3.2.5": "kubelet makeIPTablesUtilChains is not true",
	"3.2.6": "kubelet eventRecordQPS is missing or 0 (unlimited)",
	"3.2.7": "kubelet client certificate rotation is not enabled",
	"3.2.8": "kubelet serverTLSBootstrap and RotateKubeletServerCertificate are not both true",
}

violations contains msg if {
	some id, text in kubelet_finding
	evaluated(id)
	bad := [node_name(n) | some n in nodes; not kubelet_ok(id, n)]
	count(bad) > 0
	msg := sprintf("CIS EKS %s: %s on nodes: %s", [id, text, joined(bad)])
}

# ── 4 Workload helpers ───────────────────────────────────────────────────────

exempt_namespaces := {"kube-system", "kube-public", "kube-node-lease"} | {ns | some ns in object.get(eks, "exempt_namespaces", [])}

ns_of(obj) := object.get(_meta(obj), "namespace", "default")

kind_of(w) := object.get(w, "kind", "")

wid(w) := sprintf("%s/%s/%s", [ns_of(w), kind_of(w), object.get(_meta(w), "name", "<unnamed>")])

pod_spec(w) := s if {
	kind_of(w) == "CronJob"
	s := w.spec.jobTemplate.spec.template.spec
} else := s if {
	kind_of(w) == "Pod"
	s := w.spec
} else := s if {
	s := w.spec.template.spec
}

sa_name(w) := object.get(pod_spec(w), "serviceAccountName", "default")

scoped_workloads := [w | some w in workloads; not ns_of(w) in exempt_namespaces]

scoped_pods := [w | some w in scoped_workloads; kind_of(w) == "Pod"]

all_containers(s) := array.concat(
	array.concat(object.get(s, "containers", []), object.get(s, "initContainers", [])),
	object.get(s, "ephemeralContainers", []),
)

default_sa_users := [wid(w) | some w in scoped_workloads; sa_name(w) == "default"]

# ── 4.1 RBAC and service accounts ────────────────────────────────────────────

default_sa_bindings contains sprintf("%s/%s", [kind_of(b), object.get(_meta(b), "name", "<unnamed>")]) if {
	some b in eks.role_bindings
	some s in object.get(b, "subjects", [])
	s.kind == "ServiceAccount"
	s.name == "default"
	not object.get(s, "namespace", ns_of(b)) in exempt_namespaces
}

violations contains msg if {
	evaluated("4.1.5")
	offenders := array.concat(default_sa_users, [sprintf("binding %s", [b]) | some b in default_sa_bindings])
	count(offenders) > 0
	msg := sprintf("CIS EKS 4.1.5: default service accounts are in use: %s", [joined(offenders)])
}

sa_automount_false(ns, name) if {
	some sa in eks.service_accounts
	ns_of(sa) == ns
	sa.metadata.name == name
	sa.automountServiceAccountToken == false
}

# Pod setting wins; otherwise the ServiceAccount setting; otherwise Kubernetes mounts the token.
token_mounted(w) if pod_spec(w).automountServiceAccountToken == true

token_mounted(w) if {
	object.get(pod_spec(w), "automountServiceAccountToken", null) == null
	not sa_automount_false(ns_of(w), sa_name(w))
}

token_mount_allowed(w) if sprintf("%s/%s", [ns_of(w), sa_name(w)]) in object.get(eks, "token_mount_allowed", [])

violations contains msg if {
	evaluated("4.1.6")
	bad := [wid(w) | some w in scoped_workloads; token_mounted(w); not token_mount_allowed(w)]
	count(bad) > 0
	msg := sprintf("CIS EKS 4.1.6: service account tokens are mounted without a documented need: %s", [joined(bad)])
}

access_entry_modes := {"API", "API_AND_CONFIG_MAP"}

access_entries_enabled if eks.cluster.accessConfig.authenticationMode in access_entry_modes

entry_scoped(e) if {
	is_array(e.accessPolicies)
	some p in e.accessPolicies
	_policy_arn(p)
}

entry_scoped(e) if {
	is_array(e.kubernetesGroups)
	some name in e.kubernetesGroups
	_text(name)
}

# list-associated-access-policies returns {policyArn, accessScope, ...}; the ARN alone is read as well
_policy_arn(p) if startswith(p.policyArn, "arn:")

_policy_arn(p) if startswith(p, "arn:")

violations contains "CIS EKS 4.1.7: cluster authentication mode is CONFIG_MAP only; access entries are not available" if {
	evaluated("4.1.7")
	not access_entries_enabled
}

violations contains "CIS EKS 4.1.7: no EKS access entries are defined" if {
	evaluated("4.1.7")
	access_entries_enabled
	count(eks.access_entries) == 0
}

violations contains msg if {
	evaluated("4.1.7")
	access_entries_enabled
	bad := [sprintf("%v", [object.get(e, "principalArn", "<unknown>")]) | some e in eks.access_entries; not entry_scoped(e)]
	count(bad) > 0
	msg := sprintf("CIS EKS 4.1.7: access entries have no access policy or Kubernetes group: %s", [joined(bad)])
}

# ── 4.2 Pod Security Standards ───────────────────────────────────────────────

psa_enforce(ns) := object.get(object.get(_meta(ns), "labels", {}), "pod-security.kubernetes.io/enforce", "")

ns_name(ns) := object.get(_meta(ns), "name", "<unnamed>")

scoped_namespaces := [ns | some ns in eks.namespaces; not ns_name(ns) in exempt_namespaces]

weak_psa(levels) := [sprintf("namespace %v", [ns_name(ns)]) | some ns in scoped_namespaces; not psa_enforce(ns) in levels]

baseline_levels := {"baseline", "restricted"}

privileged_container(s) if {
	some c in all_containers(s)
	c.securityContext.privileged == true
}

escalation_allowed(s) if {
	some c in all_containers(s)
	not object.get(object.get(c, "securityContext", {}), "allowPrivilegeEscalation", true) == false
}

pod_breaks("4.2.1", s) if privileged_container(s)

pod_breaks("4.2.2", s) if s.hostPID == true

pod_breaks("4.2.3", s) if s.hostIPC == true

pod_breaks("4.2.4", s) if s.hostNetwork == true

pod_breaks("4.2.5", s) if escalation_allowed(s)

psa_finding := {
	"4.2.1": "privileged containers",
	"4.2.2": "host PID sharing",
	"4.2.3": "host IPC sharing",
	"4.2.4": "host network sharing",
	"4.2.5": "allowPrivilegeEscalation",
}

psa_levels(id) := {"restricted"} if id == "4.2.5"

psa_levels(id) := baseline_levels if id != "4.2.5"

violations contains msg if {
	some id, text in psa_finding
	evaluated(id)
	offenders := array.concat(weak_psa(psa_levels(id)), [wid(p) | some p in scoped_pods; pod_breaks(id, p.spec)])
	count(offenders) > 0
	msg := sprintf("CIS EKS %s: admission of %s is not blocked (PSA enforce level too weak, or running pods use it): %s", [id, text, joined(offenders)])
}

# ── 4.3 VPC CNI ──────────────────────────────────────────────────────────────

addon_network_policy_on if {
	a := eks.vpc_cni.addon
	a.status == "ACTIVE"
	is_string(a.configurationValues)
	json.is_valid(a.configurationValues)
	cfg := json.unmarshal(a.configurationValues)
	is_object(cfg)
	cfg.enableNetworkPolicy in {true, "true"}
}

# Go flags: a bare flag is true, strconv.ParseBool reads the value, and the last one wins. Every time the flag is given it
# must say true.
self_managed_network_policy_on if {
	values := {v |
		some arg in eks.vpc_cni.aws_node_args
		regex.match(`^--?enable-network-policy(=|$)`, arg)
		v := trim_left(arg, "-")
	}
	count(values) > 0
	every v in values {
		v in _network_policy_true
	}
}

_network_policy_true := {"enable-network-policy"} | {sprintf("enable-network-policy=%s", [v]) | some v in ["1", "t", "T", "TRUE", "true", "True"]}

violations contains "CIS EKS 4.3.1: VPC CNI network policy support is not enabled" if {
	evaluated("4.3.1")
	not addon_network_policy_on
	not self_managed_network_policy_on
}

# ── 4.4 Secrets management ───────────────────────────────────────────────────

secret_in_env(s) if {
	some c in all_containers(s)
	some e in object.get(c, "env", [])
	e.valueFrom.secretKeyRef
}

secret_in_env(s) if {
	some c in all_containers(s)
	some e in object.get(c, "envFrom", [])
	e.secretRef
}

violations contains msg if {
	evaluated("4.4.1")
	bad := [wid(w) | some w in scoped_workloads; secret_in_env(pod_spec(w))]
	count(bad) > 0
	msg := sprintf("CIS EKS 4.4.1: workloads read secrets from environment variables: %s", [joined(bad)])
}

# ── 4.5 General policies ─────────────────────────────────────────────────────

violations contains msg if {
	evaluated("4.5.2")
	bad := [wid(w) | some w in workloads; ns_of(w) == "default"]
	count(bad) > 0
	msg := sprintf("CIS EKS 4.5.2: workloads run in the default namespace: %s", [joined(bad)])
}

# ── 5.1 Image registry and scanning ──────────────────────────────────────────

repo_scanned(r) if r.scanOnPush == true

repo_scanned(r) if r.scanFrequency in {"SCAN_ON_PUSH", "CONTINUOUS_SCAN"}

violations contains msg if {
	evaluated("5.1.1")
	not eks.attest.third_party_image_scanning == true
	bad := [sprintf("%v", [object.get(r, "repositoryName", "<unknown>")]) | some r in eks.ecr.repository_scanning_configurations; not repo_scanned(r)]
	count(bad) > 0
	msg := sprintf("CIS EKS 5.1.1: ECR repositories are not scanned on push or continuously: %s", [joined(bad)])
}

# ── 5.2 IAM ──────────────────────────────────────────────────────────────────

default_sa_automounting := [sprintf("serviceaccount %s/default", [ns_of(sa)]) |
	some sa in eks.service_accounts
	sa.metadata.name == "default"
	not ns_of(sa) in exempt_namespaces
	not sa.automountServiceAccountToken == false
]

violations contains msg if {
	evaluated("5.2.1")
	offenders := array.concat(default_sa_users, default_sa_automounting)
	count(offenders) > 0
	msg := sprintf("CIS EKS 5.2.1: workloads do not use dedicated service accounts: %s", [joined(offenders)])
}

# ── 5.4 Cluster networking ───────────────────────────────────────────────────

vpc := eks.cluster.resourcesVpcConfig

# The ranges together hold every IPv4 or every IPv6 address: the parsed prefix decides, not the text, so "0.0.0.0/00" and
# the two halves "0.0.0.0/1" and "128.0.0.0/1" are as open as "0.0.0.0/0".
# Each family is merged by itself: net.cidr_merge reads an IPv4 address as ::ffff:a.b.c.d, so beside an IPv6 range that
# holds those addresses ("::/1") "0.0.0.0/0" would be absorbed and lost.
_whole_space(ranges) if {
	some ipv6 in [true, false]
	family := [r | some r in ranges; _mergeable(r); contains(r, ":") == ipv6]
	some merged in net.cidr_merge(family)
	endswith(merged, "/0")
}

# every IPv4 address, written as IPv6
_whole_space(ranges) if {
	some r in ranges
	regex.match(`(?i)^[0:]+ffff:(0{1,4}:0{1,4}|0\.0\.0\.0|:)/0*9[0-6]$`, r)
}

# net.cidr_merge of OPA 1.10 panics on IPv4-mapped IPv6 ranges: none of the reserved ranges below ::/80 is handed to it
_mergeable(r) if {
	net.cidr_is_valid(r)
	not regex.match(`^[0:]*:.*/0*([89][0-9]|1[0-9][0-9])$`, r)
}

# one range, written one way: no leading zero in the prefix length, and no IPv4 range dressed as IPv6
_canonical_range(r) if {
	is_string(r)
	net.cidr_is_valid(r)
	regex.match(`/(0|[1-9][0-9]*)$`, r)
	not regex.match(`(?i)^[0:]+ffff[:/]`, r)
}

# a range, or one address without a prefix length ("0.0.0.0" and "::" are no address anybody has: they mean "any")
_canonical_address(r) if _canonical_range(r)

_canonical_address(r) if {
	is_string(r)
	not contains(r, "/")
	not r in {"0.0.0.0", "::"}
	some suffix in ["/32", "/128"]
	_canonical_range(concat("", [r, suffix]))
}

public_access_restricted if vpc.endpointPublicAccess == false

public_access_restricted if {
	vpc.endpointPublicAccess == true
	nonempty_array(vpc.publicAccessCidrs)
	not _whole_space(vpc.publicAccessCidrs)
}

violations contains "CIS EKS 5.4.1: control plane endpoint is not private-enabled with a restricted public CIDR allowlist" if {
	evaluated("5.4.1")
	not public_access_ok_541
}

public_access_ok_541 if {
	vpc.endpointPrivateAccess == true
	public_access_restricted
}

violations contains "CIS EKS 5.4.2: control plane endpoint is not private-only (public endpoint enabled or private endpoint disabled)" if {
	evaluated("5.4.2")
	not private_only
}

private_only if {
	vpc.endpointPrivateAccess == true
	vpc.endpointPublicAccess == false
}

# ── 5.5 Authentication and authorization ─────────────────────────────────────

violations contains "CIS EKS 5.5.1: IAM principal access is not managed through EKS access entries" if {
	evaluated("5.5.1")
	not access_entries_in_use
}

access_entries_in_use if {
	access_entries_enabled
	count(eks.access_entries) > 0
}

# ── Section rollup ───────────────────────────────────────────────────────────

section_violations(prefix) := [v | some v in violations; startswith(v, prefix)]

section_summary := {
	"2": count(section_violations("CIS EKS 2.")),
	"3": count(section_violations("CIS EKS 3.")),
	"4": count(section_violations("CIS EKS 4.")),
	"5": count(section_violations("CIS EKS 5.")),
}

# ── Compliance Report ────────────────────────────────────────────────────────

compliance_report := {
	"framework": "CIS Amazon EKS Benchmark",
	"version": "v2.0.0",
	"compliant": compliant,
	"total_controls": count(controls),
	"passed_controls": count(controls) - count(failed_control_ids),
	"failed_controls": count(failed_control_ids),
	"compliance_percentage": _pct,
	"violations": _report_violations,
	"violation_count": count(violations),
	"section_summary": section_summary,
}

# distinct failing controls, parsed from "CIS EKS <id>: ..." (each control emits at most one message)
failed_control_ids := {id |
	some v in violations
	m := regex.find_all_string_submatch_n(`^CIS EKS ([0-9.]+):`, v, 1)
	count(m) > 0
	id := m[0][1]
	controls[id]
}

_pct := round(((count(controls) - count(failed_control_ids)) * 100) / count(controls)) if count(controls) > 0

default _pct := 0

default _facts_supplied := false

_facts_supplied if count(object.keys(input)) > 0

# FAIL-CLOSED gate (see benchmarks/cis/network_devices/pfsense/cis_pfsense_main.rego): with no facts at all the
# report says so explicitly, so an empty assessment can never read as a result.
_no_facts_msg := sprintf(
	"FAIL-CLOSED: no facts supplied for %s — the assessment could not be evaluated. This is NOT a passing result; check that fact collection ran and produced input.",
	["cis_eks"],
)

_report_violations := array.concat(sort([v | some v in violations]), [_no_facts_msg]) if not _facts_supplied

_report_violations := sort([v | some v in violations]) if _facts_supplied
