# METADATA
# title: "Kubernetes Admission Control — Security and Operations Policy"
# custom:
#   class: enforcement
#   framework: enforcement_kubernetes
#   source: aac
#   domains: [kubernetes]
#   coverage:
#     checks: 56
#     cited: 26
#     density: gate
#     basis: role
#     tested: true
#     entrypoint: compliance_report
#     guard: n/a
#     as_of: v2.8.0
package kubernetes.admission

# Kubernetes Admission Control — Security and Operations Policy
#
# OPA Gatekeeper-compatible admission policies for Kubernetes workloads.
# These policies can be deployed as:
#   - OPA Gatekeeper ConstraintTemplate + Constraint pairs
#   - Kyverno ClusterPolicy (translated)
#   - Validating Admission Webhook backed by this OPA policy
#
# Key controls:
#   - Resource limits and requests required on all containers
#   - Approved image registries only
#   - No 'latest' image tags in non-dev namespaces
#   - Required workload labels (app, version, team)
#   - No privileged containers or host namespace sharing
#   - Read-only root filesystem (or explicit opt-out)
#   - Liveness/readiness probes on Deployments
#   - No default service account with auto-mount
#   - PodDisruptionBudget required for HA workloads
#   - No NodePort services in production
#   - Egress NetworkPolicy required per namespace
#
# OPA endpoint: POST http://localhost:8181/v1/data/kubernetes/admission
# Input: Kubernetes admission review request (AdmissionReview v1)
#   request.kind.kind, request.object   required (a DELETE carries no object)
#   request.namespace                   a missing one is judged as a production namespace
#   request.operation                   "DELETE" is the only value with a meaning here
#   policy.production_namespaces, policy.approved_registries, policy.require_image_digest   optional
#
# Every kind of the built-in API that carries a pod spec is judged by every workload rule: Pod, the controllers, Job,
# CronJob (whose pod spec is one level deeper) and PodTemplate. Init and ephemeral containers are judged like the
# main ones, except that an ephemeral container has no resources and no probes: the API does not allow them there.
# A custom resource that embeds a pod spec is not judged; the Pods its controller creates are.
#
# The report counts the rules of control_catalog: total = passed + failed + not applicable. A rule is not applicable
# when it does not cover the kind or the namespace of the request.

import rego.v1

default allow := false

allow if count(deny) == 0

# Expose violations as 'deny' for webhook compatibility and 'violations' for reporting
# DELETE requests carry no object to judge, so they are never denied by object checks
deny contains msg if {
	not is_delete
	some msg in violations
}

# The review as an object. With no input document at all, or an input that is not an object, object.get on
# `input` is undefined or an error and the whole report used to go undefined (the product then drops the
# row). It now reads as an empty review: the request is not evaluable, which is a reported violation.
default _input := {}

_input := input if is_object(input)

default compliant := false

# the same findings as `allow`: a DELETE, whose object is not judged, is compliant and has no failed control
compliant if count(deny) == 0

# =============================================================================
# NAMESPACE CLASSIFICATION
# =============================================================================

production_namespaces := object.get(_input, ["policy", "production_namespaces"], {"default", "kube-system"})

system_namespaces := {"kube-system", "kube-public", "kube-node-lease"}

is_production_namespace(ns) if ns in production_namespaces

is_production_namespace(ns) if {
	not startswith(ns, "dev-")
	not startswith(ns, "test-")
	not startswith(ns, "sandbox-")
	ns != "staging"
}

is_dev_namespace(ns) if startswith(ns, "dev-")
is_dev_namespace(ns) if startswith(ns, "test-")
is_dev_namespace(ns) if startswith(ns, "sandbox-")
is_dev_namespace(ns) if ns == "staging"

namespace := object.get(_input, ["request", "namespace"], "default")
resource_kind := object.get(_input, ["request", "kind", "kind"], "")

# request.object that is not an object (a string, a list) reads as empty: object.get on it would be an
# error and take the report with it. request_evaluable reports it.
default resource_object := {}

resource_object := obj if {
	obj := object.get(_input, ["request", "object"], {})
	is_object(obj)
}

resource_name := object.get(resource_object, ["metadata", "name"], "unnamed")

# =============================================================================
# RESOURCE LIMITS AND REQUESTS
# =============================================================================

# Every kind that carries a pod template (ReplicaSet / ReplicationController included)
workload_kinds := {"Pod", "Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "ReplicationController", "Job", "CronJob", "PodTemplate"}

pod_spec := resource_object.spec if {
	resource_kind == "Pod"
}

pod_spec := resource_object.spec.template.spec if {
	resource_kind in {"Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "ReplicationController", "Job"}
}

pod_spec := resource_object.template.spec if {
	resource_kind == "PodTemplate"
}

# The containers that can state resources (an ephemeral container cannot)
_sized_containers := array.concat(_container_list("containers"), _container_list("initContainers"))

# Main, init and ephemeral containers are all subject to the security checks
all_containers := array.concat(
	array.concat(_container_list("containers"), _container_list("initContainers")),
	_container_list("ephemeralContainers"),
)

# A container list as the pod spec states it; missing, null or anything that is not a list reads as empty
# here (array.concat on it would be an error) and the readable-workload rule below reports it.
_container_list(field) := list if {
	list := object.get(pod_spec, field, null)
	is_array(list)
} else := []

# A name for messages. A finding must never disappear because the object it names has no name.
_name(o) := n if {
	n := o.name
	is_string(n)
} else := "<unnamed>"

# A switch that must stay off is off only as the boolean false or when unset (null is unset to the API
# server): true, and also "true", "false" and numbers, turn the finding on.
_on(value) if {
	not is_null(value)
	value != false
}

_nonempty_string(v) if {
	is_string(v)
	trim_space(v) != ""
}

# A resource quantity is a non-empty string ("500m", "1Gi") or a number; null, false and "" are no limit.
_quantity(v) if _nonempty_string(v)

_quantity(v) if is_number(v)

# A workload must carry something to judge: a pod spec whose containers are a non-empty list of objects,
# and init / ephemeral container lists that are lists of objects when they are set. The API server
# rejects anything else, so this never denies a real workload; it denies a review this policy cannot read.
violations contains sprintf("AdmissionReview: %s '%s' has no pod spec with a non-empty containers list of objects — request cannot be evaluated", [resource_kind, resource_name]) if {
	resource_kind in workload_kinds
	request_evaluable
	not is_delete
	not _containers_readable
}

_containers_readable if {
	main := object.get(pod_spec, "containers", null)
	is_array(main)
	count(main) > 0
	every field in ["containers", "initContainers", "ephemeralContainers"] {
		list := object.get(pod_spec, field, [])
		_list_of_objects(list)
	}
}

_list_of_objects(list) if is_null(list)

_list_of_objects(list) if {
	is_array(list)
	every c in list {
		is_object(c)
	}
}

# Fail closed on a request that carries nothing to judge (DELETE legitimately has no object)
is_delete if input.request.operation == "DELETE"

request_evaluable if is_delete

# kind.kind is the resource kind's name: a string, and not a blank one (a blank kind matches no rule, so the
# request used to be admitted with nothing judged).
request_evaluable if {
	is_string(input.request.kind.kind)
	trim_space(input.request.kind.kind) != ""
	is_object(input.request.object)
	count(input.request.object) > 0
}

violations contains "AdmissionReview: request.kind.kind / request.object missing or empty — request cannot be evaluated" if {
	not request_evaluable
}

# Annotation opt-outs apply only when explicitly set to "true"
annotation_true(name) if {
	lower(resource_object.metadata.annotations[name]) == "true"
}

pod_spec := resource_object.spec.jobTemplate.spec.template.spec if {
	resource_kind == "CronJob"
}

violations contains sprintf("Resources: Container '%s' in %s '%s' has no CPU limit — resource limits required for cluster stability", [_name(container), resource_kind, resource_name]) if {
	resource_kind in workload_kinds
	some container in _sized_containers
	not _quantity(object.get(container, ["resources", "limits", "cpu"], null))
}

violations contains sprintf("Resources: Container '%s' in %s '%s' has no memory limit — memory limits required to prevent OOM evictions", [_name(container), resource_kind, resource_name]) if {
	resource_kind in workload_kinds
	some container in _sized_containers
	not _quantity(object.get(container, ["resources", "limits", "memory"], null))
}

violations contains sprintf("Resources: Container '%s' in %s '%s' has no CPU request — requests required for scheduler accuracy", [_name(container), resource_kind, resource_name]) if {
	resource_kind in workload_kinds
	some container in _sized_containers
	not _quantity(object.get(container, ["resources", "requests", "cpu"], null))
}

violations contains sprintf("Resources: Container '%s' in %s '%s' has no memory request", [_name(container), resource_kind, resource_name]) if {
	resource_kind in workload_kinds
	some container in _sized_containers
	not _quantity(object.get(container, ["resources", "requests", "memory"], null))
}

# =============================================================================
# APPROVED IMAGE REGISTRIES
# =============================================================================

default_approved_registries := {
	"ghcr.io",
	"quay.io",
	"registry.access.redhat.com",
	"registry.redhat.io",
	"registry.k8s.io",
	"gcr.io",
}

# The operator's list when it is one (a list or set of strings); the default when none is stated. A stated
# list that cannot be read approves nothing and is reported: it used to make every Registry finding vanish
# (the message joins the list, and joining null or a number is an error).
approved_registries := default_approved_registries if not _registries_stated

approved_registries := {r | some r in _input.policy.approved_registries; _nonempty_string(r)} if {
	_registries_stated
	_registries_readable
}

approved_registries := set() if {
	_registries_stated
	not _registries_readable
}

_registries_stated if "approved_registries" in object.keys(object.get(_input, "policy", {}))

_registries_readable if {
	list := _input.policy.approved_registries
	_is_collection(list)
	every r in list {
		_nonempty_string(r)
	}
}

_is_collection(x) if is_array(x)

_is_collection(x) if is_set(x)

violations contains "Registry: policy.approved_registries must be a list of registry host names — no registry is approved until it is" if {
	_registries_stated
	not _registries_readable
}

violations contains sprintf("Registry: Container '%s' in %s '%s' uses unapproved image '%v' — only approved registries allowed: %s", [_name(container), resource_kind, resource_name, object.get(container, "image", null), concat(", ", sort(approved_registries))]) if {
	resource_kind in workload_kinds
	some container in all_containers
	not from_approved_registry(object.get(container, "image", null))
}

from_approved_registry(image) if {
	is_string(image)
	some registry in approved_registries

	# anchored on the host component: "quay.io" must not admit "quay.io.evil.example/..."
	startswith(image, concat("", [trim_suffix(registry, "/"), "/"]))
}

# An image with no registry host (nginx:1.25, myorg/app:1) is resolved by the
# container runtime to docker.io. It is therefore admitted only when docker.io
# is on the approved list (decisions 2026-10-19; previously treated as
# cluster-local). A registry host is a first path component containing "." or
# ":" or equal to "localhost".
from_approved_registry(image) if {
	_nonempty_string(image)
	not has_registry_host(image)
	some registry in approved_registries
	trim_suffix(registry, "/") in {"docker.io", "index.docker.io"}
}

has_registry_host(image) if {
	contains(image, "/")
	first := split(image, "/")[0]
	regex.match(`[.:]`, first)
}

has_registry_host(image) if startswith(image, "localhost/")

# =============================================================================
# IMAGE TAG POLICY
# =============================================================================

violations contains sprintf("ImageTag: Container '%s' in %s '%s' uses 'latest' tag — pin to a specific digest or version tag", [_name(container), resource_kind, resource_name]) if {
	resource_kind in workload_kinds
	is_production_namespace(namespace)
	some container in all_containers
	is_latest_tag(object.get(container, "image", null))
}

is_latest_tag(image) if endswith(image, ":latest")

# no image, or an image that is not a string, has no pinned tag
is_latest_tag(image) if not is_string(image)

# the tag follows the last "/": the ":" of registry:5000/app is a port
is_latest_tag(image) if {
	segments := split(image, "/")
	not contains(segments[count(segments) - 1], ":")
	not contains(image, "@")
}

violations contains sprintf("ImageTag: Container '%s' in %s '%s' uses mutable tag without digest — use image@sha256:<digest> in production", [_name(container), resource_kind, resource_name]) if {
	resource_kind in workload_kinds
	is_production_namespace(namespace)
	object.get(_input, ["policy", "require_image_digest"], false)
	some container in all_containers
	not _has_digest(container)
}

_has_digest(container) if contains(container.image, "@sha256:")

# =============================================================================
# REQUIRED WORKLOAD LABELS
# =============================================================================

required_workload_labels := {"app", "version", "team"}

violations contains sprintf("Labels: %s '%s' in namespace '%s' is missing required label '%s'", [resource_kind, resource_name, namespace, label]) if {
	resource_kind in {"Deployment", "DaemonSet", "StatefulSet"}
	some label in required_workload_labels
	not _nonempty_string(object.get(resource_object, ["metadata", "labels", label], null))
}

violations contains sprintf("Labels: %s '%s' pod template is missing required label '%s' (needed for service selection and observability)", [resource_kind, resource_name, label]) if {
	resource_kind in {"Deployment", "DaemonSet", "StatefulSet"}
	some label in required_workload_labels
	not _nonempty_string(object.get(resource_object, ["spec", "template", "metadata", "labels", label], null))
}

# =============================================================================
# SECURITY CONTEXT
# =============================================================================

violations contains sprintf("Security: Container '%s' in %s '%s' is privileged — privileged containers are not permitted", [_name(container), resource_kind, resource_name]) if {
	resource_kind in workload_kinds
	some container in all_containers
	_on(object.get(container, ["securityContext", "privileged"], null))
}

violations contains sprintf("Security: %s '%s' shares host PID namespace — hostPID: true is not permitted", [resource_kind, resource_name]) if {
	resource_kind in workload_kinds
	_on(object.get(pod_spec, "hostPID", null))
}

violations contains sprintf("Security: %s '%s' shares host IPC namespace — hostIPC: true is not permitted", [resource_kind, resource_name]) if {
	resource_kind in workload_kinds
	_on(object.get(pod_spec, "hostIPC", null))
}

violations contains sprintf("Security: %s '%s' shares host network namespace — hostNetwork: true is not permitted", [resource_kind, resource_name]) if {
	resource_kind in workload_kinds
	not namespace in system_namespaces
	_on(object.get(pod_spec, "hostNetwork", null))
}

violations contains sprintf("Security: Container '%s' in %s '%s' allows privilege escalation — set allowPrivilegeEscalation: false", [_name(container), resource_kind, resource_name]) if {
	resource_kind in workload_kinds
	some container in all_containers

	# unset allows escalation (the Kubernetes default), so only the boolean false passes. `x != false` on an
	# unset field is undefined, which let a container with no securityContext through.
	not object.get(container, ["securityContext", "allowPrivilegeEscalation"], null) == false
	not _on(object.get(container, ["securityContext", "privileged"], null))
}

violations contains sprintf("Security: Container '%s' in %s '%s' does not set readOnlyRootFilesystem: true — use ephemeral volumes for writes", [_name(container), resource_kind, resource_name]) if {
	resource_kind in workload_kinds
	is_production_namespace(namespace)
	some container in all_containers
	not object.get(container, ["securityContext", "readOnlyRootFilesystem"], null) == true
	not annotation_true("admission.kubernetes.io/skip-readonly-check")
}

violations contains sprintf("Security: Container '%s' in %s '%s' runs as root (runAsNonRoot not set or false)", [_name(container), resource_kind, resource_name]) if {
	resource_kind in workload_kinds
	some container in all_containers
	not _runs_as_non_root(container)
}

# A value in the container takes precedence over the pod's, so runAsNonRoot: false there undoes the pod's true.
_runs_as_non_root(container) if object.get(container, ["securityContext", "runAsNonRoot"], null) == true

_runs_as_non_root(container) if {
	object.get(container, ["securityContext", "runAsNonRoot"], null) == null
	object.get(pod_spec, ["securityContext", "runAsNonRoot"], null) == true
}

violations contains sprintf("Security: Container '%s' drops no capabilities — add 'drop: [\"ALL\"]' to securityContext", [_name(container)]) if {
	resource_kind in workload_kinds
	is_production_namespace(namespace)
	some container in all_containers
	not drops_all_capabilities(container)
}

drops_all_capabilities(container) if {
	some d in container.securityContext.capabilities.drop
	is_string(d)
	upper(d) == "ALL"
}

# =============================================================================
# SERVICE ACCOUNT HYGIENE
# =============================================================================

violations contains sprintf("ServiceAccount: %s '%s' uses default service account — create a dedicated service account with minimal RBAC", [resource_kind, resource_name]) if {
	resource_kind in workload_kinds
	is_production_namespace(namespace)
	not _nonempty_string(object.get(pod_spec, "serviceAccountName", null))
}

violations contains sprintf("ServiceAccount: %s '%s' uses default service account — create a dedicated service account", [resource_kind, resource_name]) if {
	resource_kind in workload_kinds
	is_production_namespace(namespace)
	pod_spec.serviceAccountName == "default"
}

violations contains sprintf("ServiceAccount: %s '%s' auto-mounts service account token — set automountServiceAccountToken: false if API access not needed", [resource_kind, resource_name]) if {
	resource_kind in workload_kinds
	is_production_namespace(namespace)

	# unset mounts the token (the Kubernetes default), so only the boolean false passes
	not object.get(pod_spec, "automountServiceAccountToken", null) == false
	not annotation_true("admission.kubernetes.io/requires-sa-token")
}

# =============================================================================
# PROBES (LIVENESS / READINESS)
# =============================================================================

violations contains sprintf("Probes: Container '%s' in Deployment '%s' has no readinessProbe — readiness probes required for zero-downtime deployments", [_name(container), resource_name]) if {
	resource_kind == "Deployment"
	some container in _container_list("containers")
	not is_object(object.get(container, "readinessProbe", null))
}

violations contains sprintf("Probes: Container '%s' in Deployment '%s' has no livenessProbe — liveness probes required for self-healing", [_name(container), resource_name]) if {
	resource_kind == "Deployment"
	is_production_namespace(namespace)
	some container in _container_list("containers")
	not is_object(object.get(container, "livenessProbe", null))
}

# =============================================================================
# SERVICES — NO NODEPORT IN PRODUCTION
# =============================================================================

violations contains sprintf("Service: Service '%s' uses NodePort type in production namespace '%s' — use ClusterIP + Ingress or LoadBalancer", [resource_name, namespace]) if {
	resource_kind == "Service"
	is_production_namespace(namespace)
	resource_object.spec.type == "NodePort"
}

violations contains sprintf("Service: Service '%s' has no selector — services without selectors should be documented with annotation 'admission.kubernetes.io/headless-service: true'", [resource_name]) if {
	resource_kind == "Service"
	not _selector_set
	not annotation_true("admission.kubernetes.io/headless-service")
}

# a selector is a non-empty object of labels (null, "" and {} select nothing)
_selector_set if {
	sel := resource_object.spec.selector
	is_object(sel)
	count(sel) > 0
}

# =============================================================================
# INGRESS SECURITY
# =============================================================================

violations contains sprintf("Ingress: Ingress '%s' has no TLS configuration — all production ingresses must use TLS", [resource_name]) if {
	resource_kind == "Ingress"
	is_production_namespace(namespace)
	not has_tls
}

# a non-empty spec.tls list (an empty list is no TLS)
has_tls if {
	tls := resource_object.spec.tls
	is_array(tls)
	count(tls) > 0
}

violations contains sprintf("Ingress: Ingress '%s' does not specify ingressClassName — use explicit class to prevent routing conflicts", [resource_name]) if {
	resource_kind == "Ingress"
	not _nonempty_string(object.get(resource_object, ["spec", "ingressClassName"], null))
	not _nonempty_string(object.get(resource_object, ["metadata", "annotations", "kubernetes.io/ingress.class"], null))
}

# =============================================================================
# COMPLIANCE REPORT
# =============================================================================

violations_by_category := {
	"resources": [v | some v in deny; contains(v, "Resources:")],
	"registry": [v | some v in deny; contains(v, "Registry:")],
	"image_tags": [v | some v in deny; contains(v, "ImageTag:")],
	"labels": [v | some v in deny; contains(v, "Labels:")],
	"security": [v | some v in deny; contains(v, "Security:")],
	"service_account": [v | some v in deny; contains(v, "ServiceAccount:")],
	"probes": [v | some v in deny; contains(v, "Probes:")],
	"services": [v | some v in deny; contains(v, "Service:")],
	"ingress": [v | some v in deny; contains(v, "Ingress:")],
}

# is_production_namespace(ns) is undefined, not false, for a dev / test / sandbox / staging namespace, and an
# undefined value inside the report object made the whole report undefined for every such request.
default _is_production := false

_is_production if is_production_namespace(namespace)

# -----------------------------------------------------------------------------
# Control counts. One row per rule: the kinds it covers, where it applies, and the text that marks its findings.
# -----------------------------------------------------------------------------
_production := "production"

_labelled_kinds := {"Deployment", "DaemonSet", "StatefulSet"}

control_catalog := {
	"review": {"kinds": "*", "marks": ["AdmissionReview:"]},
	"cpu_limit": {"kinds": workload_kinds, "marks": ["Resources:", "has no CPU limit"]},
	"memory_limit": {"kinds": workload_kinds, "marks": ["Resources:", "has no memory limit"]},
	"cpu_request": {"kinds": workload_kinds, "marks": ["Resources:", "has no CPU request"]},
	"memory_request": {"kinds": workload_kinds, "marks": ["Resources:", "has no memory request"]},
	"registry": {"kinds": workload_kinds, "marks": ["Registry:"]},
	"image_tag": {"kinds": workload_kinds, "scope": _production, "marks": ["ImageTag:", "'latest' tag"]},
	"image_digest": {"kinds": workload_kinds, "scope": "digest", "marks": ["ImageTag:", "without digest"]},
	"labels": {"kinds": _labelled_kinds, "marks": ["Labels:", "in namespace"]},
	"template_labels": {"kinds": _labelled_kinds, "marks": ["Labels:", "pod template"]},
	"privileged": {"kinds": workload_kinds, "marks": ["Security:", "is privileged"]},
	"host_pid": {"kinds": workload_kinds, "marks": ["Security:", "hostPID"]},
	"host_ipc": {"kinds": workload_kinds, "marks": ["Security:", "hostIPC"]},
	"host_network": {"kinds": workload_kinds, "scope": "not system", "marks": ["Security:", "hostNetwork"]},
	"privilege_escalation": {"kinds": workload_kinds, "marks": ["Security:", "allows privilege escalation"]},
	"read_only_root": {"kinds": workload_kinds, "scope": _production, "marks": ["Security:", "readOnlyRootFilesystem"]},
	"run_as_non_root": {"kinds": workload_kinds, "marks": ["Security:", "runs as root"]},
	"capabilities": {"kinds": workload_kinds, "scope": _production, "marks": ["Security:", "drops no capabilities"]},
	"service_account": {"kinds": workload_kinds, "scope": _production, "marks": ["ServiceAccount:", "default service account"]},
	"token_mount": {"kinds": workload_kinds, "scope": _production, "marks": ["ServiceAccount:", "auto-mounts"]},
	"readiness_probe": {"kinds": {"Deployment"}, "marks": ["Probes:", "has no readinessProbe"]},
	"liveness_probe": {"kinds": {"Deployment"}, "scope": _production, "marks": ["Probes:", "has no livenessProbe"]},
	"node_port": {"kinds": {"Service"}, "scope": _production, "marks": ["Service:", "uses NodePort"]},
	"service_selector": {"kinds": {"Service"}, "marks": ["Service:", "has no selector"]},
	"ingress_tls": {"kinds": {"Ingress"}, "scope": _production, "marks": ["Ingress:", "no TLS"]},
	"ingress_class": {"kinds": {"Ingress"}, "marks": ["Ingress:", "ingressClassName"]},
}

_scope_applies(rule) if not "scope" in object.keys(rule)

_scope_applies(rule) if {
	rule.scope == _production
	_is_production
}

_scope_applies(rule) if {
	rule.scope == "digest"
	_is_production
	object.get(_input, ["policy", "require_image_digest"], false)
}

_scope_applies(rule) if {
	rule.scope == "not system"
	not namespace in system_namespaces
}

_kind_applies(rule) if rule.kinds == "*"

_kind_applies(rule) if resource_kind in rule.kinds

# a finding belongs to the rule whose prefix it starts with and whose mark it holds
_failed_rules contains id if {
	some id, rule in control_catalog
	some v in deny
	startswith(v, rule.marks[0])
	every mark in rule.marks {
		contains(v, mark)
	}
}

# A DELETE has no object to judge: only the review rule applies.
_applicable_rules contains id if {
	some id, rule in control_catalog
	not is_delete
	_kind_applies(rule)
	_scope_applies(rule)
}

_applicable_rules contains "review"

_applicable_rules contains id if some id in _failed_rules

# A review whose request or pod spec cannot be read was judged by no rule: every control is failed, none is passed.
_unreadable if {
	some v in deny
	contains(v, "request cannot be evaluated")
}

total_controls := count(control_catalog)

failed_controls := total_controls if {
	_unreadable
} else := max([count(_failed_rules), _at_least])

# a report that is not compliant has at least one failed control
_at_least := 0 if {
	compliant
} else := 1

not_applicable_controls := 0 if {
	_unreadable
} else := total_controls - count(_applicable_rules)

passed_controls := (total_controls - failed_controls) - not_applicable_controls

compliance_report := {
	"framework": "Kubernetes Admission Control",
	"standard": "kubernetes.admission",
	"compliant": compliant,
	"allow": allow,
	"resource_kind": resource_kind,
	"resource_name": resource_name,
	"namespace": namespace,
	"is_production": _is_production,
	"violation_count": count(deny),
	"violations": [v | some v in deny],
	"violations_by_category": violations_by_category,
	"total_controls": total_controls,
	"passed_controls": passed_controls,
	"failed_controls": failed_controls,
	"not_applicable_controls": not_applicable_controls,
}
