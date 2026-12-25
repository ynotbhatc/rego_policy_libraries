# Both Kubernetes gates judge every built-in kind that carries a pod spec, and every container in it. One clean pod
# spec is wrapped in each kind: all are allowed, and one bad setting is denied in all of them.
package kubernetes.every_pod_spec_test

import rego.v1

import data.kubernetes.admission as adm
import data.sentinel.kubernetes as sentinel

_labels := {"app": "web", "version": "1.4.2", "team": "shop"}

_container := {
	"name": "web",
	"image": "quay.io/shop/web:1.4.2",
	"resources": {"limits": {"cpu": "500m", "memory": "256Mi"}, "requests": {"cpu": "100m", "memory": "128Mi"}},
	"securityContext": {"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "runAsNonRoot": true, "capabilities": {"drop": ["ALL"]}},
	"livenessProbe": {"httpGet": {"path": "/healthz", "port": 8080}},
	"readinessProbe": {"httpGet": {"path": "/ready", "port": 8080}},
}

# as `kubectl debug` adds it: no resources, no probes
_ephemeral := object.union(object.remove(_container, ["resources", "livenessProbe", "readinessProbe"]), {"name": "debug"})

_init := object.union(object.remove(_container, ["livenessProbe", "readinessProbe"]), {"name": "init"})

_pod := {
	"serviceAccountName": "web",
	"automountServiceAccountToken": false,
	"containers": [_container],
	"initContainers": [_init],
	"ephemeralContainers": [_ephemeral],
}

_kinds := {"Pod", "Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "ReplicationController", "Job", "CronJob", "PodTemplate"}

_meta := {"metadata": {"name": "web", "namespace": "shop", "labels": _labels}}

_object(kind, pod) := object.union(_meta, {"kind": kind, "spec": pod}) if kind == "Pod"

_object(kind, pod) := object.union(_meta, {"kind": kind, "spec": {"jobTemplate": {"spec": {"template": {"metadata": {"labels": _labels}, "spec": pod}}}}}) if kind == "CronJob"

_object(kind, pod) := object.union(_meta, {"kind": kind, "template": {"metadata": {"labels": _labels}, "spec": pod}}) if kind == "PodTemplate"

_object(kind, pod) := object.union(_meta, {"kind": kind, "spec": {"template": {"metadata": {"labels": _labels}, "spec": pod}}}) if not kind in {"Pod", "CronJob", "PodTemplate"}

_review(kind, pod) := {"request": {"operation": "CREATE", "namespace": "shop", "kind": {"kind": kind}, "object": _object(kind, pod)}}

_manifest(kind, pod) := {"kind": kind, "manifest": _object(kind, pod), "existing_policies": [{"namespace": "shop", "name": "default-deny"}]}

# what each gate says, per kind
_admission_of(kinds, pod) := {kind: found |
	some kind in kinds
	found := adm.violations with input as _review(kind, pod)
}

_sentinel_of(kinds, pod) := {kind: found |
	some kind in kinds
	found := {v | some v in sentinel.all_violations} with input as _manifest(kind, pod)
}

_admission_found(pod) := _admission_of(_kinds, pod)

_sentinel_found(pod) := _sentinel_of(_kinds, pod)

_set(path, value) := json.patch(_pod, [{"op": "add", "path": path, "value": value}])

test_clean_pod_spec_is_allowed_in_every_kind if {
	every found in _admission_found(_pod) {
		found == set()
	}
	every found in _sentinel_found(_pod) {
		found == set()
	}
}

# H9: Job and CronJob shared the host's namespaces and were admitted
test_host_namespaces_are_denied_in_every_kind if {
	every field in ["hostPID", "hostIPC", "hostNetwork"] {
		pod := _set(sprintf("/%s", [field]), true)
		every found in _admission_found(pod) {
			count(found) == 1
			some v in found
			contains(v, field)
		}
		every found in _sentinel_found(pod) {
			count(found) == 1
			some v in found
			contains(v, field)
		}
	}
}

# pod-level settings the admission policy asked of long-running kinds only
test_pod_settings_are_required_in_every_kind if {
	every path, needle in {"/serviceAccountName": "default service account", "/automountServiceAccountToken": "auto-mounts"} {
		every found in _admission_found(json.patch(_pod, [{"op": "remove", "path": path}])) {
			count(found) == 1
			some v in found
			contains(v, needle)
		}
	}
	every found in _sentinel_found(json.patch(_pod, [{"op": "remove", "path": "/automountServiceAccountToken"}])) {
		count(found) == 1
		some v in found
		startswith(v, "SENTINEL-K8S-014")
	}
}

_lists := ["containers", "initContainers", "ephemeralContainers"]

_container_cases := {
	"/securityContext/privileged": {"value": true, "admission": "is privileged", "sentinel": "SENTINEL-K8S-001"},
	"/securityContext/runAsNonRoot": {"value": false, "admission": "runs as root", "sentinel": "SENTINEL-K8S-002"},
	"/securityContext/readOnlyRootFilesystem": {"value": false, "admission": "readOnlyRootFilesystem", "sentinel": "SENTINEL-K8S-003"},
	"/securityContext/allowPrivilegeEscalation": {"value": true, "admission": "privilege", "sentinel": "SENTINEL-K8S-009"},
	"/image": {"value": "quay.io/shop/web:latest", "admission": "'latest' tag", "sentinel": "SENTINEL-K8S-007"},
}

# The tests above show where the pod spec of each kind is found; one kind is enough for the container lists.
test_container_settings_are_judged_in_every_list_by_admission if {
	every list in _lists {
		every path, c in _container_cases {
			some v in _admission_of({"CronJob"}, _set(sprintf("/%s/0%s", [list, path]), c.value)).CronJob
			contains(v, c.admission)
		}
	}
}

test_container_settings_are_judged_in_every_list_by_sentinel if {
	every list in _lists {
		every path, c in _container_cases {
			some v in _sentinel_of({"CronJob"}, _set(sprintf("/%s/0%s", [list, path]), c.value)).CronJob
			startswith(v, c.sentinel)
		}
	}
}

test_secret_in_an_init_container_is_denied if {
	every found in _sentinel_found(_set("/initContainers/0/env", [{"name": "DB_PASSWORD", "value": "hunter2"}])) {
		count(found) == 1
	}
}

test_init_container_needs_resources_and_an_ephemeral_one_cannot_have_them if {
	every found in _admission_found(json.patch(_pod, [{"op": "remove", "path": "/initContainers/0/resources"}])) {
		count(found) == 4
	}
	every found in _sentinel_found(json.patch(_pod, [{"op": "remove", "path": "/initContainers/0/resources"}])) {
		count(found) == 3
	}
}

# The container's value takes precedence over the pod's.
test_pod_security_context_supplies_what_the_container_leaves_out if {
	from_pod := json.patch(_pod, [
		{"op": "add", "path": "/securityContext", "value": {"runAsNonRoot": true, "runAsUser": 1001}},
		{"op": "remove", "path": "/containers/0/securityContext/runAsNonRoot"},
	])
	every found in _admission_found(from_pod) {
		found == set()
	}
	every found in _sentinel_found(from_pod) {
		found == set()
	}
	undone := json.patch(from_pod, [{"op": "add", "path": "/containers/0/securityContext/runAsNonRoot", "value": false}])
	every found in _admission_found(undone) {
		count(found) == 1
	}
	root := json.patch(from_pod, [{"op": "replace", "path": "/securityContext/runAsUser", "value": 0}])
	every found in _sentinel_found(root) {
		count(found) == 3
	}
}

test_registry_port_is_not_a_tag if {
	pod := _set("/containers/0/image", "registry.example.com:5000/shop/web")
	every found in _admission_found(pod) {
		some v in found
		contains(v, "'latest' tag")
	}
	every found in _sentinel_found(pod) {
		some v in found
		startswith(v, "SENTINEL-K8S-007")
	}
	every found in _sentinel_found(_set("/containers/0/image", "registry.example.com:5000/shop/web@sha256:abc")) {
		found == set()
	}
}

test_unreadable_init_containers_are_denied if {
	every bad in ["init", [null], {"a": 1}] {
		every found in _sentinel_found(_set("/initContainers", bad)) {
			some v in found
			startswith(v, "SENTINEL-K8S-000")
		}
	}
}

test_manifest_of_another_kind_than_stated_is_denied if {
	doc := object.union(_manifest("Pod", _set("/hostPID", true)), {"kind": "ConfigMap"})
	not sentinel.compliant with input as doc
	some v in sentinel.all_violations with input as doc
	contains(v, "the manifest's own kind is \"Pod\"")
}

# ── L2: the admission report counts its controls ─────────────────────────────
_counts(inp) := [r.passed_controls, r.failed_controls, r.not_applicable_controls, r.total_controls] if {
	r := adm.compliance_report with input as inp
}

_adds_up(inp) if {
	c := _counts(inp)
	(c[0] + c[1]) + c[2] == c[3]
	min(c) >= 0
	compliant := adm.compliant with input as inp
	_agrees(compliant, c[1])
}

# compliant exactly when no control failed
_agrees(true, 0)

_agrees(false, failed) if failed > 0

_in_namespace(review, ns) := json.patch(review, [{"op": "replace", "path": "/request/namespace", "value": ns}])

test_counts_for_readable_reviews if {
	total := count(adm.control_catalog)
	_counts(_review("Deployment", _pod)) == [21, 0, total - 21, total]
	_counts(_review("Job", _pod)) == [17, 0, total - 17, total]
	_counts(_in_namespace(_review("Job", _pod), "dev-a")) == [12, 0, total - 12, total]
	_counts(_review("Job", _set("/hostPID", true))) == [16, 1, total - 17, total]

	# two containers, one control
	both := json.patch(_pod, [
		{"op": "add", "path": "/containers/0/securityContext/privileged", "value": true},
		{"op": "add", "path": "/initContainers/0/securityContext/privileged", "value": true},
	])
	_counts(_review("Job", both)) == [16, 1, total - 17, total]
	digest := object.union(_review("Job", _pod), {"policy": {"require_image_digest": true}})
	_counts(digest) == [17, 1, total - 18, total]
}

test_counts_add_up_for_every_kind if {
	others := [
		{"request": {"namespace": "shop", "kind": {"kind": "ConfigMap"}, "object": {"metadata": {"name": "x"}}}},
		{"request": {"namespace": "shop", "kind": {"kind": "Service"}, "object": {"metadata": {"name": "x"}, "spec": {"type": "NodePort"}}}},
		{"request": {"namespace": "shop", "kind": {"kind": "Ingress"}, "object": {"metadata": {"name": "x"}, "spec": {}}}},
		{"request": {"operation": "DELETE", "namespace": "shop", "kind": {"kind": "ConfigMap"}}},
		object.union(_review("Pod", _pod), {"policy": {"approved_registries": "quay.io"}}),
	]
	every inp in others {
		_adds_up(inp)
	}
	every kind in _kinds {
		_adds_up(_review(kind, {"hostNetwork": true, "containers": [{"image": "nginx"}]}))
	}
}

test_counts_add_up_in_every_kind_of_namespace if {
	every pod in [_pod, _set("/hostNetwork", true)] {
		every ns in ["shop", "dev-a", "kube-system"] {
			_adds_up(_in_namespace(_review("Deployment", pod), ns))
		}
	}
}

# A DELETE is allowed without judging its object, also when the review carries one; the report says the same.
test_delete_report_agrees_with_allow if {
	deletion := {"operation": "DELETE"}
	bare := {"request": {"operation": "DELETE", "namespace": "shop", "kind": {"kind": "Pod"}}}
	carried := {"request": object.union(_review("Pod", _set("/hostPID", true)).request, deletion)}
	every inp in [bare, carried] {
		adm.allow with input as inp
		r := adm.compliance_report with input as inp
		r.compliant == true
		r.violations == []
		r.violation_count == 0
		_counts(inp) == [1, 0, r.total_controls - 1, r.total_controls]
	}
	update := {"request": object.union(carried.request, {"operation": "UPDATE"})}
	not adm.allow with input as update
	not adm.compliant with input as update
}

test_unreadable_review_passes_no_control if {
	every inp in [{}, null, "x", {"request": null}, {"unrelated": true}, _review("Job", {}), _review("CronJob", {"containers": null})] {
		_adds_up(inp)
		c := _counts(inp)
		c[0] == 0
		c[1] == c[3]
	}
}

# Every finding belongs to exactly one control, or the counts would miss it.
test_every_finding_belongs_to_one_control if {
	reviews := array.concat(
		[object.union(_review(kind, {"hostPID": true, "hostIPC": true, "hostNetwork": true, "containers": [{"image": "evil.example/x"}, {"securityContext": {"privileged": true}}]}), {"policy": {"require_image_digest": true}}) | some kind in {"Deployment", "Job"}],
		[
			{},
			{"request": {"namespace": "shop", "kind": {"kind": "Deployment"}, "object": {"spec": {"template": {"spec": {"containers": [{}]}}}}}},
			{"request": {"namespace": "shop", "kind": {"kind": "Service"}, "object": {"spec": {"type": "NodePort"}}}},
			{"request": {"namespace": "shop", "kind": {"kind": "Ingress"}, "object": {"spec": {}}}},
			object.union(_review("Pod", _pod), {"policy": {"approved_registries": 7}}),
		],
	)
	findings := {v |
		some inp in reviews
		found := adm.violations with input as inp
		some v in found
	}
	count(findings) > 25
	every v in findings {
		owners := [id |
			some id, rule in adm.control_catalog
			startswith(v, rule.marks[0])
			every mark in rule.marks {
				contains(v, mark)
			}
		]
		count(owners) == 1
	}

	# and every control is shown to fail at least once
	every _, rule in adm.control_catalog {
		some v in findings
		startswith(v, rule.marks[0])
		every mark in rule.marks {
			contains(v, mark)
		}
	}
}
