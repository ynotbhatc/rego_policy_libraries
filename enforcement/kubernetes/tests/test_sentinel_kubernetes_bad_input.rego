# Bad input never passes (issue #301): no input document is denied like an empty one, and runAsNonRoot is shown
# scored on a manifest that states non-root with the flag alone.

package sentinel.kubernetes_bad_input_test

import rego.v1

import data.sentinel.kubernetes as gate

# The same deployment without runAsUser: K8S-002 is then met by runAsNonRoot: true alone. (In good_deployment the
# numeric runAsUser also meets it, so the flag decides nothing there.)
non_root_by_flag_fixture := json.remove(data.sentinel.kubernetes_malformed_test.good_deployment, ["/manifest/spec/template/spec/containers/0/securityContext/runAsUser"])

_no_statement := "SENTINEL-K8S-002: Container 'web' does not set runAsNonRoot or runAsUser. Explicitly set runAsNonRoot: true."

# no `with input`: no input document at all
test_no_input_document_is_denied if {
	not gate.compliant
	gate.result.compliant == false
	"SENTINEL-K8S-000: Malformed input: input.manifest is missing or is not an object; nothing was evaluated." in gate.all_violations
	"SENTINEL-K8S-000: Malformed input: input.kind is missing; the gate cannot tell what kind of resource this is, so nothing was judged." in gate.all_violations
}

test_no_input_document_is_denied_like_the_empty_object if {
	e := gate.all_violations with input as {}
	gate.all_violations == e
}

test_input_that_is_not_an_object_is_denied if {
	every bad in ["Deployment", 7, true, null, [data.sentinel.kubernetes_malformed_test.good_deployment]] {
		not gate.compliant with input as bad
		v := gate.all_violations with input as bad
		"SENTINEL-K8S-000: Malformed input: input.manifest is missing or is not an object; nothing was evaluated." in v
	}
}

test_non_root_by_flag_fixture_is_allowed if {
	gate.compliant with input as non_root_by_flag_fixture
	count(gate.all_violations) == 0 with input as non_root_by_flag_fixture
}

test_run_as_non_root_must_be_boolean_true if {
	p := "/manifest/spec/template/spec/containers/0/securityContext/runAsNonRoot"
	every bad in [false, null] {
		inp := json.patch(non_root_by_flag_fixture, [{"op": "replace", "path": p, "value": bad}])
		not gate.compliant with input as inp
		_no_statement in gate.all_violations with input as inp
	}
	every bad in ["true", "false", 1] {
		inp := json.patch(non_root_by_flag_fixture, [{"op": "replace", "path": p, "value": bad}])
		not gate.compliant with input as inp
		sprintf("SENTINEL-K8S-002: Container 'web' sets runAsNonRoot to a %v. runAsNonRoot must be the boolean true.", [type_name(bad)]) in gate.all_violations with input as inp
	}
	absent := json.remove(non_root_by_flag_fixture, [p])
	not gate.compliant with input as absent
	_no_statement in gate.all_violations with input as absent
}

# Unset privileged / hostNetwork is the Kubernetes default (false); any value other than the boolean false is denied.
test_host_switches_are_off_only_when_false_or_unset if {
	every p in ["/manifest/spec/template/spec/containers/0/securityContext/privileged", "/manifest/spec/template/spec/hostNetwork"] {
		gate.compliant with input as json.remove(data.sentinel.kubernetes_malformed_test.good_deployment, [p])
		gate.compliant with input as json.patch(data.sentinel.kubernetes_malformed_test.good_deployment, [{"op": "replace", "path": p, "value": null}])
		every bad in [true, "true", "false", "no", 1, 0] {
			not gate.compliant with input as json.patch(data.sentinel.kubernetes_malformed_test.good_deployment, [{"op": "replace", "path": p, "value": bad}])
		}
	}
}
