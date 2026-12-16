package sentinel.kubernetes_test

import rego.v1

# Generated smoke test for enforcement/kubernetes/sentinel_kubernetes.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_sentinel_kubernetes_loads_on_empty_input if {
	m := data.sentinel.kubernetes with input as {}
	is_object(m)
}

test_sentinel_kubernetes_fail_closed_on_empty_input if {
	data.sentinel.kubernetes.compliant == false with input as {}
	data.sentinel.kubernetes.result.compliant == false with input as {}
}

test_sentinel_kubernetes_violations_on_empty_input if {
	count(data.sentinel.kubernetes.all_violations) > 0 with input as {}
}
