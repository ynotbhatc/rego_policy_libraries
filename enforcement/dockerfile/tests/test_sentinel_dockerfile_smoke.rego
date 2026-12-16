package sentinel.dockerfile_test

import rego.v1

# Generated smoke test for enforcement/dockerfile/sentinel_dockerfile.rego (scripts/gen_tests.py). Each rule states one thing the module was proven
# to do on empty input; a missing rule means the module does not do that, see docs/TEST_GENERATION.md.

test_sentinel_dockerfile_loads_on_empty_input if {
	m := data.sentinel.dockerfile with input as {}
	is_object(m)
}

test_sentinel_dockerfile_fail_closed_on_empty_input if {
	data.sentinel.dockerfile.compliant == false with input as {}
	data.sentinel.dockerfile.result.compliant == false with input as {}
}

test_sentinel_dockerfile_violations_on_empty_input if {
	count(data.sentinel.dockerfile.all_violations) > 0 with input as {}
}
