# All-pass fixture for the Dockerfile gate (sentinel_dockerfile.main, bridging sentinel.dockerfile).
#
# `clean_dockerfile` is a Dockerfile the gate lets through (an all-pass input of a change gate is an
# allowed change): an approved, tagged base image, a non-root USER, a HEALTHCHECK, pinned and cleaned
# package installs, an unprivileged port, no secrets. It holds every field the policy reads.
package sentinel_dockerfile.main_test

import data.sentinel_dockerfile.main
import rego.v1

_ins(cmd, value) := {"cmd": cmd, "value": value}

clean_dockerfile := {
	"approved_base_images": ["registry.access.redhat.com/ubi9/ubi-minimal"],
	"instructions": [
		_ins("FROM", "registry.access.redhat.com/ubi9/ubi-minimal:9.5"),
		_ins("ARG", "BUILD_ID"),
		_ins("ENV", "APP_PORT=8080"),
		_ins("RUN", "microdnf install -y nginx && microdnf clean all"),
		_ins("RUN", "pip install --no-cache-dir flask==3.0.3"),
		_ins("COPY", "app/ /opt/app/"),
		_ins("ADD", "app.tar.gz /opt/"),
		_ins("USER", "1001:1001"),
		_ins("EXPOSE", "8080/tcp"),
		_ins("HEALTHCHECK", "CMD curl -f http://localhost:8080/ || exit 1"),
	],
}

_with_instruction(extra) := object.union(clean_dockerfile, {"instructions": array.concat(clean_dockerfile.instructions, [extra])})

test_clean_dockerfile_is_compliant if {
	r := main.compliance_report with input as clean_dockerfile
	r.compliant == true
	r.violations == []
	r.violation_count == 0
	r.total_controls > 0
}

test_clean_dockerfile_root_user_is_denied if {
	r := main.compliance_report with input as _with_instruction(_ins("USER", "root"))
	r.compliant == false
	some v in r.violations
	startswith(v, "SENTINEL-DF-002")
}

test_clean_dockerfile_latest_tag_is_denied if {
	r := main.compliance_report with input as _with_instruction(_ins("FROM", "registry.access.redhat.com/ubi9/ubi-minimal:latest"))
	r.compliant == false
	some v in r.violations
	startswith(v, "SENTINEL-DF-011")
}

test_clean_dockerfile_unapproved_base_is_denied if {
	doc := object.union(clean_dockerfile, {"approved_base_images": ["registry.access.redhat.com/ubi9/ubi"]})
	r := main.compliance_report with input as doc
	r.compliant == false
	some v in r.violations
	startswith(v, "SENTINEL-DF-001")
}

test_clean_dockerfile_without_instructions_is_denied if {
	r := main.compliance_report with input as object.remove(clean_dockerfile, ["instructions"])
	r.compliant == false
}
