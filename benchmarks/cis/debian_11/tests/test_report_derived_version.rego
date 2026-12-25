package cis_debian_11.report_derived_version_test

import rego.v1

# Validation 2026-12-25: a derived report does not carry the Ubuntu benchmark's version as its own.
test_derived_report_version if {
	r := data.cis_debian_11.main.compliance_report with input as {}
	r.version == "derived"
	r.derived_from_version == "v3.0.0"
	r.numbering == "module"
}
