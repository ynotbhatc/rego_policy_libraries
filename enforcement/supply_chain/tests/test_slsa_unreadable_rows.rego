# Null is not a value, and a row the gate cannot read is a finding (SBOM components, packages, vulnerabilities).
package supply_chain.slsa_unreadable_rows_test

import rego.v1

import data.supply_chain.slsa_bool_facts_test.all_pass
import data.supply_chain.slsa_governance as gate

_denied(doc, needle) if {
	not gate.compliant with input as doc
	found := gate.violations with input as doc
	some v in found
	contains(v, needle)
}

_set(path, value) := json.patch(all_pass, [{"op": "add", "path": path, "value": value}])

test_all_pass_document_is_compliant if gate.compliant with input as all_pass

test_null_fields_are_missing_fields if {
	every bad in [null, "", 7] {
		_denied(_set("/sbom/document_namespace", bad), "document_namespace")
		_denied(_set("/sbom/creation_timestamp", bad), "creation_timestamp")
		_denied(_set("/sbom/components/0/purl", bad), "PURL")
	}
	every none in [null, []] {
		_denied(_set("/sbom/components", none), "SBOM contains no components")
	}
	_denied(json.remove(all_pass, ["/sbom/components"]), "SBOM contains no components")
	no_license := json.patch(all_pass, [
		{"op": "add", "path": "/sbom/components/0/license_declared", "value": null},
		{"op": "add", "path": "/sbom/components/0/license_concluded", "value": null},
	])
	_denied(no_license, "missing license declarations")
}

test_rows_that_cannot_be_read_are_findings if {
	every bad in ["x", {"a": 1}, [null], ["lib"]] {
		_denied(_set("/sbom/components", bad), "input.sbom.components is not an array of objects")
	}
	every bad in [[null], ["lib@1.0"]] {
		_denied(_set("/dependencies/packages", bad), "input.dependencies.packages holds a row")
	}
	_denied(_set("/dependencies/packages", [{"name": "lib"}]), "lib has no version")
	_denied(_set("/dependencies/packages", [{"name": "lib", "version": null}]), "lib has no version")
	every bad in ["CVE-2026-0001", [null], {"cve_id": "CVE-2026-0001"}] {
		_denied(_set("/dependencies/packages", [{"name": "lib", "version": "1.0.0", "vulnerabilities": bad}]), "the vulnerabilities of lib")
	}
}

test_vulnerabilities_that_were_not_collected_are_a_finding if {
	_denied(_set("/dependencies/packages", [{"name": "lib", "version": "1.0.0"}]), "the vulnerabilities of lib were not collected")
	_denied(_set("/dependencies/packages", [{"name": "lib", "version": "1.0.0", "vulnerabilities": null}]), "the vulnerabilities of lib were not collected")
}

# The id, the name and the severity are text for the message; a finding must not depend on them.
test_finding_without_an_id_name_or_severity_is_kept if {
	_denied(_set("/dependencies/packages", [{"name": "lib", "version": "1.0.0", "vulnerabilities": [{"severity": "CRITICAL", "cvss_score": 9.8}]}]), "lib@1.0.0 has critical CVE <no id>")
	_denied(_set("/dependencies/packages", [{"name": "lib", "version": "1.0.0", "vulnerabilities": [{"cve_id": null, "cvss_score": 9.8}]}]), "lib@1.0.0 has known CVE <no id>")
	_denied(_set("/dependencies/packages", [{"version": "^1", "vulnerabilities": []}]), "found in <unnamed>")
}

test_severity_is_read_in_any_case if {
	every severity in ["critical", "CRITICAL", " Critical "] {
		_denied(_set("/dependencies/packages", [{"name": "lib", "version": "1.0.0", "vulnerabilities": [{"cve_id": "CVE-2026-0001", "cvss_score": 6.9, "severity": severity}]}]), "critical CVE")
	}
}

test_ordinary_package_rows_are_allowed if {
	every packages in [[], [{"name": "lib", "version": "1.0.0", "vulnerabilities": []}], [{"name": "lib", "version": "1.0.0", "vulnerabilities": [{"cve_id": "CVE-2026-0001", "cvss_score": 3.1, "severity": "LOW"}]}]] {
		gate.compliant with input as _set("/dependencies/packages", packages)
	}
}
