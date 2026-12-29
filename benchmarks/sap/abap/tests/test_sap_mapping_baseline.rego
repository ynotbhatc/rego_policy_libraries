# The requirement view of the SAP check registry: a data module, it reads no input.
package sap_abap_baseline.mappings.baseline_test

import rego.v1

import data.sap_abap_baseline.mappings.baseline
import data.sap_abap_baseline.registry

test_framework_identifies_the_baseline_template if {
	baseline.framework.id == "sap_security_baseline_2_6"
}

test_every_check_belongs_to_exactly_one_requirement if {
	listed := [id | some ref in baseline.references; some id in ref.canonical]
	{id | some id in listed} == {c.id | some _, c in registry.checks}
	count(listed) == count({id | some id in listed})
}

test_a_requirement_lists_only_its_own_checks if {
	every ref in baseline.references {
		every id in ref.canonical {
			registry.checks[id].requirement == ref.ref
		}
	}
}

test_one_titled_row_per_requirement_in_order if {
	refs := [ref.ref | some ref in baseline.references]
	refs == sort({c.requirement | some _, c in registry.checks})
	every ref in baseline.references {
		ref.title != ""
	}
}

test_password_policy_requirement if {
	some ref in baseline.references
	ref.ref == "PWDPOL-A"
	ref.title == "Password Policy – ABAP"
	"PWDPOL-A_a.1" in ref.canonical
}
