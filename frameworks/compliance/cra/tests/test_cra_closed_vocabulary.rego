package cra.closed_vocabulary_test

import rego.v1

import data.cra.conformity_assessment as ca
import data.cra.technical_documentation as td

# The facts that select which obligations apply take only the values Regulation (EU) 2024/2847 gives them
# (Art.7, Art.8, Annex III, Annex IV for the class; Art.32(1) for the procedure). A string outside the set
# is a finding that names the value; it used to be accepted as "some text".

_hits(violations, needle) := count([v | some v in violations; contains(v, needle)])

test_every_product_class_is_accepted if {
	every c in {"default", "important_class_1", "important_class_2", "critical"} {
		_hits(ca.violation, "product_class is") == 0 with input as {"conformity_assessment": {"product_class": c}}
		_hits(td.violation, "classification is") == 0 with input as {"technical_documentation": {"product": {"classification": c}}}
	}
}

test_every_procedure_is_accepted if {
	every p in {"module_a", "module_b_c", "module_h", "european_cybersecurity_certification_scheme"} {
		_hits(ca.violation, "procedure_used is") == 0 with input as {"conformity_assessment": {"procedure_used": p}}
	}
}

test_unknown_strings_are_findings if {
	every bad in {"true", "false", "no", "", "class_2", "Critical"} {
		_hits(ca.violation, "conformity_assessment.product_class is") == 1 with input as {"conformity_assessment": {"product_class": bad}}
		_hits(ca.violation, "conformity_assessment.procedure_used is") == 1 with input as {"conformity_assessment": {"procedure_used": bad}}
		_hits(td.violation, "technical_documentation.product.classification is") == 1 with input as {"technical_documentation": {"product": {"classification": bad}}}
	}
}

# The regulation has no module D (Annex VIII: A, B, C, H).
test_module_b_d_is_not_a_procedure if {
	vs := ca.violation with input as {"conformity_assessment": {"procedure_used": "module_b_d"}}
	_hits(vs, "procedure_used is \"module_b_d\", not one of") == 1
}

test_missing_and_mistyped_are_named if {
	_hits(ca.violation, "evidence missing: conformity_assessment.product_class not collected") == 1 with input as {}
	_hits(ca.violation, "conformity_assessment.procedure_used is not a string (got boolean)") == 1 with input as {"conformity_assessment": {"procedure_used": true}}
	_hits(td.violation, "technical_documentation.product.classification is not a string (got null)") == 0 with input as {"technical_documentation": {"product": {"classification": null}}}
	_hits(td.violation, "evidence missing: technical_documentation.product.classification not collected") == 1 with input as {"technical_documentation": {"product": {"classification": null}}}
}

# Art.30(4): the notified body number follows the CE marking with module H only.
test_notified_body_number_on_marking_is_module_h_only if {
	_hits(ca.violation, "Art.30(4)") == 1 with input as {"conformity_assessment": {"procedure_used": "module_h"}}
	_hits(ca.violation, "Art.30(4)") == 0 with input as {"conformity_assessment": {"procedure_used": "module_b_c"}}
}

# Art.32(3): class II may use a certification scheme, module B+C or module H, not module A.
test_class_2_routes if {
	_hits(ca.violation, "Art.32(3)") == 1 with input as {"conformity_assessment": {"product_class": "important_class_2", "procedure_used": "module_a"}}
	every p in {"module_b_c", "module_h", "european_cybersecurity_certification_scheme"} {
		_hits(ca.violation, "Art.32(3)") == 0 with input as {"conformity_assessment": {"product_class": "important_class_2", "procedure_used": p}}
	}
}
